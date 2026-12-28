package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestStage3BSIPExtensionSMSPermissionsUpgradeAndGuard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy_v2_sip.db")
	st, err := OpenV2(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertReader(Reader{ID: "r1", ReaderKey: "usb:1-9#0", USBPath: "1-9", DisplayName: "读卡器 01"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertSimCard(SimCard{ICCID: "8901410427960534102", Name: "Card A", ProxyMode: "auto"}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate an existing V2 database created before Stage 3B added the two SMS columns.
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		DROP TABLE sip_extensions;
		CREATE TABLE sip_extensions (
			id             TEXT PRIMARY KEY,
			username       TEXT NOT NULL UNIQUE,
			password       TEXT NOT NULL,
			bind_type      TEXT NOT NULL CHECK (bind_type IN ('reader', 'card')),
			reader_id      TEXT NOT NULL DEFAULT '',
			card_iccid     TEXT NOT NULL DEFAULT '',
			priority       INTEGER NOT NULL DEFAULT 100,
			enabled        INTEGER NOT NULL DEFAULT 1,
			legacy_line_id TEXT NOT NULL DEFAULT '',
			created_at     INTEGER NOT NULL,
			updated_at     INTEGER NOT NULL
		);
		INSERT INTO sip_extensions (id, username, password, bind_type, reader_id, card_iccid, priority, enabled, legacy_line_id, created_at, updated_at)
		VALUES ('ext-old', '2001', 'pw', 'reader', 'r1', '', 100, 1, '', 1, 1);
	`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	_ = db.Close()

	st2, err := OpenV2(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	old, err := st2.GetSIPExtension("ext-old")
	if err != nil {
		t.Fatal(err)
	}
	if old.SMSSendEnabled || old.SMSReceiveEnabled {
		t.Fatalf("upgraded reader-bound extension must default SMS perms to false: %+v", old)
	}

	// Reader-bound extension must reject enabling SMS send or receive.
	for _, tc := range []struct {
		name string
		send bool
		recv bool
	}{
		{"send_only", true, false},
		{"recv_only", false, true},
		{"both", true, true},
	} {
		if _, err := st2.CreateSIPExtension(SIPExtension{
			Username:          "voice-" + tc.name,
			Password:          "pw",
			BindType:          "reader",
			ReaderID:          "r1",
			Enabled:           true,
			SMSSendEnabled:    tc.send,
			SMSReceiveEnabled: tc.recv,
		}); !errors.Is(err, ErrInvalidTarget) {
			t.Fatalf("%s: expected ErrInvalidTarget for reader-bound SMS perm, got %v", tc.name, err)
		}
	}

	// Card-bound extension allows independent send and receive toggles.
	cExt, err := st2.CreateSIPExtension(SIPExtension{
		Username:          "1001",
		Password:          "pw",
		BindType:          "card",
		CardICCID:         "8901410427960534102",
		Enabled:           true,
		SMSSendEnabled:    true,
		SMSReceiveEnabled: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !cExt.SMSSendEnabled || cExt.SMSReceiveEnabled {
		t.Fatalf("unexpected card SMS perms: %+v", cExt)
	}
}

func TestStage3BInboundRowsOrderAndReadScopeStore(t *testing.T) {
	st, err := OpenV2(filepath.Join(t.TempDir(), "inbound_read.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	const cardA = "8901410427960534102"
	const cardB = "8944108023456786931"
	at := time.Date(2026, 12, 27, 18, 0, 0, 123*1e6, time.UTC)

	save := func(id, card, dir string, partial bool) {
		t.Helper()
		if _, ok, err := st.SaveMessage(V2Message{
			ID: id, CardICCID: card, ReaderID: "r1", Direction: dir,
			Peer: "peer", Body: "body-" + id, Status: "received",
			PersistedAt: at, Incomplete: partial,
		}); err != nil || !ok {
			t.Fatalf("SaveMessage %s failed: ok=%v err=%v", id, ok, err)
		}
	}

	// Same-millisecond insert with larger ID first, then filtered rows, then smaller ID.
	save("msg-z", cardA, "in", false)
	rows1, err := st.ListInboundRowsAfter(0, 100)
	if err != nil || len(rows1) != 1 || rows1[0].ID != "msg-z" {
		t.Fatalf("unexpected first scan: %+v err=%v", rows1, err)
	}
	save("msg-partial", cardA, "in", true)
	save("msg-out", cardA, "out", false)
	save("msg-unassigned", "unassigned:legacy", "in", false)
	save("msg-a", cardA, "in", false)
	rows2, err := st.ListInboundRowsAfter(rows1[0].Position, 100)
	if err != nil || len(rows2) != 1 || rows2[0].ID != "msg-a" {
		t.Fatalf("expected only same-ms smaller-ID complete assigned inbound msg-a, got %+v err=%v", rows2, err)
	}

	// Read-scope isolation: Card B + unassigned remain untouched by Card A / assigned mark.
	save("msg-b", cardB, "in", false)
	if err := st.MarkMessagesRead("unassigned:legacy"); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("expected ErrInvalidTarget marking unassigned read, got %v", err)
	}
	if err := st.MarkMessagesRead("  UNASSIGNED:legacy"); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("expected ErrInvalidTarget for uppercase unassigned, got %v", err)
	}
	if err := st.MarkMessagesRead(cardA); err != nil {
		t.Fatal(err)
	}
	if n, err := st.CountUnreadMessages(); err != nil || n != 2 {
		t.Fatalf("expected 2 unread (cardB + unassigned) after marking cardA, got %d err=%v", n, err)
	}
	if err := st.MarkAssignedInboundRead(); err != nil {
		t.Fatal(err)
	}
	if n, err := st.CountUnreadMessages(); err != nil || n != 1 {
		t.Fatalf("expected 1 unread (unassigned only) after MarkAssignedInboundRead, got %d err=%v", n, err)
	}
}
