package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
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
