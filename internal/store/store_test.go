package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreCRUDAndIdempotency(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Proxies & country exits
	px, err := st.CreateProxy(Proxy{
		Name:          "US-Node",
		Protocol:      "vless",
		RawURI:        "vless://uuid@1.2.3.4:443#US",
		ServerDisplay: "1.2.3.4:443",
		OutboundJSON:  `{"type":"vless","tag":"px-1","server":"1.2.3.4","server_port":443}`,
		Country:       "US",
		Enabled:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if px.Country != "us" {
		t.Fatalf("expected lowercase country, got %q", px.Country)
	}
	if err := st.UpdateProxyPort(px.ID, 24001); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateProxyHealth(px.ID, 42, "1.2.3.4", ""); err != nil {
		t.Fatal(err)
	}
	gotPx, err := st.GetProxy(px.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotPx.LocalPort != 24001 || gotPx.LastLatencyMs != 42 || gotPx.LastExitIP != "1.2.3.4" || gotPx.LastCheckedAt == nil {
		t.Fatalf("unexpected proxy state: %+v", gotPx)
	}
	if err := st.SetCountryExits(map[string]string{"US": px.ID}); err != nil {
		t.Fatal(err)
	}
	exits, err := st.ListCountryExits()
	if err != nil || len(exits) != 1 || exits[0].CountryCode != "us" || exits[0].ProxyID != px.ID {
		t.Fatalf("unexpected exits: %+v %v", exits, err)
	}

	// Lines
	line, err := st.CreateLine(Line{
		Name:       "RedPocket",
		Enabled:    true,
		ReaderPort: "1-9",
		MCC:        "310",
		MNC:        "280",
		ProxyMode:  "proxy",
		ProxyID:    px.ID,
		PIN:        "1234",
	})
	if err != nil {
		t.Fatal(err)
	}
	if line.SIPUsername == "" || line.SIPPassword == "" || !line.HasPIN {
		t.Fatalf("missing generated SIP credentials or HasPIN: %+v", line)
	}
	byUser, err := st.GetLineBySIPUsername(line.SIPUsername)
	if err != nil || byUser.ID != line.ID {
		t.Fatalf("GetLineBySIPUsername failed: %+v %v", byUser, err)
	}
	if err := st.UpdateLineIdentity(line.ID, "8901280", "3102801", "", "", "+12132810184", "+13123149810"); err != nil {
		t.Fatal(err)
	}
	updated, err := st.GetLine(line.ID)
	if err != nil || updated.ICCID != "8901280" || updated.MCC != "310" || updated.MSISDN != "+12132810184" {
		t.Fatalf("UpdateLineIdentity failed: %+v %v", updated, err)
	}

	// Messages dedup
	m1, inserted, err := st.SaveMessage(Message{
		LineID:    line.ID,
		Direction: "in",
		Peer:      "+18005550199",
		Body:      "Code 123456",
		Status:    "received",
		DedupKey:  "dedup-1",
	})
	if err != nil || !inserted {
		t.Fatalf("SaveMessage 1 failed: %v inserted=%v", err, inserted)
	}
	m2, inserted, err := st.SaveMessage(Message{
		LineID:    line.ID,
		Direction: "in",
		Peer:      "+18005550199",
		Body:      "Code 123456",
		Status:    "received",
		DedupKey:  "dedup-1",
	})
	if err != nil || inserted || m2.ID != m1.ID {
		t.Fatalf("expected idempotent dedup: m1=%s m2=%s inserted=%v err=%v", m1.ID, m2.ID, inserted, err)
	}
	unread, err := st.CountUnreadMessages()
	if err != nil || unread != 1 {
		t.Fatalf("expected 1 unread, got %d %v", unread, err)
	}
	if err := st.MarkMessagesRead(line.ID); err != nil {
		t.Fatal(err)
	}
	unread, _ = st.CountUnreadMessages()
	if unread != 0 {
		t.Fatalf("expected 0 unread after mark read, got %d", unread)
	}

	// Calls upsert
	now := time.Now().UTC().Truncate(time.Millisecond)
	ans := now.Add(3 * time.Second)
	end := ans.Add(15 * time.Second)
	if _, err := st.UpsertCall(CallRecord{
		LineID: line.ID, CallID: "cid-1", Direction: "out", Peer: "+18002428478", State: "dialing", StartedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertCall(CallRecord{
		LineID: line.ID, CallID: "cid-1", Direction: "out", Peer: "+18002428478", State: "ended", Codec: "AMR", StartedAt: now, AnsweredAt: &ans, EndedAt: &end,
	}); err != nil {
		t.Fatal(err)
	}
	calls, err := st.ListCalls(line.ID, 10)
	if err != nil || len(calls) != 1 || calls[0].DurationSec != 15 || calls[0].Codec != "AMR" {
		t.Fatalf("unexpected calls: %+v %v", calls, err)
	}

	// DeleteProxy resets line proxy_mode to auto and cascades country_exits
	if err := st.DeleteProxy(px.ID); err != nil {
		t.Fatal(err)
	}
	afterDel, _ := st.GetLine(line.ID)
	if afterDel.ProxyMode != "auto" || afterDel.ProxyID != "" {
		t.Fatalf("expected line reset to auto on proxy delete: %+v", afterDel)
	}
	exits, _ = st.ListCountryExits()
	if len(exits) != 0 {
		t.Fatalf("expected country_exits cascaded delete, got %+v", exits)
	}

	// Settings
	if err := st.SetSetting("sip_advertise_ip", "192.168.0.108"); err != nil {
		t.Fatal(err)
	}
	v, err := st.GetSetting("sip_advertise_ip")
	if err != nil || v != "192.168.0.108" {
		t.Fatalf("unexpected setting: %q %v", v, err)
	}

	// DeleteLine cascades messages & calls
	if err := st.DeleteLine(line.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetLine(line.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	msgs, _ := st.ListMessages("", 10)
	if len(msgs) != 0 {
		t.Fatalf("expected messages cascaded delete, got %d", len(msgs))
	}
}

func TestStoreLegacyLinesMigration(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE lines (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		enabled INTEGER NOT NULL DEFAULT 0,
		reader_port TEXT NOT NULL DEFAULT '',
		reader_name TEXT NOT NULL DEFAULT '',
		iccid TEXT NOT NULL DEFAULT '',
		imsi TEXT NOT NULL DEFAULT '',
		mcc TEXT NOT NULL DEFAULT '',
		mnc TEXT NOT NULL DEFAULT '',
		msisdn TEXT NOT NULL DEFAULT '',
		smsc TEXT NOT NULL DEFAULT '',
		imei TEXT NOT NULL DEFAULT '',
		pin TEXT NOT NULL DEFAULT '',
		epdg_override TEXT NOT NULL DEFAULT '',
		apn_override TEXT NOT NULL DEFAULT '',
		carrier_overrides_yaml TEXT NOT NULL DEFAULT '',
		proxy_mode TEXT NOT NULL DEFAULT 'auto',
		proxy_id TEXT NOT NULL DEFAULT '',
		sip_username TEXT NOT NULL UNIQUE,
		sip_password TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	);
	INSERT INTO lines (id, name, enabled, reader_port, sip_username, sip_password, created_at, updated_at)
	VALUES ('line-old', 'LegacyLine', 1, '1-12', 'sim_old', 'pw_old', 1000, 1000);`)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	_ = db.Close()

	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	got, err := st.GetLine("line-old")
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "LegacyLine" || got.UserAgent != "" || got.EPDGSkipCertVerify {
		t.Fatalf("unexpected migrated row: %+v", got)
	}
	got.UserAgent = "iOS/26.6 iPhone18,4"
	got.EPDGSkipCertVerify = true
	if _, err := st.UpdateLine(got); err != nil {
		t.Fatal(err)
	}
	updated, err := st.GetLine("line-old")
	if err != nil || updated.UserAgent != "iOS/26.6 iPhone18,4" || !updated.EPDGSkipCertVerify {
		t.Fatalf("unexpected updated migrated row: %+v err=%v", updated, err)
	}
}

func TestUpsertCallDurationMerged(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "dur.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	line, err := st.CreateLine(Line{Name: "L"})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	end := start.Add(65 * time.Second)
	if _, err := st.UpsertCall(CallRecord{LineID: line.ID, CallID: "c-split", Direction: "outgoing", State: "active", StartedAt: start, AnsweredAt: &start}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertCall(CallRecord{LineID: line.ID, CallID: "c-split", Direction: "outgoing", State: "ended", StartedAt: start, EndedAt: &end}); err != nil {
		t.Fatal(err)
	}
	// Duplicate ended event later must preserve the 65s duration.
	later := end.Add(10 * time.Second)
	if _, err := st.UpsertCall(CallRecord{LineID: line.ID, CallID: "c-split", Direction: "outgoing", State: "ended", StartedAt: start, EndedAt: &later}); err != nil {
		t.Fatal(err)
	}
	// Missed call (never answered) stays 0s.
	if _, err := st.UpsertCall(CallRecord{LineID: line.ID, CallID: "c-missed", Direction: "incoming", State: "ended", StartedAt: start, EndedAt: &end}); err != nil {
		t.Fatal(err)
	}
	calls, err := st.ListCalls(line.ID, 10)
	if err != nil || len(calls) != 2 {
		t.Fatalf("calls=%+v err=%v", calls, err)
	}
	byID := map[string]CallRecord{}
	for _, c := range calls {
		byID[c.CallID] = c
	}
	if byID["c-split"].DurationSec != 65 {
		t.Fatalf("split call duration=%ds, want 65s", byID["c-split"].DurationSec)
	}
	if byID["c-missed"].DurationSec != 0 {
		t.Fatalf("missed call duration=%ds, want 0s", byID["c-missed"].DurationSec)
	}
}
