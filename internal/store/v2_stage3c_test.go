package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func sha256FileHex(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestStage3CSIPSMSDatabaseUpgradeAndRollbackDrill(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pre3c-v2.db")
	backupPath := filepath.Join(dir, "pre3c-v2.backup.db")

	// Create a Stage 3B V2 database without Stage 3C tables/columns.
	st, err := OpenV2(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertReader(Reader{ID: "r1", ReaderKey: "usb:1-9#0", USBPath: "1-9", DisplayName: "读卡器 01"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertSimCard(SimCard{ICCID: "8901410427960534102", Name: "Card A", ProxyMode: "auto"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.SaveMessage(V2Message{
		ID: "hist-pre3c", CardICCID: "8901410427960534102", ReaderID: "r1",
		Direction: "in", Peer: "+18005550199", Body: "Historical message before 3C", Status: "received",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`
		DROP TABLE sip_sms_deliveries;
		DROP TABLE sip_sms_outbound_tx;
		DROP TABLE sip_extensions;
		CREATE TABLE sip_extensions (
			id                  TEXT PRIMARY KEY,
			username            TEXT NOT NULL UNIQUE,
			password            TEXT NOT NULL,
			bind_type           TEXT NOT NULL CHECK (bind_type IN ('reader', 'card')),
			reader_id           TEXT NOT NULL DEFAULT '',
			card_iccid          TEXT NOT NULL DEFAULT '',
			priority            INTEGER NOT NULL DEFAULT 100,
			enabled             INTEGER NOT NULL DEFAULT 1,
			sms_send_enabled    INTEGER NOT NULL DEFAULT 0,
			sms_receive_enabled INTEGER NOT NULL DEFAULT 0,
			legacy_line_id      TEXT NOT NULL DEFAULT '',
			created_at          INTEGER NOT NULL,
			updated_at          INTEGER NOT NULL
		);
		INSERT INTO sip_extensions (id, username, password, bind_type, reader_id, card_iccid, priority, enabled, sms_send_enabled, sms_receive_enabled, legacy_line_id, created_at, updated_at)
		VALUES ('ext-1001', '1001', 'pw', 'card', '', '8901410427960534102', 10, 1, 1, 1, '', 1, 1);
	`); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	_ = raw.Close()

	// Backup pre-upgrade copy and record SHA-256.
	copyFile(t, dbPath, backupPath)
	origSHA := sha256FileHex(t, backupPath)

	// Upgrade on temporary DB copy via OpenV2.
	up, err := OpenV2(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	insp, err := InspectDatabaseReadOnly(context.Background(), dbPath)
	if err != nil || insp.Kind != DBKindV2 {
		t.Fatalf("expected DBKindV2 after 3C upgrade, got insp=%+v err=%v", insp, err)
	}
	cfg, err := up.GetSIPSMSConfig()
	if err != nil || cfg.Enabled || cfg.OTPOfflineReplay {
		t.Fatalf("SIP SMS must default OFF with OTPOfflineReplay=false: %+v err=%v", cfg, err)
	}
	// Enabling SIP SMS captures watermark so historical messages are NOT returned.
	tTrue := true
	now := time.Now().UTC()
	cfg, err = up.SetSIPSMSConfig(&tTrue, nil, nil, now)
	if err != nil || !cfg.Enabled {
		t.Fatalf("enable SIP SMS failed: %+v err=%v", cfg, err)
	}
	eligible, err := up.ListEligibleInboundMessagesForSIP(cfg.EnabledAtMs, cfg.EnabledExcludeIDs, 100)
	if err != nil || len(eligible) != 0 {
		t.Fatalf("enabling SIP SMS must not replay historical SMS: got=%+v err=%v", eligible, err)
	}
	// Upgraded pre-3C extension with sms_receive_enabled=1 gets epoch=1 + fresh watermark:
	// rejects historical message yet accepts newly arrived post-upgrade message immediately.
	ext, err := up.GetSIPExtension("ext-1001")
	if err != nil {
		t.Fatal(err)
	}
	if ext.SMSGrantEpoch != 1 {
		t.Fatalf("expected backfilled SMSGrantEpoch=1 after pre-3C upgrade, got %+v", ext)
	}
	histMsg, err := up.GetMessageByID("hist-pre3c")
	if err != nil {
		t.Fatal(err)
	}
	if ExtensionAcceptsInboundWatermark(ext, histMsg) {
		t.Fatalf("upgraded extension must not replay pre-upgrade historical message: ext=%+v msg=%+v", ext, histMsg)
	}
	postMsg, _, err := up.SaveMessage(V2Message{
		ID: "post-3c-1", CardICCID: "8901410427960534102", ReaderID: "r1",
		Direction: "in", Peer: "+18005550199", Body: "Post-upgrade message", Status: "received",
		PersistedAt: time.Now().UTC().Add(5 * time.Millisecond),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !ExtensionAcceptsInboundWatermark(ext, postMsg) {
		t.Fatalf("upgraded extension must immediately accept new post-upgrade message: ext=%+v msg=%+v", ext, postMsg)
	}
	ext.SMSReceiveEnabled = false
	if _, err := up.UpdateSIPExtension(ext); err != nil {
		t.Fatal(err)
	}
	ext.SMSReceiveEnabled = true
	ext, err = up.UpdateSIPExtension(ext)
	if err != nil || ext.SMSGrantEpoch <= 1 {
		t.Fatalf("expected grant epoch bumped past 1 on re-enable, got %+v err=%v", ext, err)
	}
	// Pending delivery revoked when disabled.
	if inserted, err := up.EnqueueSIPDelivery(SIPDeliveryRecord{
		MessageID: "new-msg-1", ExtensionID: ext.ID, ExtensionUsername: ext.Username,
		CardICCID: ext.CardICCID, GrantEpoch: ext.SMSGrantEpoch,
		State: "pending", NextAttemptAtMs: now.UnixMilli(), ExpiresAtMs: now.Add(time.Hour).UnixMilli(),
	}); err != nil || !inserted {
		t.Fatalf("enqueue failed: inserted=%v err=%v", inserted, err)
	}
	ext.Enabled = false
	if _, err := up.UpdateSIPExtension(ext); err != nil {
		t.Fatal(err)
	}
	rec, err := up.GetSIPDelivery("new-msg-1", ext.ID)
	if err != nil || rec.State != "revoked" {
		t.Fatalf("expected pending delivery revoked on disable, got %+v err=%v", rec, err)
	}
	if err := up.Close(); err != nil {
		t.Fatal(err)
	}

	// Rollback drill on temp copy: restore backup and confirm SHA-256 + historical row intact.
	rollbackPath := filepath.Join(dir, "restored-pre3c.db")
	copyFile(t, backupPath, rollbackPath)
	if got := sha256FileHex(t, rollbackPath); got != origSHA {
		t.Fatalf("rollback SHA mismatch: got=%s want=%s", got, origSHA)
	}
	rDB, err := sql.Open("sqlite", rollbackPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rDB.Close()
	var cnt int
	if err := rDB.QueryRow(`SELECT COUNT(*) FROM messages WHERE id='hist-pre3c'`).Scan(&cnt); err != nil || cnt != 1 {
		t.Fatalf("rollback lost historical message: cnt=%d err=%v", cnt, err)
	}
}
