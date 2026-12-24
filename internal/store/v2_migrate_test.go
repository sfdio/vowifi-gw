package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const legacy74e3135CallsSQL = `CREATE TABLE IF NOT EXISTS calls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sim TEXT NOT NULL, call_id TEXT NOT NULL, direction TEXT NOT NULL,
  peer TEXT NOT NULL, state TEXT NOT NULL, started_at TEXT NOT NULL,
  answered_at TEXT NOT NULL DEFAULT '', ended_at TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '', UNIQUE (sim, call_id)
);`

const earlyV1SchemaSQL = `
CREATE TABLE IF NOT EXISTS proxies (
	id TEXT PRIMARY KEY, name TEXT NOT NULL, protocol TEXT NOT NULL,
	raw_uri TEXT NOT NULL DEFAULT '', server_display TEXT NOT NULL DEFAULT '',
	outbound_json TEXT NOT NULL, country TEXT NOT NULL DEFAULT '',
	local_port INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
	last_latency_ms INTEGER NOT NULL DEFAULT 0, last_exit_ip TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT '', last_checked_at INTEGER,
	created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS country_exits (
	country_code TEXT PRIMARY KEY, proxy_id TEXT NOT NULL REFERENCES proxies(id) ON DELETE CASCADE, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS lines (
	id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0,
	reader_port TEXT NOT NULL DEFAULT '', reader_name TEXT NOT NULL DEFAULT '',
	iccid TEXT NOT NULL DEFAULT '', imsi TEXT NOT NULL DEFAULT '',
	mcc TEXT NOT NULL DEFAULT '', mnc TEXT NOT NULL DEFAULT '',
	msisdn TEXT NOT NULL DEFAULT '', smsc TEXT NOT NULL DEFAULT '',
	imei TEXT NOT NULL DEFAULT '', pin TEXT NOT NULL DEFAULT '',
	epdg_override TEXT NOT NULL DEFAULT '', apn_override TEXT NOT NULL DEFAULT '',
	carrier_overrides_yaml TEXT NOT NULL DEFAULT '', proxy_mode TEXT NOT NULL DEFAULT 'auto',
	proxy_id TEXT NOT NULL DEFAULT '', sip_username TEXT NOT NULL UNIQUE,
	sip_password TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
	id TEXT PRIMARY KEY, line_id TEXT NOT NULL REFERENCES lines(id) ON DELETE CASCADE,
	direction TEXT NOT NULL, peer TEXT NOT NULL, body TEXT NOT NULL,
	status TEXT NOT NULL, dedup_key TEXT UNIQUE, read INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS calls (
	id TEXT PRIMARY KEY, line_id TEXT NOT NULL REFERENCES lines(id) ON DELETE CASCADE,
	call_id TEXT NOT NULL, direction TEXT NOT NULL, peer TEXT NOT NULL,
	state TEXT NOT NULL, codec TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '',
	started_at INTEGER NOT NULL, answered_at INTEGER, ended_at INTEGER,
	duration_sec INTEGER NOT NULL DEFAULT 0, UNIQUE(line_id, call_id)
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL);
`

func TestReadOnlyURIRejectsWriteAndMissingFile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	missing := filepath.Join(dir, "does-not-exist.db")
	if _, err := InspectDatabaseReadOnly(ctx, missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist for missing DB, got %v", err)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only inspection created missing file %s", missing)
	}

	existing := filepath.Join(dir, "existing.db")
	st, err := Open(existing)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	ro, err := openReadOnlySQLite(ctx, existing)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if _, err := ro.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ('k','v',1)`); err == nil {
		t.Fatal("expected SQLite read-only URI to reject write")
	}
}

func TestLegacyAndMixedDatabaseRefusedReadOnly(t *testing.T) {
	ctx := context.Background()
	// 1. Pure legacy 74e3135 DB
	legacyPath := filepath.Join(t.TempDir(), "vowifid.db")
	db, err := sql.Open("sqlite", legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(legacy74e3135CallsSQL); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	insp, err := InspectDatabaseReadOnly(ctx, legacyPath)
	if err != nil || insp.Kind != DBKindLegacyVowifid {
		t.Fatalf("expected legacy_vowifid, got %+v err=%v", insp, err)
	}
	if _, err := Open(legacyPath); !errors.Is(err, ErrLegacyVowifidDB) {
		t.Fatalf("expected ErrLegacyVowifidDB from Open(), got %v", err)
	}

	// 2. Mixed DB (legacy calls + lines created by partial failed open)
	mixedPath := filepath.Join(t.TempDir(), "mixed.db")
	mdb, err := sql.Open("sqlite", mixedPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mdb.Exec(legacy74e3135CallsSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := mdb.Exec(`CREATE TABLE lines (id TEXT PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	_ = mdb.Close()

	insp, err = InspectDatabaseReadOnly(ctx, mixedPath)
	if err != nil || insp.Kind != DBKindMixedLegacy {
		t.Fatalf("expected mixed_legacy, got %+v err=%v", insp, err)
	}
	if _, err := Open(mixedPath); !errors.Is(err, ErrLegacyVowifidDB) {
		t.Fatalf("expected ErrLegacyVowifidDB on mixed DB, got %v", err)
	}
	if _, err := PreflightV1ToV2(ctx, mixedPath, PreflightOptions{}); !errors.Is(err, ErrLegacyVowifidDB) {
		t.Fatalf("expected ErrLegacyVowifidDB from Preflight, got %v", err)
	}
}

func TestV2StoreConstraintsAndCAS(t *testing.T) {
	v2, err := OpenV2(filepath.Join(t.TempDir(), "v2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()

	r, err := v2.UpsertReader(Reader{USBPath: "1-9", SlotNo: 0, ReaderName: "AK9563 00 00", DefaultIMEI: "354912000000016"})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := v2.UpsertReader(Reader{USBPath: "1-9", SlotNo: 1, ReaderName: "AK9563 01 00", DefaultIMEI: "354912000000024"})
	if err != nil || r.ReaderKey == r2.ReaderKey {
		t.Fatalf("multi-slot reader keys collided: %q vs %q err=%v", r.ReaderKey, r2.ReaderKey, err)
	}

	if _, err := v2.UpsertSimCard(SimCard{ICCID: "89000000000000000001", Name: "CardA"}); err != nil {
		t.Fatal(err)
	}
	// Missing targets rejected
	if _, err := v2.CreateSIPExtension(SIPExtension{Username: "u-miss-r", Password: "pw", BindType: "reader", ReaderID: "missing", Enabled: true}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("expected ErrInvalidTarget for missing reader, got %v", err)
	}
	if _, err := v2.CreateSIPExtension(SIPExtension{Username: "u-miss-c", Password: "pw", BindType: "card", CardICCID: "missing", Enabled: true}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("expected ErrInvalidTarget for missing card, got %v", err)
	}
	// Valid extension + DeleteOfflineCard disables it
	ext, err := v2.CreateSIPExtension(SIPExtension{Username: "1001", Password: "pw", BindType: "card", CardICCID: "89000000000000000001", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// CAS policy_version check
	ver, err := v2.SetCardAutoStartChecked("89000000000000000001", true, 1)
	if err != nil || ver != 2 {
		t.Fatalf("expected ver=2, got %d err=%v", ver, err)
	}
	if _, err := v2.SetCardAutoStartChecked("89000000000000000001", false, 1); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict on stale CAS, got %v", err)
	}
	if _, err := v2.UpsertSimCard(SimCard{ICCID: "89000000000000000002", Name: "Conflict", NeedsReview: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := v2.SetCardAutoStartChecked("89000000000000000002", true, 1); !errors.Is(err, ErrCardNeedsReview) {
		t.Fatalf("expected ErrCardNeedsReview, got %v", err)
	}
	// DDL CHECK also rejects direct needs_review=1 & auto_start=1
	if _, err := v2.db.Exec(`UPDATE sim_cards SET auto_start=1 WHERE iccid='89000000000000000002'`); err == nil {
		t.Fatal("expected CHECK constraint to reject auto_start=1 with needs_review=1")
	}

	if err := v2.DeleteOfflineCard("89000000000000000001", false); err != nil {
		t.Fatal(err)
	}
	var enabled int
	if err := v2.db.QueryRow(`SELECT enabled FROM sip_extensions WHERE id=?`, ext.ID).Scan(&enabled); err != nil || enabled != 0 {
		t.Fatalf("expected card-bound extension disabled after DeleteOfflineCard, got enabled=%d err=%v", enabled, err)
	}
}

func TestFullV1ToV2MigrationPreflightDedupConflictAndRollbackDrill(t *testing.T) {
	ctx := context.Background()
	srcDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "vowifi-gw.db")
	st, err := Open(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	// Create L1 (enabled=1, US) and L2 (enabled=0, same ICCID -> policy conflict!)
	// plus L3 (empty ICCID -> unassigned archive) and L4 (proxy mode without proxy_id -> Strategy A warning).
	l1, err := st.CreateLine(Line{ID: "L1", Name: "US-1", Enabled: true, ReaderPort: "1-9", ICCID: "89000000000000000001", MCC: "310", ProxyMode: "auto", SIPUsername: "1001", SIPPassword: "pw1", IMEI: "354912000000016"})
	if err != nil {
		t.Fatal(err)
	}
	l2, err := st.CreateLine(Line{ID: "L2", Name: "US-2", Enabled: false, ReaderPort: "1-9", ICCID: "89000000000000000001", MCC: "310", ProxyMode: "auto", SIPUsername: "1002", SIPPassword: "pw2"})
	if err != nil {
		t.Fatal(err)
	}
	l3, err := st.CreateLine(Line{ID: "L3", Name: "Orphan", Enabled: false, ReaderPort: "1-12", ICCID: "", ProxyMode: "direct", SIPUsername: "1003", SIPPassword: "pw3"})
	if err != nil {
		t.Fatal(err)
	}
	l4, err := st.CreateLine(Line{ID: "L4", Name: "NoProxy", Enabled: true, ReaderPort: "1-13", ICCID: "89000000000000000004", MCC: "234", ProxyMode: "proxy", ProxyID: "", SIPUsername: "1004", SIPPassword: "pw4"})
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC)
	_, _, _ = st.SaveMessage(Message{LineID: l1.ID, Direction: "in", Peer: "+100", Body: "hello", Status: "received", Read: false, CreatedAt: ts})
	_, _, _ = st.SaveMessage(Message{LineID: l3.ID, Direction: "in", Peer: "+200", Body: "orphan", Status: "received", Read: true, CreatedAt: ts})
	// Identical colliding calls across L1 and L2 -> dedup_merged (2 provenance -> 1 main row)
	_, _ = st.UpsertCall(CallRecord{ID: "C1", LineID: l1.ID, CallID: "dup-call", Direction: "in", Peer: "+1", State: "ended", StartedAt: ts})
	_, _ = st.UpsertCall(CallRecord{ID: "C2", LineID: l2.ID, CallID: "dup-call", Direction: "in", Peer: "+1", State: "ended", StartedAt: ts})
	// Differing colliding calls across L1 and L2 -> conflict_archived (1 main + 1 archive)
	_, _ = st.UpsertCall(CallRecord{ID: "C3", LineID: l1.ID, CallID: "diff-call", Direction: "in", Peer: "+1", State: "ended", StartedAt: ts})
	_, _ = st.UpsertCall(CallRecord{ID: "C4", LineID: l2.ID, CallID: "diff-call", Direction: "in", Peer: "+9", State: "failed", StartedAt: ts})

	// Identical + differing sms_parts across L1 and L2
	simHash := iccidSHA256Hex(l1.ICCID)
	_, _ = st.db.Exec(`INSERT INTO sms_parts (line_id, sim, message_id, sender, ref, total, seq, content, received_at) VALUES
		(?, ?, 'p-dup', '100', 1, 2, 1, 'hi', 100),
		(?, ?, 'p-dup', '100', 1, 2, 1, 'hi', 100),
		(?, ?, 'p-diff', '100', 2, 2, 1, 'A', 200),
		(?, ?, 'p-diff', '100', 2, 2, 1, 'B', 200)`,
		l1.ID, simHash, l2.ID, simHash, l1.ID, simHash, l2.ID, simHash)
	_ = l4
	_ = st.Close()

	// Preflight check (read-only)
	pf, err := PreflightV1ToV2(ctx, srcPath, PreflightOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(pf.PolicyConflicts) != 1 || pf.PolicyConflicts[0].ICCID != l1.ICCID {
		t.Fatalf("expected policy conflict for %s, got %+v", l1.ICCID, pf.PolicyConflicts)
	}
	if len(pf.UnassignedLines) != 1 || pf.UnassignedLines[0] != "L3" {
		t.Fatalf("expected L3 unassigned, got %+v", pf.UnassignedLines)
	}
	if len(pf.StrategyAWaitingCards) != 2 {
		t.Fatalf("expected 2 Strategy A waiting cards (L1 unmapped US + L4 empty proxy_id), got %+v", pf.StrategyAWaitingCards)
	}
	if len(pf.SIMHashChecks) != 2 || !pf.SIMHashChecks[0].Matches || !pf.SIMHashChecks[1].Matches {
		t.Fatalf("expected SHA-256 sim_id checks matching, got %+v", pf.SIMHashChecks)
	}

	// Negative test: injecting duplicate L1 provenance must fail & roll back.
	workBad := t.TempDir()
	if _, err := DryRunMigrateOnCopy(ctx, srcPath, workBad, MigrateOptions{
		TestHookBeforeReconcile: func(tx *sql.Tx) error {
			_, err := tx.Exec(`INSERT INTO migration_provenance (entity_type, legacy_line_id, legacy_row_id, target_table, target_id, disposition, created_at) VALUES ('call','L1','C1','calls','C1','migrated',1)`)
			return err
		},
	}); err == nil {
		t.Fatal("expected duplicate provenance injection to fail")
	}

	// Full copy migration dry-run
	workDir := t.TempDir()
	upgradeTime := time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)
	res, err := DryRunMigrateOnCopy(ctx, srcPath, workDir, MigrateOptions{
		ImageDigest: "sha256:stage1test",
		Now:         func() time.Time { return upgradeTime },
	})
	if err != nil {
		t.Fatalf("DryRunMigrateOnCopy failed: %v", err)
	}
	if res.IntegrityCheck != "ok" || res.ForeignKeyViolations != 0 {
		t.Fatalf("unexpected integrity=%s fk=%d", res.IntegrityCheck, res.ForeignKeyViolations)
	}
	if len(res.V2IndexesVerified) != 9 {
		t.Fatalf("expected 9 idx_v2_* indexes verified, got %v", res.V2IndexesVerified)
	}
	// Verify reconciliation numbers: calls old=4, migrated=1, dedup=2, conflict=1
	var foundCall, foundPart bool
	for _, rc := range res.Reconciliation {
		if rc.Entity == "call" {
			foundCall = true
			if rc.OldCount != 4 || rc.Migrated != 1 || rc.DedupMerged != 2 || rc.ConflictArchived != 1 || rc.MainTableRows != 2 || rc.ArchiveTableRows != 1 {
				t.Fatalf("unexpected call reconciliation: %+v", rc)
			}
		}
		if rc.Entity == "sms_part" {
			foundPart = true
			if rc.OldCount != 4 || rc.Migrated != 1 || rc.DedupMerged != 2 || rc.ConflictArchived != 1 || rc.MainTableRows != 2 || rc.ArchiveTableRows != 1 {
				t.Fatalf("unexpected sms_part reconciliation: %+v", rc)
			}
		}
	}
	if !foundCall || !foundPart {
		t.Fatalf("missing call/sms_part reconciliation entries: %+v", res.Reconciliation)
	}

	// Verify backup permissions 0600 and source DB remains v1_full
	info, err := os.Stat(res.BackupPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected backup mode 0600, got %v err=%v", info.Mode().Perm(), err)
	}
	srcInsp, err := InspectDatabaseReadOnly(ctx, srcPath)
	if err != nil || srcInsp.Kind != DBKindV1Full {
		t.Fatalf("source DB was altered! kind=%s err=%v", srcInsp.Kind, err)
	}

	// Verify post-upgrade delta export + rollback drill
	v2DB, err := OpenV2(res.WorkDBPath)
	if err != nil {
		t.Fatal(err)
	}
	afterUpgrade := upgradeTime.Add(5 * time.Minute).UnixMilli()
	if _, err := v2DB.db.Exec(`INSERT INTO messages (id, card_iccid, direction, peer, body, status, read, incomplete, created_at) VALUES ('m-post','89000000000000000001','in','+1','post-upgrade','received',0,0,?)`, afterUpgrade); err != nil {
		t.Fatal(err)
	}
	_ = v2DB.Close()

	drill, err := RollbackDrill(ctx, res.WorkDBPath, res.BackupPath, filepath.Join(workDir, "rollback"), upgradeTime)
	if err != nil {
		t.Fatal(err)
	}
	if drill.BackupIntegrity != "ok" || drill.BackupKind != DBKindV1Full || len(drill.Delta.NewMessages) != 1 {
		t.Fatalf("unexpected rollback drill: %+v", drill)
	}
}

func TestEarlyV1DirectUpgrade(t *testing.T) {
	ctx := context.Background()
	srcPath := filepath.Join(t.TempDir(), "early.db")
	db, err := sql.Open("sqlite", srcPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(earlyV1SchemaSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO lines (id,name,enabled,reader_port,iccid,sip_username,sip_password,created_at,updated_at) VALUES ('L1','Old',1,'1-9','89000000000000000009','1001','pw',1,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO messages (id,line_id,direction,peer,body,status,read,created_at) VALUES ('m1','L1','in','+123','hi','received',0,10)`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	insp, err := InspectDatabaseReadOnly(ctx, srcPath)
	if err != nil || insp.Kind != DBKindV1Early {
		t.Fatalf("expected v1_early, got %+v err=%v", insp, err)
	}
	res, err := DryRunMigrateOnCopy(ctx, srcPath, t.TempDir(), MigrateOptions{})
	if err != nil {
		t.Fatalf("early v1 upgrade failed: %v", err)
	}
	if res.IntegrityCheck != "ok" {
		t.Fatalf("expected ok integrity, got %s", res.IntegrityCheck)
	}
}
