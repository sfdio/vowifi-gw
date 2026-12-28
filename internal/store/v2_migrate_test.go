package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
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
	r2, err := v2.UpsertReader(Reader{USBPath: "1-9", SlotNo: 1, ReaderName: "AK9563 00 01", DefaultIMEI: "354912000000024"})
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

	// Full copy migration dry-run (explicitly confirming L1/L2 history for dedup/conflict test)
	workDir := t.TempDir()
	upgradeTime := time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)
	res, err := DryRunMigrateOnCopy(ctx, srcPath, workDir, MigrateOptions{
		PreflightOptions: PreflightOptions{ConfirmedHistoryLines: []string{"L1", "L2"}},
		ImageDigest:      "sha256:stage1test",
		Now:              func() time.Time { return upgradeTime },
	})
	if err != nil {
		t.Fatalf("DryRunMigrateOnCopy failed: %v", err)
	}
	if res.IntegrityCheck != "ok" || res.ForeignKeyViolations != 0 {
		t.Fatalf("unexpected integrity=%s fk=%d", res.IntegrityCheck, res.ForeignKeyViolations)
	}
	if len(res.V2IndexesVerified) != 11 {
		t.Fatalf("expected 11 idx_v2_* indexes verified (incl. idx_v2_sip_sms_del_state_next and idx_v2_messages_in_card_persisted), got %v", res.V2IndexesVerified)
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

func seedBasicV1DB(t *testing.T, path string) {
	t.Helper()
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateLine(Line{ID: "L1", Name: "A", ReaderPort: "1-9", ICCID: "89000000000000000001", SIPUsername: "1001", SIPPassword: "pw1", IMEI: "354912000000016", UserAgent: "CardUA-A"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateLine(Line{ID: "L2", Name: "B", ReaderPort: "1-12", ICCID: "89000000000000000002", SIPUsername: "1002", SIPPassword: "pw2"}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
}

func TestDryRunWorkdirIsolationSameDirAndActiveWAL(t *testing.T) {
	ctx := context.Background()
	srcDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "sample.db")
	seedBasicV1DB(t, srcPath)

	// Keep an open WAL writer with a committed row to verify online backup consistency.
	live, err := Open(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := live.SaveMessage(Message{ID: "wal-live", LineID: "L1", Direction: "in", Peer: "+1", Body: "committed-in-wal", Status: "received", CreatedAt: time.UnixMilli(100)}); err != nil {
		t.Fatal(err)
	}
	beforeBytes, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatal(err)
	}

	// CLI-2: workDir == srcDir must be rejected without touching srcPath.
	if _, err := DryRunMigrateOnCopy(ctx, srcPath, srcDir, MigrateOptions{}); err == nil {
		t.Fatal("expected same-directory dry-run to be rejected")
	}
	afterSameDir, err := os.ReadFile(srcPath)
	if err != nil || string(afterSameDir) != string(beforeBytes) {
		t.Fatalf("source DB changed on rejected same-dir dry-run")
	}

	// CLI-1: pre-existing sibling file in workDir must stay untouched with original mode.
	reused := t.TempDir()
	other := filepath.Join(reused, "sample.db")
	seedBasicV1DB(t, other)
	if err := os.Chmod(other, 0o644); err != nil {
		t.Fatal(err)
	}
	// CLI-3: plant stale -wal/-shm belonging to a prior run inside reused workDir.
	staleStage := filepath.Join(t.TempDir(), "stale.db")
	seedBasicV1DB(t, staleStage)
	sdb, err := Open(staleStage)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = sdb.SaveMessage(Message{ID: "prev", LineID: "L1", Direction: "in", Peer: "+9", Body: "stale-wal-row", Status: "received", CreatedAt: time.UnixMilli(2)})
	for _, sfx := range []string{"", "-wal", "-shm"} {
		if raw, rErr := os.ReadFile(staleStage + sfx); rErr == nil {
			_ = os.WriteFile(other+sfx, raw, 0o644)
		}
	}
	_ = sdb.Close()
	otherOrig, err := os.ReadFile(other)
	if err != nil {
		t.Fatal(err)
	}

	res, err := DryRunMigrateOnCopy(ctx, srcPath, reused, MigrateOptions{})
	if err != nil {
		t.Fatalf("isolated dry-run on reused dir failed: %v", err)
	}
	_ = live.Close()

	// Verify existing file and its mode were untouched.
	info, err := os.Stat(other)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("existing file mode changed: %v err=%v", info.Mode().Perm(), err)
	}
	if got, _ := os.ReadFile(other); string(got) != string(otherOrig) {
		t.Fatal("existing file in reused workDir was modified")
	}
	// Verify new isolated copy captured live WAL row and did NOT inherit stale 'prev'.
	ro, err := openReadOnlySQLite(ctx, res.WorkDBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	var liveCnt, prevCnt int
	_ = ro.QueryRow(`SELECT COUNT(*) FROM messages WHERE id='wal-live'`).Scan(&liveCnt)
	_ = ro.QueryRow(`SELECT COUNT(*) FROM messages WHERE id='prev'`).Scan(&prevCnt)
	if liveCnt != 1 || prevCnt != 0 {
		t.Fatalf("expected liveCnt=1 prevCnt=0, got liveCnt=%d prevCnt=%d", liveCnt, prevCnt)
	}
}

func TestOpenRejectsUnknownDBReadOnly(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "unrelated.db")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE inventory(id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	before, err := InspectDatabaseReadOnly(ctx, p)
	if err != nil || before.Kind != DBKindUnknown {
		t.Fatalf("expected unknown before open, got %+v err=%v", before, err)
	}
	if s, err := Open(p); err == nil {
		_ = s.Close()
		t.Fatal("Store.Open must reject unknown DB")
	}
	if v2, err := OpenV2(p); err == nil {
		_ = v2.Close()
		t.Fatal("OpenV2 must reject unknown DB")
	}
	after, err := InspectDatabaseReadOnly(ctx, p)
	if err != nil || after.Kind != before.Kind || after.JournalMode != before.JournalMode {
		t.Fatalf("unknown DB was mutated: before=%+v after=%+v err=%v", before, after, err)
	}
}

func TestHistoricalCardSwapOwnershipAttribution(t *testing.T) {
	ctx := context.Background()
	const ca = "89000000000000000001"
	const cb = "89000000000000000002"
	p := filepath.Join(t.TempDir(), "swap.db")
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateLine(Line{ID: "L1", Name: "A", ReaderPort: "1-9", ICCID: ca, SIPUsername: "1001", SIPPassword: "pw1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateLine(Line{ID: "L2", Name: "B", ReaderPort: "1-12", ICCID: cb, SIPUsername: "1002", SIPPassword: "pw2"}); err != nil {
		t.Fatal(err)
	}
	_, _, _ = st.SaveMessage(Message{ID: "m-joined", LineID: "L1", Direction: "in", Peer: "100", Body: "old", Status: "received", DedupKey: "joined-a", CreatedAt: time.UnixMilli(1)})
	_, _, _ = st.SaveMessage(Message{ID: "m-plain", LineID: "L1", Direction: "in", Peer: "100", Body: "plain", Status: "received", CreatedAt: time.UnixMilli(2)})
	_, _ = st.UpsertCall(CallRecord{ID: "c-l1", LineID: "L1", CallID: "cid-1", Direction: "in", Peer: "100", State: "ended", StartedAt: time.UnixMilli(3)})
	_, err = st.db.Exec(`INSERT INTO sms_parts(line_id,sim,message_id,sender,ref,total,seq,content,received_at,assembled_id) VALUES
		('L1',?,'p1','100',1,2,1,'o',1,'joined-a'),
		('L1',?,'p2','100',1,2,2,'ld',1,'joined-a'),
		('L1',?,'p3','100',2,2,1,'pending',2,''),
		('L1','deadbeefunknownhash','p4','100',3,2,1,'unk',3,'')`,
		iccidSHA256Hex(ca), iccidSHA256Hex(ca), iccidSHA256Hex(ca))
	if err != nil {
		t.Fatal(err)
	}
	// Simulate card swap: L1 now holds B, L2 holds A.
	if _, err := st.db.Exec(`UPDATE lines SET iccid=CASE WHEN id='L1' THEN ? ELSE ? END`, cb, ca); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	res, err := DryRunMigrateOnCopy(ctx, p, t.TempDir(), MigrateOptions{})
	if err != nil {
		t.Fatalf("migration failed: %v", err)
	}
	ro, err := openReadOnlySQLite(ctx, res.WorkDBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	var wrongParts, wrongMsgs, wrongCalls int
	_ = ro.QueryRow(`SELECT COUNT(*) FROM sms_parts WHERE card_iccid=?`, cb).Scan(&wrongParts)
	_ = ro.QueryRow(`SELECT COUNT(*) FROM messages WHERE card_iccid=?`, cb).Scan(&wrongMsgs)
	_ = ro.QueryRow(`SELECT COUNT(*) FROM calls WHERE card_iccid=?`, cb).Scan(&wrongCalls)
	if wrongParts != 0 || wrongMsgs != 0 || wrongCalls != 0 {
		t.Fatalf("contrary-SIM history leaked to current card B: parts=%d msgs=%d calls=%d", wrongParts, wrongMsgs, wrongCalls)
	}
	var joinedOwner, plainOwner, callOwner, unkPartOwner string
	_ = ro.QueryRow(`SELECT card_iccid FROM messages WHERE id='m-joined'`).Scan(&joinedOwner)
	_ = ro.QueryRow(`SELECT card_iccid FROM messages WHERE id='m-plain'`).Scan(&plainOwner)
	_ = ro.QueryRow(`SELECT card_iccid FROM calls WHERE id='c-l1'`).Scan(&callOwner)
	_ = ro.QueryRow(`SELECT card_iccid FROM sms_parts WHERE message_id='p4'`).Scan(&unkPartOwner)
	if joinedOwner != ca || plainOwner != "unassigned:L1" || callOwner != "unassigned:L1" || unkPartOwner != "unassigned:L1" {
		t.Fatalf("unexpected owners: joined=%q plain=%q call=%q unkPart=%q", joinedOwner, plainOwner, callOwner, unkPartOwner)
	}
}

func TestReconcileRejectsSemanticCorruption(t *testing.T) {
	ctx := context.Background()
	const ca = "89000000000000000001"
	p := filepath.Join(t.TempDir(), "reconcile.db")
	seedBasicV1DB(t, p)
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = st.SaveMessage(Message{ID: "m1", LineID: "L1", Direction: "in", Peer: "100", Body: "old", Status: "received", DedupKey: "joined-a", CreatedAt: time.UnixMilli(1)})
	_, _, _ = st.SaveMessage(Message{ID: "m2", LineID: "L2", Direction: "in", Peer: "101", Body: "new", Status: "received", DedupKey: "joined-b", CreatedAt: time.UnixMilli(2)})
	_, _ = st.db.Exec(`INSERT INTO sms_parts(line_id,sim,message_id,sender,ref,total,seq,content,received_at,assembled_id) VALUES ('L1',?,'p1','100',1,2,1,'o',1,'joined-a')`, iccidSHA256Hex(ca))
	_ = st.Close()

	for _, tc := range []struct{ name, q string }{
		{"WrongTarget", "UPDATE migration_provenance SET target_id='m2' WHERE entity_type='message' AND legacy_row_id='m1'"},
		{"DifferentOwner", "UPDATE messages SET card_iccid=(SELECT iccid FROM legacy_lines_v1 WHERE id='L2') WHERE id='m1'"},
		{"BrokenLink", "UPDATE sms_parts SET assembled_id='missing' WHERE message_id='p1'"},
		{"MissingSIP", "UPDATE sip_extensions SET password='' WHERE legacy_line_id='L1'"},
		{"ChangedPolicy", "UPDATE sim_cards SET auto_start=1 WHERE iccid=(SELECT iccid FROM legacy_lines_v1 WHERE id='L1')"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			injected := false
			_, err := DryRunMigrateOnCopy(ctx, p, t.TempDir(), MigrateOptions{
				TestHookBeforeReconcile: func(tx *sql.Tx) error {
					res, e := tx.Exec(tc.q)
					if e != nil {
						return e
					}
					n, _ := res.RowsAffected()
					injected = n == 1
					return nil
				},
			})
			if !injected {
				t.Fatal("fixture did not modify exactly one row")
			}
			if err == nil {
				t.Fatalf("expected reconciliation failure for %s", tc.name)
			}
		})
	}
}

func TestRollbackDrillRejectsWrongBackupAndDeltaExportCompleteness(t *testing.T) {
	ctx := context.Background()
	const ca = "89000000000000000001"
	src := filepath.Join(t.TempDir(), "src.db")
	seedBasicV1DB(t, src)
	upgradeTime := time.Date(2026, 12, 24, 3, 0, 0, 0, time.UTC)
	res, err := DryRunMigrateOnCopy(ctx, src, t.TempDir(), MigrateOptions{Now: func() time.Time { return upgradeTime }})
	if err != nil {
		t.Fatal(err)
	}

	other := filepath.Join(t.TempDir(), "other.db")
	seedBasicV1DB(t, other)
	odb, err := sql.Open("sqlite", other)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = odb.Exec(`UPDATE lines SET name='DIFFERENT' WHERE id='L1'`)
	_ = odb.Close()
	if _, err := RollbackDrill(ctx, res.WorkDBPath, other, t.TempDir(), upgradeTime); err == nil {
		t.Fatal("expected different v1 backup to be rejected")
	}
	if _, err := RollbackDrill(ctx, res.WorkDBPath, res.WorkDBPath, t.TempDir(), upgradeTime); err == nil {
		t.Fatal("expected v2 DB as backup to be rejected")
	}

	// Verify inclusive >= T delta export, call timestamps, open sms_parts, redacted extensions, and country_exits.
	x := upgradeTime.UnixMilli()
	v2, err := OpenV2(res.WorkDBPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = v2.db.Exec(`INSERT INTO messages (id,card_iccid,direction,peer,body,status,created_at) VALUES ('same',?,'in','100','same-ms','received',?),('later',?,'in','100','later','received',?)`, ca, x, ca, x+1)
	_, _ = v2.db.Exec(`INSERT INTO calls(id,card_iccid,call_id,direction,peer,state,started_at,answered_at,ended_at,duration_sec) VALUES ('c1',?,'c1','in','100','ended',?,?,?,10)`, ca, x, x+2, x+10002)
	_, _ = v2.db.Exec(`INSERT INTO sms_parts(card_iccid,sim,message_id,sender,ref,total,seq,content,received_at,assembled_id) VALUES (?,?,'open-p1','100',9,2,1,'part1',?,'')`, ca, ca, x)
	_, _ = v2.db.Exec(`INSERT INTO proxies(id,name,protocol,outbound_json,created_at,updated_at) VALUES ('px1','US','socks5','{}',?,?)`, x, x)
	_, _ = v2.db.Exec(`INSERT INTO country_exits(country_code,proxy_id,updated_at) VALUES ('us','px1',?)`, x)
	_ = v2.Close()

	delta, err := ExportDeltaSince(ctx, res.WorkDBPath, time.UnixMilli(x))
	if err != nil {
		t.Fatal(err)
	}
	if len(delta.NewMessages) != 2 {
		t.Fatalf("expected 2 inclusive messages, got %d", len(delta.NewMessages))
	}
	if len(delta.NewCalls) != 1 || delta.NewCalls[0]["answered_at"] == nil || delta.NewCalls[0]["ended_at"] == nil {
		t.Fatalf("expected call with answered_at and ended_at, got %+v", delta.NewCalls)
	}
	if len(delta.OpenSMSParts) != 1 || len(delta.UpdatedExtensions) == 0 || len(delta.UpdatedCountryExits) != 1 {
		t.Fatalf("incomplete delta export: openParts=%d exts=%d exits=%d", len(delta.OpenSMSParts), len(delta.UpdatedExtensions), len(delta.UpdatedCountryExits))
	}
	if _, leaked := delta.UpdatedExtensions[0]["password"]; leaked {
		t.Fatal("delta export must redact SIP password")
	}
}

func TestReaderAndCardRefreshPreservesUserPolicyAndMigrationReaderIsolation(t *testing.T) {
	ctx := context.Background()
	src := filepath.Join(t.TempDir(), "src.db")
	seedBasicV1DB(t, src)
	res, err := DryRunMigrateOnCopy(ctx, src, t.TempDir(), MigrateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	v2, err := OpenV2(res.WorkDBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()

	// Migrated reader must NOT copy L1's IMEI or User-Agent.
	rdr, err := v2.GetReaderByKey("usb:1-9#0")
	if err != nil {
		t.Fatal(err)
	}
	if rdr.DefaultIMEI == "354912000000016" || rdr.DefaultUserAgent != "" {
		t.Fatalf("migration leaked card identity onto reader: %+v", rdr)
	}

	// Reader refresh preserves DefaultUserAgent and DefaultIMEI; UpdateReaderConfig clears explicitly.
	r1, err := v2.UpsertReader(Reader{USBPath: "1-20", DefaultIMEI: "354912000000016", DefaultUserAgent: "Reader-A"})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := v2.UpsertReader(Reader{USBPath: "1-20", ReaderName: "Enumerated"})
	if err != nil {
		t.Fatal(err)
	}
	if r1.ID != r2.ID || r2.DefaultIMEI != "354912000000016" || r2.DefaultUserAgent != "Reader-A" {
		t.Fatalf("reader rediscovery clobbered defaults: %+v", r2)
	}
	empty := ""
	r3, err := v2.UpdateReaderConfig(r1.ID, ReaderConfigPatch{DefaultUserAgent: &empty})
	if err != nil || r3.DefaultUserAgent != "" || r3.DefaultIMEI != "354912000000016" {
		t.Fatalf("explicit clear failed: %+v err=%v", r3, err)
	}

	// Card rediscovery updates observation only and preserves policy.
	const iccid = "89000000000000000099"
	if _, err := v2.UpsertSimCard(SimCard{ICCID: iccid, Name: "Card99", AutoStart: true, ProxyMode: "proxy", ProxyID: "px", PolicyVersion: 7}); err != nil {
		t.Fatal(err)
	}
	if _, err := v2.UpsertSimCard(SimCard{ICCID: iccid, LastReaderID: r1.ID, SPN: "TestSPN"}); err != nil {
		t.Fatalf("card rediscovery failed: %v", err)
	}
	c, err := v2.GetSimCard(iccid)
	if err != nil {
		t.Fatal(err)
	}
	if !c.AutoStart || c.PolicyVersion != 7 || c.ProxyID != "px" || c.Name != "Card99" || c.LastReaderID != r1.ID || c.SPN != "TestSPN" {
		t.Fatalf("card rediscovery altered policy or skipped observation: %+v", c)
	}
}

func TestCrossVersionConcatSMSMigrationAndReplay(t *testing.T) {
	ctx := context.Background()
	const ca = "89000000000000000001"
	src := filepath.Join(t.TempDir(), "concat.db")
	seedBasicV1DB(t, src)
	st, err := Open(src)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 24, 4, 0, 0, 0, time.UTC)
	simHash := iccidSHA256Hex(ca)
	r1, err := st.SaveSMSPart(ctx, SMSPart{
		LineID: "L1", SIM: simHash, MessageID: "seg-1", Sender: "+15551234",
		At: now.Format(time.RFC3339), RefBits: 8, Ref: 7, Total: 2, Seq: 1, Content: "Hello ",
	}, now, nil, ConcatTimeout(time.Hour))
	if err != nil || len(r1.Messages) != 0 {
		t.Fatalf("expected open part 1, got %+v err=%v", r1, err)
	}
	_ = st.Close()

	mig, err := DryRunMigrateOnCopy(ctx, src, t.TempDir(), MigrateOptions{})
	if err != nil {
		t.Fatalf("migration failed: %v", err)
	}
	v2, err := OpenV2(mig.WorkDBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()

	p2 := SMSPart{
		CardICCID: ca, SIM: simHash, MessageID: "seg-2", Sender: "+15551234",
		At: now.Add(time.Second).Format(time.RFC3339), RefBits: 8, Ref: 7, Total: 2, Seq: 2, Content: "World!",
	}
	r2, err := v2.SaveSMSPart(ctx, p2, now.Add(time.Second), nil, ConcatTimeout(time.Hour))
	if err != nil || len(r2.Messages) != 1 || r2.Messages[0].Body != "Hello World!" {
		t.Fatalf("expected assembled cross-version SMS, got %+v err=%v", r2, err)
	}
	// Replay part 2: must NOT produce a duplicate message.
	r3, err := v2.SaveSMSPart(ctx, p2, now.Add(2*time.Second), nil, ConcatTimeout(time.Hour))
	if err != nil || len(r3.Messages) != 0 {
		t.Fatalf("expected replay suppressed, got %+v err=%v", r3, err)
	}
	var cnt int
	if err := v2.db.QueryRow(`SELECT COUNT(*) FROM messages WHERE card_iccid=?`, ca).Scan(&cnt); err != nil || cnt != 1 {
		t.Fatalf("expected exactly 1 assembled message, got %d err=%v", cnt, err)
	}
}

func TestEarlyV1UnconfirmedHistoryIsolatedAndConfirmable(t *testing.T) {
	ctx := context.Background()
	const ca = "89000000000000000001"
	const cb = "89000000000000000002"
	p := filepath.Join(t.TempDir(), "early-swap.db")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(earlyV1SchemaSQL); err != nil {
		t.Fatal(err)
	}
	_, _ = db.Exec(`INSERT INTO lines(id,name,iccid,reader_port,sip_username,sip_password,created_at,updated_at) VALUES ('L1','Mock',?,'1-9','1001','demo',1,1)`, ca)
	_, _ = db.Exec(`INSERT INTO messages(id,line_id,direction,peer,body,status,created_at) VALUES ('mA','L1','in','123','only-A','received',2)`)
	_, _ = db.Exec(`INSERT INTO calls(id,line_id,call_id,direction,peer,state,started_at) VALUES ('cA','L1','old','in','123','ended',2)`)
	_, _ = db.Exec(`UPDATE lines SET iccid=?,updated_at=3 WHERE id='L1'`, cb)
	_ = db.Close()

	// Default migration isolates unverified history and surfaces it in preflight.
	res, err := DryRunMigrateOnCopy(ctx, p, t.TempDir(), MigrateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Preflight.UnconfirmedHistory) != 1 || res.Preflight.UnconfirmedHistory[0].Messages != 1 || res.Preflight.UnconfirmedHistory[0].Calls != 1 {
		t.Fatalf("expected UnconfirmedHistory report for L1, got %+v", res.Preflight.UnconfirmedHistory)
	}
	v2, err := OpenV2(res.WorkDBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()
	var mOwner, cOwner string
	_ = v2.db.QueryRow(`SELECT card_iccid FROM messages WHERE id='mA'`).Scan(&mOwner)
	_ = v2.db.QueryRow(`SELECT card_iccid FROM calls WHERE id='cA'`).Scan(&cOwner)
	if mOwner != "unassigned:L1" || cOwner != "unassigned:L1" {
		t.Fatalf("unconfirmed early history leaked to %q / %q", mOwner, cOwner)
	}

	// Explicit confirmation assigns unverified history when no contrary SIM evidence exists.
	resConf, err := DryRunMigrateOnCopy(ctx, p, t.TempDir(), MigrateOptions{
		PreflightOptions: PreflightOptions{ConfirmedHistoryLines: []string{"L1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	vc, err := OpenV2(resConf.WorkDBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer vc.Close()
	_ = vc.db.QueryRow(`SELECT card_iccid FROM messages WHERE id='mA'`).Scan(&mOwner)
	if mOwner != cb {
		t.Fatalf("expected confirmed owner %s, got %s", cb, mOwner)
	}
}

func TestMultiSlotMigrationSeparatesSlotsAndFlagsUnparseable(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "multislot.db")
	seedBasicV1DB(t, p)
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db.Exec(`UPDATE lines SET reader_port='1-9', reader_name=CASE WHEN id='L1' THEN 'Dual 00 00' ELSE 'Dual 00 01' END`)
	_ = db.Close()

	res, err := DryRunMigrateOnCopy(ctx, p, t.TempDir(), MigrateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	v2, err := OpenV2(res.WorkDBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()
	var readers, distinctLinks int
	_ = v2.db.QueryRow(`SELECT COUNT(*) FROM readers`).Scan(&readers)
	_ = v2.db.QueryRow(`SELECT COUNT(DISTINCT last_reader_id) FROM sim_cards`).Scan(&distinctLinks)
	if readers != 2 || distinctLinks != 2 {
		t.Fatalf("expected 2 distinct readers/links, got readers=%d links=%d", readers, distinctLinks)
	}

	// Unparseable non-empty sibling names must be flagged ambiguous.
	pAmb := filepath.Join(t.TempDir(), "amb.db")
	seedBasicV1DB(t, pAmb)
	adb, err := sql.Open("sqlite", pAmb)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = adb.Exec(`UPDATE lines SET reader_port='1-9', reader_name=CASE WHEN id='L1' THEN 'CustomA' ELSE 'CustomB' END`)
	_ = adb.Close()
	resAmb, err := DryRunMigrateOnCopy(ctx, pAmb, t.TempDir(), MigrateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(resAmb.Preflight.AmbiguousReaders) != 2 {
		t.Fatalf("expected 2 ambiguous readers flagged, got %+v", resAmb.Preflight.AmbiguousReaders)
	}
}

func TestCrossUpgradeConcatSMSVisibleInRollbackDelta(t *testing.T) {
	ctx := context.Background()
	const ca = "89000000000000000001"
	p := filepath.Join(t.TempDir(), "cross.db")
	seedBasicV1DB(t, p)
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	part := SMSPart{LineID: "L1", SIM: iccidSHA256Hex(ca), MessageID: "p1", Sender: "123", At: at.Add(-time.Second).Format(time.RFC3339), RefBits: 8, Ref: 17, Total: 2, Seq: 1, Content: "hello "}
	if _, err := st.SaveSMSPart(ctx, part, at.Add(-time.Second), nil, ConcatTimeout(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	res, err := DryRunMigrateOnCopy(ctx, p, t.TempDir(), MigrateOptions{Now: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	v2, err := OpenV2(res.WorkDBPath)
	if err != nil {
		t.Fatal(err)
	}
	part.LineID = ""
	part.CardICCID = ca
	part.MessageID = "p2"
	part.Seq = 2
	part.Content = "world"
	part.At = at.Add(time.Second).Format(time.RFC3339)
	b, err := v2.SaveSMSPart(ctx, part, at.Add(time.Second), nil, ConcatTimeout(time.Hour))
	if err != nil || len(b.Messages) != 1 {
		t.Fatalf("expected 1 assembled message, got %+v err=%v", b, err)
	}
	_ = v2.Close()

	drill, err := RollbackDrill(ctx, res.WorkDBPath, res.BackupPath, t.TempDir(), res.MigratedAt)
	if err != nil {
		t.Fatal(err)
	}
	if len(drill.Delta.NewMessages) != 1 || drill.Delta.NewMessages[0]["body"] != "hello world" {
		t.Fatalf("expected cross-upgrade message in rollback delta, got %+v", drill.Delta.NewMessages)
	}
	if drill.Delta.NewMessages[0]["persisted_at"] == nil {
		t.Fatalf("expected persisted_at populated, got %+v", drill.Delta.NewMessages[0])
	}
}

func TestArchiveCardAutoStartBlockedOnBothAPIsAndDDL(t *testing.T) {
	v2, err := OpenV2(filepath.Join(t.TempDir(), "arch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()
	c, err := v2.UpsertSimCard(SimCard{ICCID: "unassigned:L1", ArchivedUnassigned: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v2.SetCardAutoStartChecked(c.ICCID, true, c.PolicyVersion); err == nil {
		t.Fatal("SetCardAutoStartChecked allowed archived card auto_start")
	}
	yes := true
	if _, err := v2.UpdateSimCardPolicy(c.ICCID, c.PolicyVersion, SimCardPolicyPatch{AutoStart: &yes}); err == nil {
		t.Fatal("UpdateSimCardPolicy allowed archived card auto_start")
	}
	got, err := v2.GetSimCard(c.ICCID)
	if err != nil || got.AutoStart || got.PolicyVersion != c.PolicyVersion {
		t.Fatalf("archived card altered on rejected policy patch: %+v err=%v", got, err)
	}
	if _, err := v2.db.Exec(`UPDATE sim_cards SET auto_start=1 WHERE iccid='unassigned:L1'`); err == nil {
		t.Fatal("DDL CHECK constraint failed to block archived auto_start")
	}
}

func TestPartialFakeSchemaRejectedReadOnly(t *testing.T) {
	ctx := context.Background()
	for _, ver := range []string{"v1", "v2"} {
		t.Run(ver, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "fake.db")
			db, err := sql.Open("sqlite", p)
			if err != nil {
				t.Fatal(err)
			}
			if ver == "v1" {
				_, err = db.Exec(`CREATE TABLE lines(id INTEGER PRIMARY KEY, note TEXT)`)
			} else {
				_, err = db.Exec(`CREATE TABLE readers(id INTEGER PRIMARY KEY); CREATE TABLE sim_cards(id INTEGER PRIMARY KEY)`)
			}
			if err != nil {
				t.Fatal(err)
			}
			_ = db.Close()

			before, err := InspectDatabaseReadOnly(ctx, p)
			if err != nil || before.Kind != DBKindUnknown {
				t.Fatalf("expected unknown classification for partial %s, got %+v err=%v", ver, before, err)
			}
			if ver == "v1" {
				if s, oErr := Open(p); oErr == nil {
					_ = s.Close()
					t.Fatal("Store.Open accepted partial v1 schema")
				}
			} else {
				if s, oErr := OpenV2(p); oErr == nil {
					_ = s.Close()
					t.Fatal("OpenV2 accepted partial v2 schema")
				}
			}
			after, err := InspectDatabaseReadOnly(ctx, p)
			if err != nil || len(before.Tables) != len(after.Tables) || before.JournalMode != after.JournalMode {
				t.Fatalf("partial %s schema was mutated: before=%+v after=%+v err=%v", ver, before, after, err)
			}
		})
	}
}

func TestReconcileRejectsSMSPartPayloadAndMetadataCorruption(t *testing.T) {
	ctx := context.Background()
	const ca = "89000000000000000001"
	p := filepath.Join(t.TempDir(), "payload.db")
	seedBasicV1DB(t, p)
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO sms_parts(line_id,sim,message_id,sender,sender_key,ref,total,seq,content,received_at,alphabet,payload,lang_lock,lang_shift,ambiguous) VALUES ('L1',?,'p1','123','123',17,2,1,'A',1,'ucs2',x'0041',-1,-1,0)`, iccidSHA256Hex(ca))
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	for _, tc := range []struct{ name, q string }{
		{"payload", "UPDATE sms_parts SET payload=x'0042' WHERE message_id='p1'"},
		{"alphabet", "UPDATE sms_parts SET alphabet='gsm7' WHERE message_id='p1'"},
		{"lang_lock", "UPDATE sms_parts SET lang_lock=1 WHERE message_id='p1'"},
		{"sender_key", "UPDATE sms_parts SET sender_key='other' WHERE message_id='p1'"},
		{"ambiguous", "UPDATE sms_parts SET ambiguous=1 WHERE message_id='p1'"},
		{"received_at", "UPDATE sms_parts SET received_at=999 WHERE message_id='p1'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DryRunMigrateOnCopy(ctx, p, t.TempDir(), MigrateOptions{
				TestHookBeforeReconcile: func(tx *sql.Tx) error {
					_, e := tx.Exec(tc.q)
					return e
				},
			}); err == nil {
				t.Fatalf("expected reconciliation rejection for %s mutation", tc.name)
			}
		})
	}
}

func TestV2SaveSMSPartRejectsContradictorySIMOwner(t *testing.T) {
	ctx := context.Background()
	const ca = "89000000000000000001"
	const cb = "89000000000000000002"
	v2, err := OpenV2(filepath.Join(t.TempDir(), "owner.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()
	_, _ = v2.UpsertSimCard(SimCard{ICCID: ca})
	_, _ = v2.UpsertSimCard(SimCard{ICCID: cb})
	_, err = v2.SaveSMSPart(ctx, SMSPart{
		CardICCID: cb, SIM: iccidSHA256Hex(ca), Sender: "123", RefBits: 8, Ref: 12, Total: 2, Seq: 1, MessageID: "a-1", Content: "sample",
	}, time.Now().UTC(), nil)
	if !errors.Is(err, ErrSIMOwnerMismatch) {
		t.Fatalf("expected ErrSIMOwnerMismatch, got %v", err)
	}
	var cnt int
	_ = v2.db.QueryRow(`SELECT COUNT(*) FROM sms_parts`).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("expected 0 parts persisted, got %d", cnt)
	}
}

func TestV2SaveSMSPartCanonicalizesEquivalentSIMForms(t *testing.T) {
	ctx := context.Background()
	const card = "89000000000000000001"
	h := iccidSHA256Hex(card)
	when := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct{ name, sim string }{
		{"canonical_hash", h},
		{"raw_iccid", card},
		{"uppercase_hash", strings.ToUpper(h)},
		{"padded_hash", " " + h + " "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v2, err := OpenV2(filepath.Join(t.TempDir(), "simforms.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer v2.Close()
			if _, err := v2.UpsertSimCard(SimCard{ICCID: card}); err != nil {
				t.Fatal(err)
			}
			if _, err := v2.SaveSMSPart(ctx, SMSPart{CardICCID: card, SIM: h, MessageID: "a", Sender: "123", RefBits: 8, Ref: 17, Total: 2, Seq: 1, Content: "hello "}, when, nil); err != nil {
				t.Fatal(err)
			}
			res, err := v2.SaveSMSPart(ctx, SMSPart{CardICCID: card, SIM: tc.sim, MessageID: "b", Sender: "123", RefBits: 8, Ref: 17, Total: 2, Seq: 2, Content: "world"}, when.Add(time.Second), nil)
			if err != nil {
				t.Fatal(err)
			}
			var openParts int
			if err := v2.db.QueryRow(`SELECT COUNT(*) FROM sms_parts WHERE assembled_id=''`).Scan(&openParts); err != nil {
				t.Fatal(err)
			}
			if len(res.Messages) != 1 || res.Messages[0].Body != "hello world" || openParts != 0 {
				t.Fatalf("expected 1 assembled message and 0 open parts, got msgs=%+v open=%d", res.Messages, openParts)
			}
		})
	}
}

func TestV2SweepSMSPartsDefaultSIMMatchesSavedDefault(t *testing.T) {
	ctx := context.Background()
	const card = "89000000000000000001"
	when := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	v2, err := OpenV2(filepath.Join(t.TempDir(), "sweep.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()
	if _, err := v2.UpsertSimCard(SimCard{ICCID: card}); err != nil {
		t.Fatal(err)
	}
	if _, err := v2.SaveSMSPart(ctx, SMSPart{CardICCID: card, SIM: "", MessageID: "p1", Sender: "123", RefBits: 8, Ref: 17, Total: 2, Seq: 1, Content: "hello "}, when, nil); err != nil {
		t.Fatal(err)
	}
	later := when.Add(time.Hour)
	res, err := v2.SweepSMSParts(ctx, card, "", later, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	var openParts int
	if err := v2.db.QueryRow(`SELECT COUNT(*) FROM sms_parts WHERE assembled_id=''`).Scan(&openParts); err != nil {
		t.Fatal(err)
	}
	if len(res.Messages) != 1 || openParts != 0 {
		t.Fatalf("expected default sweep to expire saved default part, got msgs=%d open=%d", len(res.Messages), openParts)
	}
	explicit, err := v2.SweepSMSParts(ctx, card, iccidSHA256Hex(card), later, time.Minute, nil)
	if err != nil || len(explicit.Messages) != 0 {
		t.Fatalf("expected explicit sweep to see no remaining parts, got msgs=%d err=%v", len(explicit.Messages), err)
	}
}

func TestMigrationDistinguishesNullAndEmptyBlobSMSPartPayload(t *testing.T) {
	ctx := context.Background()
	const card = "89000000000000000001"
	p := filepath.Join(t.TempDir(), "nullblob.db")
	seedBasicV1DB(t, p)
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	h := iccidSHA256Hex(card)
	_, err = db.Exec(`UPDATE lines SET iccid=?, imei='', user_agent=''`, card)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO sms_parts(line_id,sim,message_id,sender,ref,total,seq,content,received_at,payload) VALUES ('L1',?,'p','123',1,2,1,'x',1,NULL), ('L2',?,'p','123',1,2,1,'x',1,X'')`, h, h)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	pf, err := PreflightV1ToV2(ctx, p, PreflightOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(pf.SMSPartCollisions) != 1 || pf.SMSPartCollisions[0].ConflictArchived != 1 || pf.SMSPartCollisions[0].DedupMergedRows != 0 {
		t.Fatalf("expected 1 conflict archived and 0 merged, got %+v", pf.SMSPartCollisions)
	}
	res, err := DryRunMigrateOnCopy(ctx, p, t.TempDir(), MigrateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	v2, err := OpenV2(res.WorkDBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()
	var distinctTypes int
	if err := v2.db.QueryRow(`SELECT count(distinct typeof(payload)) FROM (SELECT payload FROM sms_parts UNION ALL SELECT payload FROM migration_conflict_sms_parts)`).Scan(&distinctTypes); err != nil {
		t.Fatal(err)
	}
	if distinctTypes != 2 {
		t.Fatalf("expected both null and blob payload types preserved, got %d", distinctTypes)
	}
}

func TestOpenV2RejectsLegacyV2WithoutPersistedAt(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "old_v2.db")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	replaced := false
	for _, stmt := range append(append([]string(nil), V2SharedTables...), V2SchemaStatements...) {
		if strings.HasPrefix(strings.TrimSpace(stmt), "CREATE INDEX") && strings.Contains(stmt, "persisted_at") {
			continue
		}
		if strings.Contains(stmt, "persisted_at") {
			next := strings.Replace(stmt, ",\n\t\tpersisted_at   INTEGER NOT NULL DEFAULT 0", "", 1)
			if next == stmt {
				_ = db.Close()
				t.Fatal("failed to strip persisted_at from messages DDL fixture")
			}
			stmt = next
			replaced = true
		}
		if _, err := db.Exec(stmt); err != nil {
			_ = db.Close()
			t.Fatal(err)
		}
	}
	if !replaced {
		_ = db.Close()
		t.Fatal("messages DDL did not contain persisted_at")
	}
	if _, err := db.Exec(`INSERT INTO schema_meta(key,value,updated_at) VALUES('version','2',1)`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	_ = db.Close()

	before, err := InspectDatabaseReadOnly(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if before.Kind != DBKindUnknown {
		t.Fatalf("expected legacy v2 schema without persisted_at classified as unknown, got %+v", before)
	}
	if v2, err := OpenV2(p); err == nil {
		_ = v2.Close()
		t.Fatal("expected OpenV2 to reject legacy v2 schema without persisted_at")
	} else if !errors.Is(err, ErrUnsupportedSchemaVersion) {
		t.Fatalf("expected ErrUnsupportedSchemaVersion, got %v", err)
	}
	after, err := InspectDatabaseReadOnly(ctx, p)
	if err != nil || before.JournalMode != after.JournalMode || len(before.Tables) != len(after.Tables) {
		t.Fatalf("rejected legacy v2 database was mutated: before=%+v after=%+v err=%v", before, after, err)
	}
}

func TestMigrationCanonicalizesAssignedSMSPartSIMAndRejoinsV2(t *testing.T) {
	const card = "89000000000000000001"
	h := iccidSHA256Hex(card)
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name, sim         string
		confirm, isolated bool
	}{
		{"standard", h, false, false},
		{"raw", card, false, false},
		{"upper", strings.ToUpper(h), false, false},
		{"padded", " " + h + " ", false, false},
		{"lineConfirmed", "", true, false},
		{"lineUnconfirmed", "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			p := filepath.Join(t.TempDir(), "v1.db")
			seedBasicV1DB(t, p)
			st, err := Open(p)
			if err != nil {
				t.Fatal(err)
			}
			a := SMSPart{LineID: "L1", SIM: tc.sim, Sender: "123", MessageID: "a", Seq: 1, Total: 2, Ref: 17, RefBits: 8, Content: "hello "}
			if first, err := st.SaveSMSPart(ctx, a, at.Add(-time.Second), nil, ConcatTimeout(time.Hour)); err != nil || !first.Inserted || len(first.Messages) != 0 {
				t.Fatalf("seed part failed: %+v err=%v", first, err)
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			opts := MigrateOptions{Now: func() time.Time { return at }}
			if tc.confirm {
				opts.ConfirmedHistoryLines = []string{"L1"}
			}
			res, err := DryRunMigrateOnCopy(ctx, p, t.TempDir(), opts)
			if err != nil {
				t.Fatal(err)
			}
			v2, err := OpenV2(res.WorkDBPath)
			if err != nil {
				t.Fatal(err)
			}
			var owner, storedSIM, rawLegacySIM string
			if err := v2.db.QueryRow(`SELECT card_iccid, sim FROM sms_parts WHERE message_id='a'`).Scan(&owner, &storedSIM); err != nil {
				_ = v2.Close()
				t.Fatal(err)
			}
			if err := v2.db.QueryRow(`SELECT sim FROM legacy_sms_parts_v1 WHERE message_id='a'`).Scan(&rawLegacySIM); err != nil {
				_ = v2.Close()
				t.Fatal(err)
			}
			wantRaw := tc.sim
			if wantRaw == "" {
				wantRaw = "L1"
			}
			if rawLegacySIM != wantRaw {
				_ = v2.Close()
				t.Fatalf("legacy_sms_parts_v1.sim altered: got %q want %q", rawLegacySIM, wantRaw)
			}
			if tc.isolated {
				if owner != "unassigned:L1" || storedSIM != wantRaw {
					_ = v2.Close()
					t.Fatalf("unconfirmed part not preserved verbatim in quarantine: owner=%q sim=%q", owner, storedSIM)
				}
				_ = v2.Close()
				return
			}
			if owner != card || storedSIM != h {
				_ = v2.Close()
				t.Fatalf("expected canonical assigned part: owner=%q sim=%q want=%q", owner, storedSIM, h)
			}
			second := a
			second.LineID = ""
			second.CardICCID = card
			second.SIM = h
			second.MessageID = "b"
			second.Seq = 2
			second.Content = "world"
			b, err := v2.SaveSMSPart(ctx, second, at.Add(time.Second), nil, ConcatTimeout(time.Hour))
			if err != nil {
				_ = v2.Close()
				t.Fatal(err)
			}
			var openParts int
			_ = v2.db.QueryRow(`SELECT COUNT(*) FROM sms_parts WHERE card_iccid=? AND assembled_id=''`, card).Scan(&openParts)
			swept, err := v2.SweepSMSParts(ctx, card, "", at.Add(2*time.Hour), time.Hour, nil)
			_ = v2.Close()
			if err != nil || len(b.Messages) != 1 || b.Messages[0].Body != "hello world" || openParts != 0 || len(swept.Messages) != 0 {
				t.Fatalf("assigned v1 part failed to rejoin v2: msgs=%+v open=%d swept=%d err=%v", b.Messages, openParts, len(swept.Messages), err)
			}
			drill, err := RollbackDrill(ctx, res.WorkDBPath, res.BackupPath, t.TempDir(), res.MigratedAt)
			if err != nil || len(drill.Delta.NewMessages) != 1 || drill.Delta.NewMessages[0]["body"] != "hello world" {
				t.Fatalf("cross-upgrade message missing from rollback delta: delta=%+v err=%v", drill.Delta.NewMessages, err)
			}
		})
	}

	// Colliding legacy rows with different raw SIM spellings must deduplicate or conflict-archive cleanly.
	for _, tc := range []struct {
		name, c1, c2 string
		wantMerged   int
		wantArchived int
	}{
		{"dedup_raw_vs_upper", "hello", "hello", 2, 0},
		{"conflict_raw_vs_upper", "hello", "other", 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			p := filepath.Join(t.TempDir(), "coll.db")
			seedBasicV1DB(t, p)
			db, err := sql.Open("sqlite", p)
			if err != nil {
				t.Fatal(err)
			}
			_, err = db.Exec(`UPDATE lines SET iccid=?, imei='', user_agent=''`, card)
			if err == nil {
				_, err = db.Exec(`INSERT INTO sms_parts(line_id,sim,message_id,sender,ref,total,seq,content,received_at) VALUES ('L1',?,'dup','123',1,2,1,?,1), ('L2',?,'dup','123',1,2,1,?,1)`,
					card, tc.c1, strings.ToUpper(h), tc.c2)
			}
			_ = db.Close()
			if err != nil {
				t.Fatal(err)
			}
			pf, err := PreflightV1ToV2(ctx, p, PreflightOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if len(pf.SMSPartCollisions) != 1 || pf.SMSPartCollisions[0].DedupMergedRows != tc.wantMerged || pf.SMSPartCollisions[0].ConflictArchived != tc.wantArchived {
				t.Fatalf("unexpected preflight collision summary: %+v", pf.SMSPartCollisions)
			}
			res, err := DryRunMigrateOnCopy(ctx, p, t.TempDir(), MigrateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			v2, err := OpenV2(res.WorkDBPath)
			if err != nil {
				t.Fatal(err)
			}
			defer v2.Close()
			var mainSIMs int
			if err := v2.db.QueryRow(`SELECT COUNT(*) FROM sms_parts WHERE card_iccid=? AND sim=? AND message_id='dup'`, card, h).Scan(&mainSIMs); err != nil || mainSIMs != 1 {
				t.Fatalf("expected 1 canonical row in sms_parts, got %d err=%v", mainSIMs, err)
			}
			if tc.wantArchived == 1 {
				var archSIM string
				if err := v2.db.QueryRow(`SELECT sim FROM migration_conflict_sms_parts WHERE card_iccid=? AND message_id='dup'`, card).Scan(&archSIM); err != nil || archSIM != h {
					t.Fatalf("expected canonical sim in migration_conflict_sms_parts, got %q err=%v", archSIM, err)
				}
			}
		})
	}
}
