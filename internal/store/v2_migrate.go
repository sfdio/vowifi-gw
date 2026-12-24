package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	sqlite "modernc.org/sqlite"
)

type DBKind string

const (
	DBKindEmpty              DBKind = "empty"
	DBKindLegacyVowifid      DBKind = "legacy_vowifid"
	DBKindMixedLegacy        DBKind = "mixed_legacy"
	DBKindV1Early            DBKind = "v1_early"
	DBKindV1Full             DBKind = "v1_full"
	DBKindV2                 DBKind = "v2"
	DBKindUnsupportedVersion DBKind = "unsupported_version"
	DBKindUnknown            DBKind = "unknown"
)

type DBInspection struct {
	Path          string   `json:"path"`
	Kind          DBKind   `json:"kind"`
	SchemaVersion string   `json:"schema_version,omitempty"`
	JournalMode   string   `json:"journal_mode,omitempty"`
	HasWALFile    bool     `json:"has_wal_file"`
	Tables        []string `json:"tables"`
	Message       string   `json:"message,omitempty"`
}

// openReadOnlySQLite opens an existing SQLite database using a proper file://
// URI with mode=ro. modernc.org/sqlite ignores ?mode=ro on plain file paths,
// so net/url URI encoding and an explicit os.Stat guard are mandatory.
func openReadOnlySQLite(ctx context.Context, path string) (*sql.DB, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("store: database path is empty")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(absPath); err != nil {
		return nil, err
	}
	u := url.URL{
		Scheme:   "file",
		Path:     absPath,
		RawQuery: "mode=ro",
	}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("store: open read-only sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: ping read-only sqlite: %w", err)
	}
	return db, nil
}

func tableSet(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out[name] = true
	}
	return out, rows.Err()
}

func columnSet(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, table string) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		out[name] = true
	}
	return out, rows.Err()
}

func tableColumnPKs(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, table string) (map[string]int, error) {
	rows, err := q.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]int)
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		out[name] = pk
	}
	return out, rows.Err()
}

func validateTableShape(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, table string, requiredCols, requiredPKs []string) (bool, error) {
	cols, err := tableColumnPKs(ctx, q, table)
	if err != nil {
		return false, err
	}
	for _, c := range requiredCols {
		if _, ok := cols[c]; !ok {
			return false, nil
		}
	}
	pkSet := make(map[string]bool, len(requiredPKs))
	for _, p := range requiredPKs {
		pkSet[p] = true
		if cols[p] <= 0 {
			return false, nil
		}
	}
	pkCount := 0
	for _, ord := range cols {
		if ord > 0 {
			pkCount++
		}
	}
	return pkCount == len(pkSet), nil
}

type tableShapeSpec struct {
	name string
	cols []string
	pks  []string
}

var requiredV2Tables = []tableShapeSpec{
	{"schema_meta", []string{"key", "value", "updated_at"}, []string{"key"}},
	{"readers", []string{"id", "reader_key", "usb_path", "serial_no", "slot_no", "reader_name", "display_name", "default_imei", "default_user_agent", "identity_ambiguous", "last_eid", "last_iccid", "last_seen_at", "created_at", "updated_at"}, []string{"id"}},
	{"sim_cards", []string{"iccid", "name", "eid", "imsi", "mcc", "mnc", "msisdn", "smsc", "spn", "gid1", "gid2", "pin", "imei", "user_agent", "epdg_override", "apn_override", "epdg_skip_cert_verify", "carrier_overrides_yaml", "proxy_mode", "proxy_id", "auto_start", "policy_version", "needs_review", "fallback_to_reader_ext", "archived_unassigned", "last_reader_id", "last_seen_at", "created_at", "updated_at"}, []string{"iccid"}},
	{"euiccs", []string{"eid", "last_reader_id", "default_smdp", "root_smds", "profile_version", "firmware_version", "free_nv_mem", "free_vol_mem", "last_synced_at", "created_at", "updated_at"}, []string{"eid"}},
	{"esim_profiles", []string{"eid", "iccid", "isdp_aid", "state", "nickname", "provider", "profile_name", "profile_class", "updated_at"}, []string{"eid", "iccid"}},
	{"sip_extensions", []string{"id", "username", "password", "bind_type", "reader_id", "card_iccid", "priority", "enabled", "legacy_line_id", "created_at", "updated_at"}, []string{"id"}},
	{"messages", []string{"id", "card_iccid", "reader_id", "legacy_line_id", "direction", "peer", "body", "status", "dedup_key", "read", "incomplete", "created_at", "persisted_at"}, []string{"id"}},
	{"sms_parts", []string{"id", "card_iccid", "sim", "message_id", "legacy_line_id", "legacy_part_id", "sender", "sender_key", "ref_bits", "ref", "total", "seq", "content", "alphabet", "payload", "lang_lock", "lang_shift", "ambiguous", "at", "received_at", "assembled_id"}, []string{"id"}},
	{"calls", []string{"id", "card_iccid", "reader_id", "legacy_line_id", "call_id", "direction", "peer", "state", "codec", "reason", "started_at", "answered_at", "ended_at", "duration_sec"}, []string{"id"}},
}

var requiredV1Tables = []tableShapeSpec{
	{"lines", []string{"id", "name", "enabled", "reader_port", "iccid", "sip_username", "sip_password", "created_at", "updated_at"}, []string{"id"}},
	{"messages", []string{"id", "line_id", "direction", "peer", "body", "status", "created_at"}, []string{"id"}},
	{"calls", []string{"id", "line_id", "call_id", "direction", "peer", "state", "started_at"}, []string{"id"}},
	{"proxies", []string{"id", "name", "protocol", "outbound_json"}, []string{"id"}},
	{"country_exits", []string{"country_code", "proxy_id"}, []string{"country_code"}},
	{"settings", []string{"key", "value", "updated_at"}, []string{"key"}},
}

var requiredV1SMSPartsSpec = tableShapeSpec{
	"sms_parts", []string{"id", "line_id", "sim", "message_id", "sender", "ref", "total", "seq", "content", "received_at", "assembled_id"}, []string{"id"},
}

func validateAllTables(ctx context.Context, db *sql.DB, tbls map[string]bool, specs []tableShapeSpec) (bool, string, error) {
	for _, sp := range specs {
		if !tbls[sp.name] {
			return false, fmt.Sprintf("missing required table %s", sp.name), nil
		}
		ok, err := validateTableShape(ctx, db, sp.name, sp.cols, sp.pks)
		if err != nil {
			return false, "", err
		}
		if !ok {
			return false, fmt.Sprintf("incompatible columns or primary key on table %s", sp.name), nil
		}
	}
	return true, "", nil
}

// InspectDatabaseReadOnly classifies a SQLite file strictly read-only without
// enabling WAL, creating missing files, or running any DDL.
func InspectDatabaseReadOnly(ctx context.Context, path string) (DBInspection, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return DBInspection{}, err
	}
	insp := DBInspection{Path: absPath}
	if _, err := os.Stat(absPath + "-wal"); err == nil {
		insp.HasWALFile = true
	}
	db, err := openReadOnlySQLite(ctx, absPath)
	if err != nil {
		return insp, err
	}
	defer func() { _ = db.Close() }()

	_ = db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&insp.JournalMode)
	tbls, err := tableSet(ctx, db)
	if err != nil {
		return insp, err
	}
	for t := range tbls {
		insp.Tables = append(insp.Tables, t)
	}
	sort.Strings(insp.Tables)

	if tbls["schema_meta"] {
		if ok, _ := validateTableShape(ctx, db, "schema_meta", []string{"key", "value"}, []string{"key"}); ok {
			_ = db.QueryRowContext(ctx, `SELECT value FROM schema_meta WHERE key='version'`).Scan(&insp.SchemaVersion)
		}
	}
	if tbls["calls"] {
		cols, err := columnSet(ctx, db, "calls")
		if err != nil {
			return insp, err
		}
		if cols["sim"] && !cols["line_id"] && !cols["card_iccid"] {
			if tbls["lines"] || tbls["readers"] || tbls["sim_cards"] {
				insp.Kind = DBKindMixedLegacy
				insp.Message = "legacy 74e3135 calls table coexists with v1/v2 tables; refusing writes"
				return insp, nil
			}
			insp.Kind = DBKindLegacyVowifid
			insp.Message = "legacy 74e3135 vowifid.db detected; refusing writes"
			return insp, nil
		}
	}
	if insp.SchemaVersion != "" && insp.SchemaVersion != "1" && insp.SchemaVersion != CurrentV2SchemaVersion {
		insp.Kind = DBKindUnsupportedVersion
		insp.Message = fmt.Sprintf("unsupported schema version %q", insp.SchemaVersion)
		return insp, nil
	}
	if tbls["readers"] && tbls["sim_cards"] {
		ok, reason, err := validateAllTables(ctx, db, tbls, requiredV2Tables)
		if err != nil {
			return insp, err
		}
		if !ok || insp.SchemaVersion != CurrentV2SchemaVersion {
			insp.Kind = DBKindUnknown
			if reason == "" {
				reason = fmt.Sprintf("v2 schema_meta version is %q, expected %q", insp.SchemaVersion, CurrentV2SchemaVersion)
			}
			insp.Message = "partial or incompatible v2 schema: " + reason
			return insp, nil
		}
		insp.Kind = DBKindV2
		return insp, nil
	}
	if tbls["lines"] {
		ok, reason, err := validateAllTables(ctx, db, tbls, requiredV1Tables)
		if err != nil {
			return insp, err
		}
		if !ok {
			insp.Kind = DBKindUnknown
			insp.Message = "partial or incompatible v1 schema: " + reason
			return insp, nil
		}
		if !tbls["sms_parts"] {
			insp.Kind = DBKindV1Early
			insp.Message = "early v1 schema (missing sms_parts)"
			return insp, nil
		}
		spOK, err := validateTableShape(ctx, db, requiredV1SMSPartsSpec.name, requiredV1SMSPartsSpec.cols, requiredV1SMSPartsSpec.pks)
		if err != nil {
			return insp, err
		}
		if !spOK {
			insp.Kind = DBKindUnknown
			insp.Message = "partial or incompatible v1 schema: invalid sms_parts table"
			return insp, nil
		}
		mCols, err := columnSet(ctx, db, "messages")
		if err != nil {
			return insp, err
		}
		if !mCols["incomplete"] {
			insp.Kind = DBKindV1Early
			insp.Message = "early v1 schema (missing messages.incomplete)"
			return insp, nil
		}
		insp.Kind = DBKindV1Full
		return insp, nil
	}
	if len(tbls) == 0 {
		insp.Kind = DBKindEmpty
		return insp, nil
	}
	insp.Kind = DBKindUnknown
	insp.Message = "unrecognized table layout"
	return insp, nil
}

func canonicalPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	var tail []string
	cur := abs
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func sameDir(a, b string) bool {
	if ia, err1 := os.Stat(a); err1 == nil {
		if ib, err2 := os.Stat(b); err2 == nil {
			if os.SameFile(ia, ib) {
				return true
			}
		}
	}
	ca, err1 := canonicalPath(a)
	cb, err2 := canonicalPath(b)
	return err1 == nil && err2 == nil && ca == cb
}

func ensureIsolatedTarget(srcPath, dstPath string) (os.FileInfo, string, string, error) {
	if strings.TrimSpace(srcPath) == "" || strings.TrimSpace(dstPath) == "" {
		return nil, "", "", errors.New("store: source and destination paths are required")
	}
	srcAbs, err := filepath.Abs(srcPath)
	if err != nil {
		return nil, "", "", err
	}
	dstAbs, err := filepath.Abs(dstPath)
	if err != nil {
		return nil, "", "", err
	}
	srcInfo, err := os.Stat(srcAbs)
	if err != nil {
		return nil, "", "", err
	}
	if srcInfo.IsDir() {
		return nil, "", "", fmt.Errorf("store: source path %s is a directory", srcAbs)
	}
	srcCanon, err := canonicalPath(srcAbs)
	if err != nil {
		return nil, "", "", err
	}
	dstCanon, err := canonicalPath(dstAbs)
	if err != nil {
		return nil, "", "", err
	}
	if srcCanon == dstCanon {
		return nil, "", "", fmt.Errorf("store: refusing to overwrite source database %s", srcAbs)
	}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(dstAbs + suffix); err == nil {
			return nil, "", "", fmt.Errorf("store: refusing to overwrite existing target file %s", dstAbs+suffix)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, "", "", err
		}
	}
	return srcInfo, srcAbs, dstAbs, nil
}

// CopyConsistentSnapshot creates a standalone 0600 snapshot of srcPath using
// SQLite's online backup API (capturing committed WAL state from one snapshot
// without modifying srcPath or inheriting stale -wal/-shm files in dstDir).
func CopyConsistentSnapshot(srcPath, dstPath string) error {
	srcInfo, srcAbs, dstAbs, err := ensureIsolatedTarget(srcPath, dstPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dstAbs), 0o700); err != nil {
		return err
	}
	// Reserve the destination atomically with 0600 before SQLite writes to it.
	f, err := os.OpenFile(dstAbs, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("store: reserve snapshot %s: %w", dstAbs, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(dstAbs)
		return err
	}
	cleanup := func() {
		for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
			_ = os.Remove(dstAbs + suffix)
		}
	}
	if srcInfo.Size() == 0 {
		return os.Chmod(dstAbs, 0o600)
	}
	ctx := context.Background()
	srcDB, err := openReadOnlySQLite(ctx, srcAbs)
	if err != nil {
		cleanup()
		return fmt.Errorf("store: open snapshot source: %w", err)
	}
	defer func() { _ = srcDB.Close() }()

	conn, err := srcDB.Conn(ctx)
	if err != nil {
		cleanup()
		return err
	}
	defer func() { _ = conn.Close() }()

	type backuper interface {
		NewBackup(string) (*sqlite.Backup, error)
	}
	if err := conn.Raw(func(driverConn any) error {
		bk, ok := driverConn.(backuper)
		if !ok {
			return errors.New("store: sqlite driver does not support online backup")
		}
		bck, err := bk.NewBackup(dstAbs)
		if err != nil {
			return fmt.Errorf("store: init online backup: %w", err)
		}
		var stepErr error
		for {
			more, err := bck.Step(-1)
			if err != nil {
				stepErr = err
				break
			}
			if !more {
				break
			}
		}
		finishErr := bck.Finish()
		if stepErr != nil {
			return fmt.Errorf("store: online backup step: %w", stepErr)
		}
		if finishErr != nil {
			return fmt.Errorf("store: online backup finish: %w", finishErr)
		}
		return nil
	}); err != nil {
		cleanup()
		return err
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if info, statErr := os.Stat(dstAbs + suffix); statErr == nil && info.Size() == 0 {
			_ = os.Remove(dstAbs + suffix)
		}
	}
	if err := os.Chmod(dstAbs, 0o600); err != nil {
		cleanup()
		return err
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func generateValidIMEI() string {
	var b [14]byte
	_, _ = rand.Read(b[:])
	digits := make([]byte, 14)
	digits[0], digits[1], digits[2], digits[3], digits[4], digits[5] = '3', '5', '4', '9', '1', '2'
	for i := 6; i < 14; i++ {
		digits[i] = '0' + (b[i] % 10)
	}
	sum := 0
	for i := 0; i < 14; i++ {
		d := int(digits[i] - '0')
		if i%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	check := (10 - (sum % 10)) % 10
	return string(digits) + string(rune('0'+check))
}

func isValidLuhnIMEI(raw string) bool {
	s := strings.TrimSpace(raw)
	if len(s) != 15 {
		return false
	}
	sum := 0
	for i := 0; i < 15; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
		d := int(s[i] - '0')
		if i%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

type MigrationCounts struct {
	Lines          int `json:"lines"`
	Messages       int `json:"messages"`
	UnreadMessages int `json:"unread_messages"`
	SMSParts       int `json:"sms_parts"`
	Calls          int `json:"calls"`
	Proxies        int `json:"proxies"`
	CountryExits   int `json:"country_exits"`
}

type PolicyConflictSummary struct {
	ICCID          string   `json:"iccid"`
	LegacyLineIDs  []string `json:"legacy_line_ids"`
	ConflictFields []string `json:"conflict_fields"`
}

type CollisionSummary struct {
	Entity           string `json:"entity"`
	CardICCID        string `json:"card_iccid"`
	Key              string `json:"key"`
	TotalRows        int    `json:"total_rows"`
	DedupMergedRows  int    `json:"dedup_merged_rows"`
	ConflictArchived int    `json:"conflict_archived"`
}

type StrategyAWarning struct {
	ICCID        string `json:"iccid"`
	LegacyLineID string `json:"legacy_line_id"`
	Name         string `json:"name"`
	ProxyMode    string `json:"proxy_mode"`
	ProxyID      string `json:"proxy_id,omitempty"`
	MCC          string `json:"mcc,omitempty"`
	Reason       string `json:"reason"`
}

type SIMHashCheck struct {
	LineID       string `json:"line_id"`
	ICCID        string `json:"iccid"`
	PartSIM      string `json:"part_sim"`
	ExpectedHash string `json:"expected_hash"`
	Matches      bool   `json:"matches"`
}

type ExtensionPlan struct {
	LegacyLineID string `json:"legacy_line_id"`
	Username     string `json:"username"`
	BindType     string `json:"bind_type"`
	TargetCard   string `json:"target_card"`
	Enabled      bool   `json:"enabled"`
	Reason       string `json:"reason"`
}

type UnconfirmedHistorySummary struct {
	LineID       string `json:"line_id"`
	CurrentICCID string `json:"current_iccid,omitempty"`
	Messages     int    `json:"messages"`
	Calls        int    `json:"calls"`
	SMSParts     int    `json:"sms_parts"`
	Reason       string `json:"reason"`
}

type PreflightReport struct {
	Inspection            DBInspection                `json:"inspection"`
	Counts                MigrationCounts             `json:"counts"`
	PolicyConflicts       []PolicyConflictSummary     `json:"policy_conflicts"`
	UnassignedLines       []string                    `json:"unassigned_lines"`
	UnconfirmedHistory    []UnconfirmedHistorySummary `json:"unconfirmed_history,omitempty"`
	AmbiguousReaders      []string                    `json:"ambiguous_readers"`
	CallCollisions        []CollisionSummary          `json:"call_collisions"`
	SMSPartCollisions     []CollisionSummary          `json:"sms_part_collisions"`
	SIMHashChecks         []SIMHashCheck              `json:"sim_hash_checks"`
	StrategyAWaitingCards []StrategyAWarning          `json:"strategy_a_waiting_cards"`
	SIPExtensionsPlan     []ExtensionPlan             `json:"sip_extensions_plan"`
}

type PreflightOptions struct {
	CountryResolver       func(mcc string) string
	ConfirmedHistoryLines []string
}

type MigrateOptions struct {
	PreflightOptions
	ImageDigest             string
	BackupDir               string
	Now                     func() time.Time
	TestHookBeforeReconcile func(tx *sql.Tx) error
}

type ReconciliationCounts struct {
	Entity           string `json:"entity"`
	OldCount         int    `json:"old_count"`
	Migrated         int    `json:"migrated"`
	DedupMerged      int    `json:"dedup_merged"`
	ConflictArchived int    `json:"conflict_archived"`
	MainTableRows    int    `json:"main_table_rows"`
	ArchiveTableRows int    `json:"archive_table_rows"`
	UnmatchedOld     int    `json:"unmatched_old"`
	UnmatchedProv    int    `json:"unmatched_prov"`
}

type MigrationResult struct {
	Preflight            PreflightReport        `json:"preflight"`
	WorkDBPath           string                 `json:"work_db_path"`
	BackupPath           string                 `json:"backup_path"`
	BackupSHA256         string                 `json:"backup_sha256"`
	ImageDigest          string                 `json:"image_digest,omitempty"`
	MigratedAt           time.Time              `json:"migrated_at"`
	Reconciliation       []ReconciliationCounts `json:"reconciliation"`
	V2IndexesVerified    []string               `json:"v2_indexes_verified"`
	IntegrityCheck       string                 `json:"integrity_check"`
	ForeignKeyViolations int                    `json:"foreign_key_violations"`
}

type v1Line struct {
	ID                   string
	Name                 string
	Enabled              int
	ReaderPort           string
	ReaderName           string
	ICCID                string
	IMSI                 string
	MCC                  string
	MNC                  string
	MSISDN               string
	SMSC                 string
	IMEI                 string
	UserAgent            string
	EPDGSkipCertVerify   int
	PIN                  string
	EPDGOverride         string
	APNOverride          string
	CarrierOverridesYAML string
	ProxyMode            string
	ProxyID              string
	SIPUsername          string
	SIPPassword          string
	CreatedAt            int64
	UpdatedAt            int64
}

type v1Call struct {
	ID          string
	LineID      string
	CallID      string
	Direction   string
	Peer        string
	State       string
	Codec       string
	Reason      string
	StartedAt   int64
	AnsweredAt  sql.NullInt64
	EndedAt     sql.NullInt64
	DurationSec int
}

type v1SMSPart struct {
	ID          int64
	LineID      string
	SIM         string
	MessageID   string
	Sender      string
	SenderKey   string
	RefBits     int
	Ref         int
	Total       int
	Seq         int
	Content     string
	Alphabet    string
	Payload     []byte
	LangLock    int
	LangShift   int
	Ambiguous   int
	At          string
	ReceivedAt  int64
	AssembledID string
}

type v1Message struct {
	ID         string
	LineID     string
	Direction  string
	Peer       string
	Body       string
	Status     string
	DedupKey   sql.NullString
	Read       int
	Incomplete int
	CreatedAt  int64
}

// canonicalMigratedPartSIM maps legacy sms_parts.sim to canonical lowercase
// SHA-256(card_iccid) whenever ownership is assigned to a real card so
// migrated parts rejoin post-upgrade v2 SaveSMSPart and SweepSMSParts.
// Unassigned isolated buckets retain the raw legacy sim value untouched.
func canonicalMigratedPartSIM(owner, rawSIM string) string {
	owner = strings.TrimSpace(owner)
	if owner == "" || strings.HasPrefix(owner, "unassigned:") {
		return rawSIM
	}
	return strings.ToLower(iccidSHA256Hex(owner))
}

func iccidSHA256Hex(iccid string) string {
	sum := sha256.Sum256([]byte(iccid))
	return hex.EncodeToString(sum[:])
}

func loadV1Lines(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, table string) ([]v1Line, error) {
	cols, err := columnSet(ctx, q, table)
	if err != nil {
		return nil, err
	}
	colOr := func(name, fallback string) string {
		if cols[name] {
			return name
		}
		return fallback
	}
	query := fmt.Sprintf(`SELECT id, name, enabled, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, sip_username, sip_password, created_at, updated_at FROM %s ORDER BY id`,
		colOr("reader_port", "''"),
		colOr("reader_name", "''"),
		colOr("iccid", "''"),
		colOr("imsi", "''"),
		colOr("mcc", "''"),
		colOr("mnc", "''"),
		colOr("msisdn", "''"),
		colOr("smsc", "''"),
		colOr("imei", "''"),
		colOr("user_agent", "''"),
		colOr("epdg_skip_cert_verify", "0"),
		colOr("pin", "''"),
		colOr("epdg_override", "''"),
		colOr("apn_override", "''"),
		colOr("carrier_overrides_yaml", "''"),
		colOr("proxy_mode", "'auto'"),
		colOr("proxy_id", "''"),
		table,
	)
	rows, err := q.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []v1Line
	for rows.Next() {
		var l v1Line
		if err := rows.Scan(
			&l.ID, &l.Name, &l.Enabled, &l.ReaderPort, &l.ReaderName, &l.ICCID, &l.IMSI,
			&l.MCC, &l.MNC, &l.MSISDN, &l.SMSC, &l.IMEI, &l.UserAgent, &l.EPDGSkipCertVerify,
			&l.PIN, &l.EPDGOverride, &l.APNOverride, &l.CarrierOverridesYAML, &l.ProxyMode, &l.ProxyID,
			&l.SIPUsername, &l.SIPPassword, &l.CreatedAt, &l.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func loadV1Calls(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, table string) ([]v1Call, error) {
	rows, err := q.QueryContext(ctx, fmt.Sprintf(`SELECT id, line_id, call_id, direction, peer, state, codec, reason, started_at, answered_at, ended_at, duration_sec FROM %s ORDER BY id`, table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []v1Call
	for rows.Next() {
		var c v1Call
		if err := rows.Scan(&c.ID, &c.LineID, &c.CallID, &c.Direction, &c.Peer, &c.State, &c.Codec, &c.Reason, &c.StartedAt, &c.AnsweredAt, &c.EndedAt, &c.DurationSec); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func loadV1SMSParts(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, table string) ([]v1SMSPart, error) {
	rows, err := q.QueryContext(ctx, fmt.Sprintf(`SELECT id, line_id, sim, message_id, sender, sender_key, ref_bits, ref, total, seq, content, alphabet, payload, lang_lock, lang_shift, ambiguous, at, received_at, assembled_id FROM %s ORDER BY id`, table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []v1SMSPart
	for rows.Next() {
		var p v1SMSPart
		if err := rows.Scan(&p.ID, &p.LineID, &p.SIM, &p.MessageID, &p.Sender, &p.SenderKey, &p.RefBits, &p.Ref, &p.Total, &p.Seq, &p.Content, &p.Alphabet, &p.Payload, &p.LangLock, &p.LangShift, &p.Ambiguous, &p.At, &p.ReceivedAt, &p.AssembledID); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func loadV1Messages(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, table string) ([]v1Message, error) {
	cols, err := columnSet(ctx, q, table)
	if err != nil {
		return nil, err
	}
	incExpr := "0"
	if cols["incomplete"] {
		incExpr = "incomplete"
	}
	rows, err := q.QueryContext(ctx, fmt.Sprintf(`SELECT id, line_id, direction, peer, body, status, dedup_key, read, %s, created_at FROM %s ORDER BY id`, incExpr, table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []v1Message
	for rows.Next() {
		var m v1Message
		if err := rows.Scan(&m.ID, &m.LineID, &m.Direction, &m.Peer, &m.Body, &m.Status, &m.DedupKey, &m.Read, &m.Incomplete, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func linePolicyConflicts(rows []v1Line) []string {
	if len(rows) <= 1 {
		return nil
	}
	type getter struct {
		name string
		val  func(v1Line) string
	}
	fields := []getter{
		{"enabled", func(l v1Line) string { return fmt.Sprintf("%d", l.Enabled) }},
		{"pin", func(l v1Line) string { return l.PIN }},
		{"proxy_mode", func(l v1Line) string { return strings.ToLower(strings.TrimSpace(l.ProxyMode)) }},
		{"proxy_id", func(l v1Line) string { return strings.TrimSpace(l.ProxyID) }},
		{"epdg_override", func(l v1Line) string { return strings.TrimSpace(l.EPDGOverride) }},
		{"apn_override", func(l v1Line) string { return strings.TrimSpace(l.APNOverride) }},
		{"epdg_skip_cert_verify", func(l v1Line) string { return fmt.Sprintf("%d", l.EPDGSkipCertVerify) }},
		{"carrier_overrides_yaml", func(l v1Line) string { return strings.TrimSpace(l.CarrierOverridesYAML) }},
		{"imei", func(l v1Line) string { return strings.TrimSpace(l.IMEI) }},
		{"user_agent", func(l v1Line) string { return strings.TrimSpace(l.UserAgent) }},
	}
	var out []string
	for _, f := range fields {
		first := f.val(rows[0])
		for _, r := range rows[1:] {
			if f.val(r) != first {
				out = append(out, f.name)
				break
			}
		}
	}
	return out
}

func callBusinessSig(c v1Call) string {
	ans := ""
	if c.AnsweredAt.Valid {
		ans = fmt.Sprintf("%d", c.AnsweredAt.Int64)
	}
	end := ""
	if c.EndedAt.Valid {
		end = fmt.Sprintf("%d", c.EndedAt.Int64)
	}
	raw, _ := json.Marshal([]any{c.Direction, c.Peer, c.State, c.Codec, c.Reason, c.StartedAt, ans, end, c.DurationSec})
	return string(raw)
}

func smsPartBusinessSig(p v1SMSPart) string {
	raw, _ := json.Marshal([]any{p.Sender, p.SenderKey, p.RefBits, p.Ref, p.Total, p.Seq, p.Content, p.Alphabet, p.Payload == nil, hex.EncodeToString(p.Payload), p.LangLock, p.LangShift, p.Ambiguous, p.At, p.ReceivedAt, p.AssembledID})
	return string(raw)
}

func defaultMCCCountry(mcc string) string {
	switch strings.TrimSpace(mcc) {
	case "310", "311", "312", "313", "314", "315", "316":
		return "US"
	case "234", "235":
		return "GB"
	case "454":
		return "HK"
	case "530":
		return "NZ"
	case "505":
		return "AU"
	case "460":
		return "CN"
	case "466":
		return "TW"
	case "440", "441":
		return "JP"
	case "525":
		return "SG"
	case "450":
		return "KR"
	default:
		return ""
	}
}

func redactedLineSnapshot(l v1Line) string {
	m := map[string]any{
		"id":                     l.ID,
		"name":                   l.Name,
		"enabled":                l.Enabled != 0,
		"reader_port":            l.ReaderPort,
		"reader_name":            l.ReaderName,
		"iccid":                  l.ICCID,
		"mcc":                    l.MCC,
		"mnc":                    l.MNC,
		"has_pin":                l.PIN != "",
		"imei":                   l.IMEI,
		"user_agent":             l.UserAgent,
		"epdg_override":          l.EPDGOverride,
		"apn_override":           l.APNOverride,
		"epdg_skip_cert_verify":  l.EPDGSkipCertVerify != 0,
		"carrier_overrides_yaml": l.CarrierOverridesYAML,
		"proxy_mode":             l.ProxyMode,
		"proxy_id":               l.ProxyID,
		"sip_username":           l.SIPUsername,
		"updated_at":             l.UpdatedAt,
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func strategyAReason(l v1Line, proxies map[string]bool, exits map[string]string, countryFn func(string) string) string {
	mode := strings.ToLower(strings.TrimSpace(l.ProxyMode))
	if mode == "direct" {
		return ""
	}
	if mode == "proxy" {
		pid := strings.TrimSpace(l.ProxyID)
		if pid == "" {
			return "proxy mode requires explicit proxy_id (will wait instead of direct)"
		}
		if !proxies[pid] {
			return fmt.Sprintf("configured proxy %s is missing or disabled", pid)
		}
		return ""
	}
	cc := countryFn(l.MCC)
	if cc == "" {
		return fmt.Sprintf("unknown MCC %q under auto mode (will wait instead of direct)", l.MCC)
	}
	pid := exits[strings.ToUpper(cc)]
	if pid == "" {
		return fmt.Sprintf("no explicit country_exits mapping for %s (will wait instead of tag/direct fallback)", cc)
	}
	if !proxies[pid] {
		return fmt.Sprintf("country exit proxy %s for %s is missing or disabled", pid, cc)
	}
	return ""
}

// v1OwnershipPlan determines historical owner attribution BEFORE grouping,
// deduplication, or inserting migrated rows so contrary SIM evidence can never
// be attributed to a line's current card.
type v1OwnershipPlan struct {
	lineByID             map[string]v1Line
	lineCard             map[string]string
	lineHasContrarySIM   map[string]bool
	partOwner            map[int64]string
	msgOwner             map[string]string
	callOwner            map[string]string
	extraUnassignedCards map[string]v1Line
	simHashChecks        []SIMHashCheck
	unconfirmedHistory   []UnconfirmedHistorySummary
}

func confirmedLineSet(ids []string) map[string]bool {
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		if t := strings.TrimSpace(id); t != "" {
			out[t] = true
		}
	}
	return out
}

func resolveV1ReaderIdentity(l v1Line, portLines []v1Line) (key string, slotNo int, ambiguous bool) {
	port := strings.TrimSpace(l.ReaderPort)
	if port == "" {
		return "ambiguous:" + l.ID, 0, true
	}
	if slot, ok := parsePCSCSlotFromName(l.ReaderName); ok {
		k, _ := BuildReaderKey(port, "", slot)
		return k, slot, false
	}
	if strings.TrimSpace(l.ReaderName) == "" {
		for _, peer := range portLines {
			if peer.ID == l.ID {
				continue
			}
			if ps, ok := parsePCSCSlotFromName(peer.ReaderName); ok && ps > 0 {
				return "ambiguous:" + l.ID, 0, true
			}
			if strings.TrimSpace(peer.ReaderName) != "" {
				return "ambiguous:" + l.ID, 0, true
			}
		}
		k, _ := BuildReaderKey(port, "", 0)
		return k, 0, false
	}
	return "ambiguous:" + l.ID, 0, true
}

func groupLinesByPort(lines []v1Line) map[string][]v1Line {
	byPort := make(map[string][]v1Line)
	for _, l := range lines {
		p := strings.ToLower(strings.TrimSpace(l.ReaderPort))
		if p != "" {
			byPort[p] = append(byPort[p], l)
		}
	}
	return byPort
}

func planV1Ownership(lines []v1Line, msgs []v1Message, calls []v1Call, parts []v1SMSPart, confirmedLines map[string]bool) v1OwnershipPlan {
	plan := v1OwnershipPlan{
		lineByID:             make(map[string]v1Line, len(lines)),
		lineCard:             make(map[string]string, len(lines)),
		lineHasContrarySIM:   make(map[string]bool),
		partOwner:            make(map[int64]string, len(parts)),
		msgOwner:             make(map[string]string, len(msgs)),
		callOwner:            make(map[string]string, len(calls)),
		extraUnassignedCards: make(map[string]v1Line),
	}
	knownICCIDs := make(map[string]bool)
	hashToSet := make(map[string]map[string]bool)
	for _, l := range lines {
		plan.lineByID[l.ID] = l
		iccid := strings.TrimSpace(l.ICCID)
		if iccid == "" {
			plan.lineCard[l.ID] = "unassigned:" + l.ID
			continue
		}
		plan.lineCard[l.ID] = iccid
		knownICCIDs[iccid] = true
		h := strings.ToLower(iccidSHA256Hex(iccid))
		if hashToSet[h] == nil {
			hashToSet[h] = make(map[string]bool)
		}
		hashToSet[h][iccid] = true
	}
	hashToICCIDs := make(map[string][]string, len(hashToSet))
	for h, set := range hashToSet {
		for iccid := range set {
			hashToICCIDs[h] = append(hashToICCIDs[h], iccid)
		}
		sort.Strings(hashToICCIDs[h])
	}

	// Pass 1: parts carrying explicit SIM evidence (SHA-256 hash or raw ICCID).
	seenSimCheck := make(map[string]bool)
	var deferred []v1SMSPart
	for _, p := range parts {
		sim := strings.TrimSpace(p.SIM)
		if sim == "" || sim == p.LineID {
			deferred = append(deferred, p)
			continue
		}
		l := plan.lineByID[p.LineID]
		lineICCID := strings.TrimSpace(l.ICCID)
		expHash := ""
		if lineICCID != "" {
			expHash = iccidSHA256Hex(lineICCID)
		}
		matches := false
		var owner string
		switch {
		case lineICCID != "" && (strings.EqualFold(sim, expHash) || sim == lineICCID):
			owner = lineICCID
			matches = true
		case len(hashToICCIDs[strings.ToLower(sim)]) == 1:
			owner = hashToICCIDs[strings.ToLower(sim)][0]
			plan.lineHasContrarySIM[p.LineID] = true
		case knownICCIDs[sim]:
			owner = sim
			plan.lineHasContrarySIM[p.LineID] = true
		default:
			owner = "unassigned:" + p.LineID
			plan.lineHasContrarySIM[p.LineID] = true
		}
		plan.partOwner[p.ID] = owner
		if lineICCID != "" {
			ck := p.LineID + "\x00" + sim
			if !seenSimCheck[ck] {
				seenSimCheck[ck] = true
				plan.simHashChecks = append(plan.simHashChecks, SIMHashCheck{
					LineID:       p.LineID,
					ICCID:        lineICCID,
					PartSIM:      sim,
					ExpectedHash: expHash,
					Matches:      matches,
				})
			}
		}
	}

	// Reconcile assembled_id <-> messages.dedup_key using direct SIM evidence
	// so deferred parts without SIM evidence inherit a sole proven owner instead
	// of triggering a spurious conflict.
	byAssembled := make(map[string][]v1SMSPart)
	for _, p := range parts {
		if aid := strings.TrimSpace(p.AssembledID); aid != "" {
			byAssembled[aid] = append(byAssembled[aid], p)
		}
	}
	assembledOwner := make(map[string]string, len(byAssembled))
	for aid, grp := range byAssembled {
		owners := make(map[string]bool)
		for _, p := range grp {
			if owner, ok := plan.partOwner[p.ID]; ok {
				owners[owner] = true
			}
		}
		if len(owners) == 0 {
			continue
		}
		if len(owners) == 1 {
			var sole string
			for o := range owners {
				sole = o
			}
			assembledOwner[aid] = sole
			for _, p := range grp {
				if _, ok := plan.partOwner[p.ID]; !ok {
					plan.partOwner[p.ID] = sole
				}
			}
			continue
		}
		sort.Slice(grp, func(i, j int) bool { return grp[i].ID < grp[j].ID })
		fallback := "unassigned:" + grp[0].LineID
		for _, p := range grp {
			plan.lineHasContrarySIM[p.LineID] = true
			plan.partOwner[p.ID] = fallback
		}
		assembledOwner[aid] = fallback
	}

	unconf := make(map[string]*UnconfirmedHistorySummary)
	markUnconfirmed := func(lineID, kind, reason string) {
		u := unconf[lineID]
		if u == nil {
			u = &UnconfirmedHistorySummary{
				LineID:       lineID,
				CurrentICCID: strings.TrimSpace(plan.lineByID[lineID].ICCID),
				Reason:       reason,
			}
			unconf[lineID] = u
		} else if reason == "contrary SIM evidence" {
			u.Reason = reason
		}
		switch kind {
		case "msg":
			u.Messages++
		case "call":
			u.Calls++
		case "part":
			u.SMSParts++
		}
	}
	resolveUnverifiedOwner := func(lineID, kind string) string {
		lineICCID := strings.TrimSpace(plan.lineByID[lineID].ICCID)
		if lineICCID == "" {
			markUnconfirmed(lineID, kind, "line has no bound ICCID")
			return "unassigned:" + lineID
		}
		if plan.lineHasContrarySIM[lineID] {
			markUnconfirmed(lineID, kind, "contrary SIM evidence")
			return "unassigned:" + lineID
		}
		if !confirmedLines[lineID] {
			markUnconfirmed(lineID, kind, "no per-row SIM evidence and line not confirmed via ConfirmedHistoryLines")
			return "unassigned:" + lineID
		}
		return lineICCID
	}

	for _, p := range deferred {
		if _, hasAssembled := assembledOwner[strings.TrimSpace(p.AssembledID)]; hasAssembled && strings.TrimSpace(p.AssembledID) != "" {
			continue
		}
		plan.partOwner[p.ID] = resolveUnverifiedOwner(p.LineID, "part")
	}
	for _, m := range msgs {
		if m.DedupKey.Valid {
			if aid := strings.TrimSpace(m.DedupKey.String); aid != "" {
				if owner, ok := assembledOwner[aid]; ok {
					plan.msgOwner[m.ID] = owner
					continue
				}
			}
		}
		plan.msgOwner[m.ID] = resolveUnverifiedOwner(m.LineID, "msg")
	}
	for _, c := range calls {
		plan.callOwner[c.ID] = resolveUnverifiedOwner(c.LineID, "call")
	}
	if len(unconf) > 0 {
		ids := make([]string, 0, len(unconf))
		for id := range unconf {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			plan.unconfirmedHistory = append(plan.unconfirmedHistory, *unconf[id])
		}
	}

	existingCards := make(map[string]bool)
	for _, cardKey := range plan.lineCard {
		existingCards[cardKey] = true
	}
	recordExtra := func(cardKey string) {
		if !strings.HasPrefix(cardKey, "unassigned:") || existingCards[cardKey] {
			return
		}
		lid := strings.TrimPrefix(cardKey, "unassigned:")
		plan.extraUnassignedCards[cardKey] = plan.lineByID[lid]
	}
	for _, owner := range plan.partOwner {
		recordExtra(owner)
	}
	for _, owner := range plan.msgOwner {
		recordExtra(owner)
	}
	for _, owner := range plan.callOwner {
		recordExtra(owner)
	}
	return plan
}

// PreflightV1ToV2 runs a pure read-only preflight analysis using a file://?mode=ro
// SQLite URI and a single consistent read transaction. It never writes to the DB.
func PreflightV1ToV2(ctx context.Context, dbPath string, opts PreflightOptions) (PreflightReport, error) {
	insp, err := InspectDatabaseReadOnly(ctx, dbPath)
	if err != nil {
		return PreflightReport{}, err
	}
	switch insp.Kind {
	case DBKindLegacyVowifid, DBKindMixedLegacy:
		return PreflightReport{Inspection: insp}, fmt.Errorf("%w: %s", ErrLegacyVowifidDB, insp.Message)
	case DBKindV1Early, DBKindV1Full:
	default:
		return PreflightReport{Inspection: insp}, fmt.Errorf("%w: cannot preflight database kind %s", ErrUnsupportedSchemaVersion, insp.Kind)
	}
	db, err := openReadOnlySQLite(ctx, insp.Path)
	if err != nil {
		return PreflightReport{}, err
	}
	defer func() { _ = db.Close() }()

	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return PreflightReport{}, err
	}
	defer func() { _ = tx.Rollback() }()

	tbls, err := tableSet(ctx, tx)
	if err != nil {
		return PreflightReport{}, err
	}
	lines, err := loadV1Lines(ctx, tx, "lines")
	if err != nil {
		return PreflightReport{}, err
	}
	msgs, err := loadV1Messages(ctx, tx, "messages")
	if err != nil {
		return PreflightReport{}, err
	}
	calls, err := loadV1Calls(ctx, tx, "calls")
	if err != nil {
		return PreflightReport{}, err
	}
	var parts []v1SMSPart
	if tbls["sms_parts"] {
		parts, err = loadV1SMSParts(ctx, tx, "sms_parts")
		if err != nil {
			return PreflightReport{}, err
		}
	}
	enabledProxies := make(map[string]bool)
	totalProxies := 0
	if tbls["proxies"] {
		rows, err := tx.QueryContext(ctx, `SELECT id, enabled FROM proxies`)
		if err == nil {
			for rows.Next() {
				var id string
				var en int
				if rows.Scan(&id, &en) == nil {
					totalProxies++
					if en != 0 {
						enabledProxies[id] = true
					}
				}
			}
			_ = rows.Close()
		}
	}
	exits := make(map[string]string)
	if tbls["country_exits"] {
		rows, err := tx.QueryContext(ctx, `SELECT country_code, proxy_id FROM country_exits`)
		if err == nil {
			for rows.Next() {
				var cc, pid string
				if rows.Scan(&cc, &pid) == nil {
					exits[strings.ToUpper(strings.TrimSpace(cc))] = strings.TrimSpace(pid)
				}
			}
			_ = rows.Close()
		}
	}
	unread := 0
	for _, m := range msgs {
		if m.Direction == "in" && m.Read == 0 {
			unread++
		}
	}

	countryFn := opts.CountryResolver
	if countryFn == nil {
		countryFn = defaultMCCCountry
	}

	plan := planV1Ownership(lines, msgs, calls, parts, confirmedLineSet(opts.ConfirmedHistoryLines))
	rep := PreflightReport{
		Inspection: insp,
		Counts: MigrationCounts{
			Lines:          len(lines),
			Messages:       len(msgs),
			UnreadMessages: unread,
			SMSParts:       len(parts),
			Calls:          len(calls),
			Proxies:        totalProxies,
			CountryExits:   len(exits),
		},
		UnconfirmedHistory: plan.unconfirmedHistory,
		SIMHashChecks:      plan.simHashChecks,
	}

	byPort := groupLinesByPort(lines)
	byICCID := make(map[string][]v1Line)
	for _, l := range lines {
		iccid := strings.TrimSpace(l.ICCID)
		cardKey := plan.lineCard[l.ID]
		if iccid == "" {
			rep.UnassignedLines = append(rep.UnassignedLines, l.ID)
		}
		byICCID[cardKey] = append(byICCID[cardKey], l)

		if _, _, amb := resolveV1ReaderIdentity(l, byPort[strings.ToLower(strings.TrimSpace(l.ReaderPort))]); amb {
			rep.AmbiguousReaders = append(rep.AmbiguousReaders, l.ID)
		}
		if l.Enabled != 0 {
			if reason := strategyAReason(l, enabledProxies, exits, countryFn); reason != "" {
				rep.StrategyAWaitingCards = append(rep.StrategyAWaitingCards, StrategyAWarning{
					ICCID:        cardKey,
					LegacyLineID: l.ID,
					Name:         l.Name,
					ProxyMode:    l.ProxyMode,
					ProxyID:      l.ProxyID,
					MCC:          l.MCC,
					Reason:       reason,
				})
			}
		}
		planExt := ExtensionPlan{
			LegacyLineID: l.ID,
			Username:     l.SIPUsername,
			BindType:     "card",
			TargetCard:   cardKey,
			Enabled:      iccid != "",
			Reason:       "preserve legacy ICCID-bound extension as card-bound",
		}
		if iccid == "" {
			planExt.Reason = "unassigned legacy line extension archived disabled"
		}
		rep.SIPExtensionsPlan = append(rep.SIPExtensionsPlan, planExt)
	}

	iccids := make([]string, 0, len(byICCID))
	for k := range byICCID {
		iccids = append(iccids, k)
	}
	sort.Strings(iccids)
	for _, iccid := range iccids {
		rows := byICCID[iccid]
		if conflicts := linePolicyConflicts(rows); len(conflicts) > 0 {
			ids := make([]string, len(rows))
			for i, r := range rows {
				ids[i] = r.ID
			}
			rep.PolicyConflicts = append(rep.PolicyConflicts, PolicyConflictSummary{
				ICCID:          iccid,
				LegacyLineIDs:  ids,
				ConflictFields: conflicts,
			})
		}
	}

	// Call collision preview using planned historical owners.
	callGroups := make(map[string][]v1Call)
	for _, c := range calls {
		ck := plan.callOwner[c.ID] + "\x00" + c.CallID
		callGroups[ck] = append(callGroups[ck], c)
	}
	for ck, grp := range callGroups {
		if len(grp) <= 1 {
			continue
		}
		sig0 := callBusinessSig(grp[0])
		dedupCount, conflictCount := 1, 0
		for _, c := range grp[1:] {
			if callBusinessSig(c) == sig0 {
				dedupCount++
			} else {
				conflictCount++
			}
		}
		if dedupCount == 1 {
			dedupCount = 0
		}
		pair := strings.SplitN(ck, "\x00", 2)
		rep.CallCollisions = append(rep.CallCollisions, CollisionSummary{
			Entity:           "call",
			CardICCID:        pair[0],
			Key:              pair[1],
			TotalRows:        len(grp),
			DedupMergedRows:  dedupCount,
			ConflictArchived: conflictCount,
		})
	}

	// SMS part collision preview using planned historical owners.
	partGroups := make(map[string][]v1SMSPart)
	for _, p := range parts {
		targetSIM := canonicalMigratedPartSIM(plan.partOwner[p.ID], p.SIM)
		pk := plan.partOwner[p.ID] + "\x00" + targetSIM + "\x00" + p.MessageID
		partGroups[pk] = append(partGroups[pk], p)
	}
	for pk, grp := range partGroups {
		if len(grp) <= 1 {
			continue
		}
		sig0 := smsPartBusinessSig(grp[0])
		dedupCount, conflictCount := 1, 0
		for _, p := range grp[1:] {
			if smsPartBusinessSig(p) == sig0 {
				dedupCount++
			} else {
				conflictCount++
			}
		}
		if dedupCount == 1 {
			dedupCount = 0
		}
		seg := strings.SplitN(pk, "\x00", 3)
		rep.SMSPartCollisions = append(rep.SMSPartCollisions, CollisionSummary{
			Entity:           "sms_part",
			CardICCID:        seg[0],
			Key:              seg[1] + "/" + seg[2],
			TotalRows:        len(grp),
			DedupMergedRows:  dedupCount,
			ConflictArchived: conflictCount,
		})
	}
	return rep, nil
}

// DryRunMigrateOnCopy creates an isolated 0700 subdirectory inside workDir
// (refusing when workDir matches the source database's directory), snapshots
// srcPath via SQLite online backup, and migrates only that isolated copy.
func DryRunMigrateOnCopy(ctx context.Context, srcPath, workDir string, opts MigrateOptions) (MigrationResult, error) {
	if strings.TrimSpace(srcPath) == "" || strings.TrimSpace(workDir) == "" {
		return MigrationResult{}, errors.New("store: source path and workDir are required")
	}
	srcAbs, err := filepath.Abs(srcPath)
	if err != nil {
		return MigrationResult{}, err
	}
	srcInfo, err := os.Stat(srcAbs)
	if err != nil {
		return MigrationResult{}, err
	}
	if srcInfo.IsDir() {
		return MigrationResult{}, fmt.Errorf("store: source path %s is a directory", srcAbs)
	}
	if sameDir(workDir, filepath.Dir(srcAbs)) {
		return MigrationResult{}, fmt.Errorf("store: workDir must be distinct from source database directory")
	}
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return MigrationResult{}, err
	}
	runDir, err := os.MkdirTemp(workDir, "dryrun-*")
	if err != nil {
		return MigrationResult{}, err
	}
	if err := os.Chmod(runDir, 0o700); err != nil {
		return MigrationResult{}, err
	}
	copyPath := filepath.Join(runDir, filepath.Base(srcAbs))
	if err := CopyConsistentSnapshot(srcAbs, copyPath); err != nil {
		return MigrationResult{}, err
	}
	opts.BackupDir = runDir
	return MigrateV1ToV2(ctx, copyPath, opts)
}

type expectedSimCard struct {
	iccid                string
	autoStart            int
	needsReview          int
	archivedUnassigned   int
	pin                  string
	proxyMode            string
	proxyID              string
	epdgOverride         string
	apnOverride          string
	epdgSkipCertVerify   int
	carrierOverridesYAML string
	imei                 string
	userAgent            string
}

// MigrateV1ToV2 creates a verified 0600 backup, renames v1 tables to legacy_*_v1
// (never dropping them), builds the revised v2 schema with idx_v2_* indexes,
// migrates all rows with provenance and conflict archiving, and enforces the
// 3-step + semantic reconciliation checks inside the same transaction.
func MigrateV1ToV2(ctx context.Context, dbPath string, opts MigrateOptions) (MigrationResult, error) {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()
	nowMs := now.UnixMilli()

	preflight, err := PreflightV1ToV2(ctx, dbPath, opts.PreflightOptions)
	if err != nil {
		return MigrationResult{Preflight: preflight}, err
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return MigrationResult{Preflight: preflight}, err
	}
	backupDir := opts.BackupDir
	if backupDir == "" {
		backupDir = filepath.Dir(absPath)
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return MigrationResult{Preflight: preflight}, err
	}
	backupPath := filepath.Join(backupDir, fmt.Sprintf("%s.v1-backup-%s.db", filepath.Base(absPath), now.Format("20060102-150405.000")))
	if _, _, _, err := ensureIsolatedTarget(absPath, backupPath); err != nil {
		return MigrationResult{Preflight: preflight}, fmt.Errorf("store: backup path unsafe: %w", err)
	}

	dsn := absPath + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return MigrationResult{Preflight: preflight}, err
	}
	db.SetMaxOpenConns(1)
	defer func() { _ = db.Close() }()

	if _, err := db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return MigrationResult{Preflight: preflight}, fmt.Errorf("store: checkpoint before backup: %w", err)
	}
	escapedBackup := strings.ReplaceAll(backupPath, "'", "''")
	if _, err := db.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", escapedBackup)); err != nil {
		return MigrationResult{Preflight: preflight}, fmt.Errorf("store: vacuum backup: %w", err)
	}
	if err := os.Chmod(backupPath, 0o600); err != nil {
		return MigrationResult{Preflight: preflight}, err
	}
	backupSHA, err := fileSHA256(backupPath)
	if err != nil {
		return MigrationResult{Preflight: preflight}, err
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return MigrationResult{Preflight: preflight}, err
	}
	defer func() { _ = tx.Rollback() }()

	tbls, err := tableSet(ctx, tx)
	if err != nil {
		return MigrationResult{Preflight: preflight}, err
	}
	hasSMSParts := tbls["sms_parts"]
	renameTables := []string{"lines", "messages", "calls"}
	if hasSMSParts {
		renameTables = append(renameTables, "sms_parts")
	}
	for _, t := range renameTables {
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("ALTER TABLE %s RENAME TO legacy_%s_v1", t, t)); err != nil {
			return MigrationResult{Preflight: preflight}, fmt.Errorf("store: rename %s: %w", t, err)
		}
	}
	for _, stmt := range V2SchemaStatements {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return MigrationResult{Preflight: preflight}, fmt.Errorf("store: create v2 schema: %w", err)
		}
	}

	lines, err := loadV1Lines(ctx, tx, "legacy_lines_v1")
	if err != nil {
		return MigrationResult{Preflight: preflight}, err
	}
	msgs, err := loadV1Messages(ctx, tx, "legacy_messages_v1")
	if err != nil {
		return MigrationResult{Preflight: preflight}, err
	}
	calls, err := loadV1Calls(ctx, tx, "legacy_calls_v1")
	if err != nil {
		return MigrationResult{Preflight: preflight}, err
	}
	var parts []v1SMSPart
	if hasSMSParts {
		parts, err = loadV1SMSParts(ctx, tx, "legacy_sms_parts_v1")
		if err != nil {
			return MigrationResult{Preflight: preflight}, err
		}
	}

	plan := planV1Ownership(lines, msgs, calls, parts, confirmedLineSet(opts.ConfirmedHistoryLines))

	// Build physical readers independently from card IMEI/UA while preserving
	// pcsc-lite hex slot numbers and flagging unparseable multi-slot names ambiguous.
	byPort := groupLinesByPort(lines)
	readerIDByLine := make(map[string]string, len(lines))
	readerIDByKey := make(map[string]string)
	for _, l := range lines {
		port := strings.TrimSpace(l.ReaderPort)
		name := strings.TrimSpace(l.ReaderName)
		if port == "" && name == "" {
			continue
		}
		key, slotNo, amb := resolveV1ReaderIdentity(l, byPort[strings.ToLower(port)])
		if existing, ok := readerIDByKey[key]; ok {
			readerIDByLine[l.ID] = existing
			continue
		}
		rid := "rdr-" + uuid.NewString()[:8]
		display := name
		if display == "" {
			display = port
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO readers
			(id, reader_key, usb_path, serial_no, slot_no, reader_name, display_name, default_imei, default_user_agent, identity_ambiguous, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
			rid, key, port, "", slotNo, name, display, generateValidIMEI(), "", boolInt(amb), nowMs, nowMs,
		); err != nil {
			return MigrationResult{Preflight: preflight}, fmt.Errorf("store: insert reader for %s: %w", l.ID, err)
		}
		readerIDByKey[key] = rid
		readerIDByLine[l.ID] = rid
	}

	// Group lines by current card key and insert sim_cards + conflicts.
	byICCID := make(map[string][]v1Line)
	for _, l := range lines {
		cardKey := plan.lineCard[l.ID]
		byICCID[cardKey] = append(byICCID[cardKey], l)
	}
	cardKeys := make([]string, 0, len(byICCID))
	for k := range byICCID {
		cardKeys = append(cardKeys, k)
	}
	sort.Strings(cardKeys)

	expectedCards := make(map[string]expectedSimCard, len(byICCID)+len(plan.extraUnassignedCards))
	for _, cardKey := range cardKeys {
		grp := byICCID[cardKey]
		base := grp[0]
		archived := strings.HasPrefix(cardKey, "unassigned:")
		conflicts := linePolicyConflicts(grp)
		needsReview := len(conflicts) > 0
		autoStart := base.Enabled != 0 && !needsReview && !archived
		pin := base.PIN
		if needsReview {
			pin = ""
		}
		proxyMode := strings.ToLower(strings.TrimSpace(base.ProxyMode))
		if proxyMode != "proxy" && proxyMode != "direct" {
			proxyMode = "auto"
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO sim_cards
			(iccid, name, imsi, mcc, mnc, msisdn, smsc, pin, imei, user_agent, epdg_override, apn_override, epdg_skip_cert_verify, carrier_overrides_yaml, proxy_mode, proxy_id, auto_start, policy_version, needs_review, fallback_to_reader_ext, archived_unassigned, last_reader_id, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,0,?,?,?,?)`,
			cardKey, base.Name, base.IMSI, base.MCC, base.MNC, base.MSISDN, base.SMSC,
			pin, base.IMEI, base.UserAgent, base.EPDGOverride, base.APNOverride,
			base.EPDGSkipCertVerify, base.CarrierOverridesYAML, proxyMode, base.ProxyID,
			boolInt(autoStart), boolInt(needsReview), boolInt(archived), readerIDByLine[base.ID], nowMs, nowMs,
		); err != nil {
			return MigrationResult{Preflight: preflight}, fmt.Errorf("store: insert sim_card %s: %w", cardKey, err)
		}
		expectedCards[cardKey] = expectedSimCard{
			iccid:                cardKey,
			autoStart:            boolInt(autoStart),
			needsReview:          boolInt(needsReview),
			archivedUnassigned:   boolInt(archived),
			pin:                  pin,
			proxyMode:            proxyMode,
			proxyID:              base.ProxyID,
			epdgOverride:         base.EPDGOverride,
			apnOverride:          base.APNOverride,
			epdgSkipCertVerify:   base.EPDGSkipCertVerify,
			carrierOverridesYAML: base.CarrierOverridesYAML,
			imei:                 base.IMEI,
			userAgent:            base.UserAgent,
		}
		if needsReview {
			cJSON, _ := json.Marshal(conflicts)
			for _, r := range grp {
				if _, err := tx.ExecContext(ctx, `INSERT INTO migration_conflicts (iccid, legacy_line_id, conflict_fields, snapshot_json, created_at) VALUES (?,?,?,?,?)`,
					cardKey, r.ID, string(cJSON), redactedLineSnapshot(r), nowMs,
				); err != nil {
					return MigrationResult{Preflight: preflight}, err
				}
			}
		}
		disp := "migrated"
		if len(grp) > 1 {
			disp = "dedup_merged"
		}
		if needsReview {
			disp = "conflict_archived"
		}
		for _, r := range grp {
			if _, err := tx.ExecContext(ctx, `INSERT INTO migration_provenance (entity_type, legacy_line_id, legacy_row_id, target_table, target_id, disposition, created_at) VALUES ('line',?,?,'sim_cards',?,?,?)`,
				r.ID, r.ID, cardKey, disp, nowMs,
			); err != nil {
				return MigrationResult{Preflight: preflight}, err
			}
		}
	}

	// Insert archived unassigned buckets needed by contrary-SIM historical rows.
	extraKeys := make([]string, 0, len(plan.extraUnassignedCards))
	for k := range plan.extraUnassignedCards {
		extraKeys = append(extraKeys, k)
	}
	sort.Strings(extraKeys)
	for _, cardKey := range extraKeys {
		orig := plan.extraUnassignedCards[cardKey]
		bucketName := "Unassigned history (" + orig.ID + ")"
		if _, err := tx.ExecContext(ctx, `INSERT INTO sim_cards
			(iccid, name, proxy_mode, auto_start, policy_version, needs_review, fallback_to_reader_ext, archived_unassigned, last_reader_id, created_at, updated_at)
			VALUES (?,?,'auto',0,1,0,0,1,?,?,?)`,
			cardKey, bucketName, readerIDByLine[orig.ID], nowMs, nowMs,
		); err != nil {
			return MigrationResult{Preflight: preflight}, fmt.Errorf("store: insert archive card %s: %w", cardKey, err)
		}
		expectedCards[cardKey] = expectedSimCard{
			iccid:              cardKey,
			autoStart:          0,
			needsReview:        0,
			archivedUnassigned: 1,
			proxyMode:          "auto",
		}
	}

	// Preserve every legacy SIP extension as card-bound (disabled if unassigned).
	for _, l := range lines {
		cardKey := plan.lineCard[l.ID]
		enabled := !strings.HasPrefix(cardKey, "unassigned:")
		extID := "ext-" + uuid.NewString()[:8]
		if _, err := tx.ExecContext(ctx, `INSERT INTO sip_extensions
			(id, username, password, bind_type, reader_id, card_iccid, priority, enabled, legacy_line_id, created_at, updated_at)
			VALUES (?,?,?,'card','',?,100,?,?,?,?)`,
			extID, l.SIPUsername, l.SIPPassword, cardKey, boolInt(enabled), l.ID, nowMs, nowMs,
		); err != nil {
			return MigrationResult{Preflight: preflight}, fmt.Errorf("store: insert sip_extension for %s: %w", l.ID, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO migration_provenance (entity_type, legacy_line_id, legacy_row_id, target_table, target_id, disposition, created_at) VALUES ('sip_ext',?,?,'sip_extensions',?,'migrated',?)`,
			l.ID, l.ID, extID, nowMs,
		); err != nil {
			return MigrationResult{Preflight: preflight}, err
		}
	}

	// Migrate messages 1:1 using planned historical ownership.
	for _, m := range msgs {
		cardKey := plan.msgOwner[m.ID]
		var dedup any
		if m.DedupKey.Valid && m.DedupKey.String != "" {
			dedup = m.DedupKey.String
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO messages
			(id, card_iccid, reader_id, legacy_line_id, direction, peer, body, status, dedup_key, read, incomplete, created_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
			m.ID, cardKey, readerIDByLine[m.LineID], m.LineID, m.Direction, m.Peer, m.Body, m.Status, dedup, m.Read, m.Incomplete, m.CreatedAt,
		); err != nil {
			return MigrationResult{Preflight: preflight}, fmt.Errorf("store: insert message %s: %w", m.ID, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO migration_provenance (entity_type, legacy_line_id, legacy_row_id, target_table, target_id, disposition, created_at) VALUES ('message',?,?,'messages',?,'migrated',?)`,
			m.LineID, m.ID, m.ID, nowMs,
		); err != nil {
			return MigrationResult{Preflight: preflight}, err
		}
	}

	// Migrate calls with planned historical ownership and exact provenance.
	type seenCall struct {
		targetID string
		sig      string
		lineID   string
		rowID    string
		marked   bool
	}
	seenCalls := make(map[string]*seenCall)
	for _, c := range calls {
		cardKey := plan.callOwner[c.ID]
		key := cardKey + "\x00" + c.CallID
		sig := callBusinessSig(c)
		if first, exists := seenCalls[key]; !exists {
			var ans, end any
			if c.AnsweredAt.Valid {
				ans = c.AnsweredAt.Int64
			}
			if c.EndedAt.Valid {
				end = c.EndedAt.Int64
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO calls
				(id, card_iccid, reader_id, legacy_line_id, call_id, direction, peer, state, codec, reason, started_at, answered_at, ended_at, duration_sec)
				VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				c.ID, cardKey, readerIDByLine[c.LineID], c.LineID, c.CallID, c.Direction, c.Peer, c.State, c.Codec, c.Reason, c.StartedAt, ans, end, c.DurationSec,
			); err != nil {
				return MigrationResult{Preflight: preflight}, fmt.Errorf("store: insert call %s: %w", c.ID, err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO migration_provenance (entity_type, legacy_line_id, legacy_row_id, target_table, target_id, disposition, created_at) VALUES ('call',?,?,'calls',?,'migrated',?)`,
				c.LineID, c.ID, c.ID, nowMs,
			); err != nil {
				return MigrationResult{Preflight: preflight}, err
			}
			seenCalls[key] = &seenCall{targetID: c.ID, sig: sig, lineID: c.LineID, rowID: c.ID}
		} else if first.sig == sig {
			if !first.marked {
				if _, err := tx.ExecContext(ctx, `UPDATE migration_provenance SET disposition='dedup_merged' WHERE entity_type='call' AND legacy_line_id=? AND legacy_row_id=?`, first.lineID, first.rowID); err != nil {
					return MigrationResult{Preflight: preflight}, err
				}
				first.marked = true
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO migration_provenance (entity_type, legacy_line_id, legacy_row_id, target_table, target_id, disposition, created_at) VALUES ('call',?,?,'calls',?,'dedup_merged',?)`,
				c.LineID, c.ID, first.targetID, nowMs,
			); err != nil {
				return MigrationResult{Preflight: preflight}, err
			}
		} else {
			var ans, end any
			if c.AnsweredAt.Valid {
				ans = c.AnsweredAt.Int64
			}
			if c.EndedAt.Valid {
				end = c.EndedAt.Int64
			}
			r, err := tx.ExecContext(ctx, `INSERT INTO migration_conflict_calls
				(card_iccid, legacy_line_id, legacy_row_id, call_id, direction, peer, state, codec, reason, started_at, answered_at, ended_at, duration_sec, conflict_with)
				VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				cardKey, c.LineID, c.ID, c.CallID, c.Direction, c.Peer, c.State, c.Codec, c.Reason, c.StartedAt, ans, end, c.DurationSec, first.targetID,
			)
			if err != nil {
				return MigrationResult{Preflight: preflight}, err
			}
			aid, _ := r.LastInsertId()
			if _, err := tx.ExecContext(ctx, `INSERT INTO migration_provenance (entity_type, legacy_line_id, legacy_row_id, target_table, target_id, disposition, created_at) VALUES ('call',?,?,'migration_conflict_calls',?,'conflict_archived',?)`,
				c.LineID, c.ID, fmt.Sprintf("%d", aid), nowMs,
			); err != nil {
				return MigrationResult{Preflight: preflight}, err
			}
		}
	}

	// Migrate sms_parts with planned historical ownership.
	seenParts := make(map[string]*seenCall)
	for _, p := range parts {
		cardKey := plan.partOwner[p.ID]
		targetSIM := canonicalMigratedPartSIM(cardKey, p.SIM)
		key := cardKey + "\x00" + targetSIM + "\x00" + p.MessageID
		sig := smsPartBusinessSig(p)
		oldRowID := fmt.Sprintf("%d", p.ID)
		if first, exists := seenParts[key]; !exists {
			r, err := tx.ExecContext(ctx, `INSERT INTO sms_parts
				(card_iccid, sim, message_id, legacy_line_id, legacy_part_id, sender, sender_key, ref_bits, ref, total, seq, content, alphabet, payload, lang_lock, lang_shift, ambiguous, at, received_at, assembled_id)
				VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				cardKey, targetSIM, p.MessageID, p.LineID, p.ID, p.Sender, p.SenderKey, p.RefBits, p.Ref, p.Total, p.Seq,
				p.Content, p.Alphabet, p.Payload, p.LangLock, p.LangShift, p.Ambiguous, p.At, p.ReceivedAt, p.AssembledID,
			)
			if err != nil {
				return MigrationResult{Preflight: preflight}, fmt.Errorf("store: insert sms_part %d: %w", p.ID, err)
			}
			nid, _ := r.LastInsertId()
			nidStr := fmt.Sprintf("%d", nid)
			if _, err := tx.ExecContext(ctx, `INSERT INTO migration_provenance (entity_type, legacy_line_id, legacy_row_id, target_table, target_id, disposition, created_at) VALUES ('sms_part',?,?,'sms_parts',?,'migrated',?)`,
				p.LineID, oldRowID, nidStr, nowMs,
			); err != nil {
				return MigrationResult{Preflight: preflight}, err
			}
			seenParts[key] = &seenCall{targetID: nidStr, sig: sig, lineID: p.LineID, rowID: oldRowID}
		} else if first.sig == sig {
			if !first.marked {
				if _, err := tx.ExecContext(ctx, `UPDATE migration_provenance SET disposition='dedup_merged' WHERE entity_type='sms_part' AND legacy_line_id=? AND legacy_row_id=?`, first.lineID, first.rowID); err != nil {
					return MigrationResult{Preflight: preflight}, err
				}
				first.marked = true
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO migration_provenance (entity_type, legacy_line_id, legacy_row_id, target_table, target_id, disposition, created_at) VALUES ('sms_part',?,?,'sms_parts',?,'dedup_merged',?)`,
				p.LineID, oldRowID, first.targetID, nowMs,
			); err != nil {
				return MigrationResult{Preflight: preflight}, err
			}
		} else {
			r, err := tx.ExecContext(ctx, `INSERT INTO migration_conflict_sms_parts
				(card_iccid, sim, message_id, legacy_line_id, legacy_part_id, sender, sender_key, ref_bits, ref, total, seq, content, alphabet, payload, lang_lock, lang_shift, ambiguous, at, received_at, assembled_id, conflict_with)
				VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				cardKey, targetSIM, p.MessageID, p.LineID, p.ID, p.Sender, p.SenderKey, p.RefBits, p.Ref, p.Total, p.Seq,
				p.Content, p.Alphabet, p.Payload, p.LangLock, p.LangShift, p.Ambiguous, p.At, p.ReceivedAt, p.AssembledID, first.targetID,
			)
			if err != nil {
				return MigrationResult{Preflight: preflight}, err
			}
			aid, _ := r.LastInsertId()
			if _, err := tx.ExecContext(ctx, `INSERT INTO migration_provenance (entity_type, legacy_line_id, legacy_row_id, target_table, target_id, disposition, created_at) VALUES ('sms_part',?,?,'migration_conflict_sms_parts',?,'conflict_archived',?)`,
				p.LineID, oldRowID, fmt.Sprintf("%d", aid), nowMs,
			); err != nil {
				return MigrationResult{Preflight: preflight}, err
			}
		}
	}

	// Write schema_meta.
	meta := map[string]string{
		"version":       CurrentV2SchemaVersion,
		"migrated_from": string(preflight.Inspection.Kind),
		"migrated_at":   now.Format(time.RFC3339Nano),
		"backup_path":   backupPath,
		"backup_sha256": backupSHA,
		"image_digest":  opts.ImageDigest,
	}
	for k, v := range meta {
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_meta (key, value, updated_at) VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`, k, v, nowMs); err != nil {
			return MigrationResult{Preflight: preflight}, err
		}
	}

	if opts.TestHookBeforeReconcile != nil {
		if err := opts.TestHookBeforeReconcile(tx); err != nil {
			return MigrationResult{Preflight: preflight}, err
		}
	}

	reconcile, verifiedIdx, integ, fkCount, err := reconcileMigrationTx(
		ctx, tx, hasSMSParts, preflight.Counts.UnreadMessages, preflight.Counts.CountryExits,
		plan, expectedCards, lines, msgs, calls, parts,
	)
	if err != nil {
		return MigrationResult{Preflight: preflight}, err
	}
	if err := tx.Commit(); err != nil {
		return MigrationResult{Preflight: preflight}, err
	}
	return MigrationResult{
		Preflight:            preflight,
		WorkDBPath:           absPath,
		BackupPath:           backupPath,
		BackupSHA256:         backupSHA,
		ImageDigest:          opts.ImageDigest,
		MigratedAt:           now,
		Reconciliation:       reconcile,
		V2IndexesVerified:    verifiedIdx,
		IntegrityCheck:       integ,
		ForeignKeyViolations: fkCount,
	}, nil
}

func reconcileMigrationTx(
	ctx context.Context,
	tx *sql.Tx,
	hasSMSParts bool,
	expectedUnread, expectedCountryExits int,
	plan v1OwnershipPlan,
	expectedCards map[string]expectedSimCard,
	lines []v1Line,
	msgs []v1Message,
	calls []v1Call,
	parts []v1SMSPart,
) ([]ReconciliationCounts, []string, string, int, error) {
	type spec struct {
		entity   string
		oldQuery string
		mainTbl  string
		archTbl  string
	}
	specs := []spec{
		{"line", `SELECT id, id FROM legacy_lines_v1`, "sim_cards", ""},
		{"sip_ext", `SELECT id, id FROM legacy_lines_v1`, "sip_extensions", ""},
		{"message", `SELECT line_id, id FROM legacy_messages_v1`, "messages", ""},
		{"call", `SELECT line_id, id FROM legacy_calls_v1`, "calls", "migration_conflict_calls"},
	}
	if hasSMSParts {
		specs = append(specs, spec{"sms_part", `SELECT line_id, CAST(id AS TEXT) FROM legacy_sms_parts_v1`, "sms_parts", "migration_conflict_sms_parts"})
	}

	var out []ReconciliationCounts
	for _, sp := range specs {
		var rc ReconciliationCounts
		rc.Entity = sp.entity
		oldCountSQL := fmt.Sprintf("SELECT COUNT(*) FROM (%s)", sp.oldQuery)
		if err := tx.QueryRowContext(ctx, oldCountSQL).Scan(&rc.OldCount); err != nil {
			return nil, nil, "", 0, err
		}
		if err := tx.QueryRowContext(ctx, `SELECT
			COALESCE(SUM(CASE WHEN disposition='migrated' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN disposition='dedup_merged' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN disposition='conflict_archived' THEN 1 ELSE 0 END), 0)
			FROM migration_provenance WHERE entity_type=?`, sp.entity).Scan(&rc.Migrated, &rc.DedupMerged, &rc.ConflictArchived); err != nil {
			return nil, nil, "", 0, err
		}
		// Step 1: exact provenance sum formula
		if rc.OldCount != rc.Migrated+rc.DedupMerged+rc.ConflictArchived {
			return nil, nil, "", 0, fmt.Errorf("reconcile %s count mismatch: old=%d migrated=%d dedup=%d conflict=%d",
				sp.entity, rc.OldCount, rc.Migrated, rc.DedupMerged, rc.ConflictArchived)
		}
		// Step 2: bidirectional EXCEPT on (legacy_line_id, legacy_row_id)
		provQuery := fmt.Sprintf(`SELECT legacy_line_id, legacy_row_id FROM migration_provenance WHERE entity_type='%s'`, sp.entity)
		if err := tx.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(*) FROM (%s EXCEPT %s)`, sp.oldQuery, provQuery)).Scan(&rc.UnmatchedOld); err != nil {
			return nil, nil, "", 0, err
		}
		if err := tx.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(*) FROM (%s EXCEPT %s)`, provQuery, sp.oldQuery)).Scan(&rc.UnmatchedProv); err != nil {
			return nil, nil, "", 0, err
		}
		if rc.UnmatchedOld != 0 || rc.UnmatchedProv != 0 {
			return nil, nil, "", 0, fmt.Errorf("reconcile %s EXCEPT mismatch: unmatched_old=%d unmatched_prov=%d",
				sp.entity, rc.UnmatchedOld, rc.UnmatchedProv)
		}
		_ = tx.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(*) FROM %s`, sp.mainTbl)).Scan(&rc.MainTableRows)
		if sp.archTbl != "" {
			_ = tx.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(*) FROM %s`, sp.archTbl)).Scan(&rc.ArchiveTableRows)
		}
		out = append(out, rc)
	}

	// Step 3a: validate allowed (entity_type, target_table) pairs and integer PK joins.
	var badPair int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM migration_provenance WHERE NOT (
		(entity_type='line'     AND target_table='sim_cards') OR
		(entity_type='sip_ext'  AND target_table='sip_extensions') OR
		(entity_type='message'  AND target_table='messages') OR
		(entity_type='call'     AND target_table IN ('calls','migration_conflict_calls')) OR
		(entity_type='sms_part' AND target_table IN ('sms_parts','migration_conflict_sms_parts'))
	)`).Scan(&badPair); err != nil {
		return nil, nil, "", 0, err
	}
	if badPair != 0 {
		return nil, nil, "", 0, fmt.Errorf("reconcile: %d provenance rows have invalid entity/target_table pairs", badPair)
	}
	var badIntTarget int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM migration_provenance
		WHERE target_table IN ('migration_conflict_calls','sms_parts','migration_conflict_sms_parts')
		AND (target_id = '' OR target_id GLOB '*[^0-9]*')`).Scan(&badIntTarget); err != nil {
		return nil, nil, "", 0, err
	}
	if badIntTarget != 0 {
		return nil, nil, "", 0, fmt.Errorf("reconcile: %d integer-PK provenance target_ids are malformed", badIntTarget)
	}

	// Step 3b: set-based dangling target checks using integer PKs where applicable.
	danglingChecks := []struct {
		label string
		sql   string
	}{
		{"sim_cards", `SELECT COUNT(*) FROM migration_provenance mp WHERE mp.target_table='sim_cards' AND NOT EXISTS (SELECT 1 FROM sim_cards t WHERE t.iccid = mp.target_id)`},
		{"sip_extensions", `SELECT COUNT(*) FROM migration_provenance mp WHERE mp.target_table='sip_extensions' AND NOT EXISTS (SELECT 1 FROM sip_extensions t WHERE t.id = mp.target_id)`},
		{"messages", `SELECT COUNT(*) FROM migration_provenance mp WHERE mp.target_table='messages' AND NOT EXISTS (SELECT 1 FROM messages t WHERE t.id = mp.target_id)`},
		{"calls", `SELECT COUNT(*) FROM migration_provenance mp WHERE mp.target_table='calls' AND NOT EXISTS (SELECT 1 FROM calls t WHERE t.id = mp.target_id)`},
		{"migration_conflict_calls", `SELECT COUNT(*) FROM migration_provenance mp WHERE mp.target_table='migration_conflict_calls' AND NOT EXISTS (SELECT 1 FROM migration_conflict_calls t WHERE t.archive_id = CAST(mp.target_id AS INTEGER))`},
		{"sms_parts", `SELECT COUNT(*) FROM migration_provenance mp WHERE mp.target_table='sms_parts' AND NOT EXISTS (SELECT 1 FROM sms_parts t WHERE t.id = CAST(mp.target_id AS INTEGER))`},
		{"migration_conflict_sms_parts", `SELECT COUNT(*) FROM migration_provenance mp WHERE mp.target_table='migration_conflict_sms_parts' AND NOT EXISTS (SELECT 1 FROM migration_conflict_sms_parts t WHERE t.archive_id = CAST(mp.target_id AS INTEGER))`},
	}
	for _, dc := range danglingChecks {
		var n int
		if err := tx.QueryRowContext(ctx, dc.sql).Scan(&n); err != nil {
			return nil, nil, "", 0, err
		}
		if n != 0 {
			return nil, nil, "", 0, fmt.Errorf("reconcile: %d dangling provenance targets in %s", n, dc.label)
		}
	}

	// Step 3c: ensure no target row exists without provenance backing.
	orphanChecks := []struct {
		label string
		sql   string
	}{
		{"sip_extensions", `SELECT COUNT(*) FROM sip_extensions t WHERE NOT EXISTS (SELECT 1 FROM migration_provenance mp WHERE mp.target_table='sip_extensions' AND mp.target_id = t.id)`},
		{"messages", `SELECT COUNT(*) FROM messages t WHERE NOT EXISTS (SELECT 1 FROM migration_provenance mp WHERE mp.target_table='messages' AND mp.target_id = t.id)`},
		{"calls", `SELECT COUNT(*) FROM calls t WHERE NOT EXISTS (SELECT 1 FROM migration_provenance mp WHERE mp.target_table='calls' AND mp.target_id = t.id)`},
		{"migration_conflict_calls", `SELECT COUNT(*) FROM migration_conflict_calls t WHERE NOT EXISTS (SELECT 1 FROM migration_provenance mp WHERE mp.target_table='migration_conflict_calls' AND CAST(mp.target_id AS INTEGER) = t.archive_id)`},
		{"sms_parts", `SELECT COUNT(*) FROM sms_parts t WHERE NOT EXISTS (SELECT 1 FROM migration_provenance mp WHERE mp.target_table='sms_parts' AND CAST(mp.target_id AS INTEGER) = t.id)`},
		{"migration_conflict_sms_parts", `SELECT COUNT(*) FROM migration_conflict_sms_parts t WHERE NOT EXISTS (SELECT 1 FROM migration_provenance mp WHERE mp.target_table='migration_conflict_sms_parts' AND CAST(mp.target_id AS INTEGER) = t.archive_id)`},
	}
	for _, oc := range orphanChecks {
		var n int
		if err := tx.QueryRowContext(ctx, oc.sql).Scan(&n); err != nil {
			return nil, nil, "", 0, err
		}
		if n != 0 {
			return nil, nil, "", 0, fmt.Errorf("reconcile: %d unreferenced target rows in %s", n, oc.label)
		}
	}

	// Step 3d: semantic content & ownership checks for messages.
	var badMsgProv int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM migration_provenance WHERE entity_type='message' AND target_id != legacy_row_id`).Scan(&badMsgProv); err != nil {
		return nil, nil, "", 0, err
	}
	if badMsgProv != 0 {
		return nil, nil, "", 0, fmt.Errorf("reconcile: %d message provenance target_ids do not match legacy_row_id", badMsgProv)
	}
	msgByID := make(map[string]v1Message, len(msgs))
	legacyDedupKeys := make(map[string]bool)
	for _, m := range msgs {
		msgByID[m.ID] = m
		if m.DedupKey.Valid && strings.TrimSpace(m.DedupKey.String) != "" {
			legacyDedupKeys[strings.TrimSpace(m.DedupKey.String)] = true
		}
	}
	mRows, err := tx.QueryContext(ctx, `SELECT id, card_iccid, legacy_line_id, direction, peer, body, status, dedup_key, read, incomplete, created_at FROM messages`)
	if err != nil {
		return nil, nil, "", 0, err
	}
	msgCount := 0
	for mRows.Next() {
		var id, card, legLine, dir, peer, body, status string
		var dedup sql.NullString
		var rd, inc int
		var createdAt int64
		if err := mRows.Scan(&id, &card, &legLine, &dir, &peer, &body, &status, &dedup, &rd, &inc, &createdAt); err != nil {
			_ = mRows.Close()
			return nil, nil, "", 0, err
		}
		orig, ok := msgByID[id]
		if !ok {
			_ = mRows.Close()
			return nil, nil, "", 0, fmt.Errorf("reconcile: message %s missing in legacy_messages_v1", id)
		}
		wantCard := plan.msgOwner[id]
		if card != wantCard || legLine != orig.LineID || dir != orig.Direction || peer != orig.Peer || body != orig.Body ||
			status != orig.Status || dedup.String != orig.DedupKey.String || rd != orig.Read || inc != orig.Incomplete || createdAt != orig.CreatedAt {
			_ = mRows.Close()
			return nil, nil, "", 0, fmt.Errorf("reconcile: message %s content or owner mismatch", id)
		}
		msgCount++
	}
	_ = mRows.Close()
	if msgCount != len(msgs) {
		return nil, nil, "", 0, fmt.Errorf("reconcile: message count mismatch got=%d want=%d", msgCount, len(msgs))
	}

	// Step 3e: semantic content & ownership checks for calls & conflict calls.
	callByID := make(map[string]v1Call, len(calls))
	for _, c := range calls {
		callByID[c.ID] = c
	}
	checkCallProv := func(table, pkExpr string) error {
		rows, err := tx.QueryContext(ctx, fmt.Sprintf(
			`SELECT mp.legacy_row_id, t.card_iccid, t.call_id, t.direction, t.peer, t.state, t.codec, t.reason, t.started_at, t.answered_at, t.ended_at, t.duration_sec
			 FROM migration_provenance mp
			 JOIN %s t ON %s
			 WHERE mp.entity_type='call' AND mp.target_table='%s'`, table, pkExpr, table))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var legID, card, callID, dir, peer, state, codec, reason string
			var started int64
			var ans, end sql.NullInt64
			var dur int
			if err := rows.Scan(&legID, &card, &callID, &dir, &peer, &state, &codec, &reason, &started, &ans, &end, &dur); err != nil {
				return err
			}
			orig, ok := callByID[legID]
			if !ok {
				return fmt.Errorf("reconcile: call provenance references unknown legacy row %s", legID)
			}
			if card != plan.callOwner[legID] || callID != orig.CallID || dir != orig.Direction || peer != orig.Peer ||
				state != orig.State || codec != orig.Codec || reason != orig.Reason || started != orig.StartedAt ||
				ans.Valid != orig.AnsweredAt.Valid || (ans.Valid && ans.Int64 != orig.AnsweredAt.Int64) ||
				end.Valid != orig.EndedAt.Valid || (end.Valid && end.Int64 != orig.EndedAt.Int64) || dur != orig.DurationSec {
				return fmt.Errorf("reconcile: call %s in %s mismatches legacy row or planned owner", legID, table)
			}
		}
		return rows.Err()
	}
	if err := checkCallProv("calls", "t.id = mp.target_id"); err != nil {
		return nil, nil, "", 0, err
	}
	if err := checkCallProv("migration_conflict_calls", "t.archive_id = CAST(mp.target_id AS INTEGER)"); err != nil {
		return nil, nil, "", 0, err
	}

	// Step 3f: full-field content, raw payload, ownership, and assembled_id checks for sms_parts.
	if hasSMSParts {
		partByID := make(map[string]v1SMSPart, len(parts))
		for _, p := range parts {
			partByID[fmt.Sprintf("%d", p.ID)] = p
		}
		checkPartProv := func(table, pkExpr string) error {
			rows, err := tx.QueryContext(ctx, fmt.Sprintf(
				`SELECT mp.legacy_row_id, t.card_iccid, t.sim, t.message_id, t.sender, t.sender_key,
				        t.ref_bits, t.ref, t.total, t.seq, t.content, t.alphabet, t.payload,
				        t.lang_lock, t.lang_shift, t.ambiguous, t.at, t.received_at, t.assembled_id
				 FROM migration_provenance mp
				 JOIN %s t ON %s
				 WHERE mp.entity_type='sms_part' AND mp.target_table='%s'`, table, pkExpr, table))
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var legID, card, sim, mid, sender, senderKey, content, alphabet, at, aid string
				var refBits, refNum, total, seq, langLock, langShift, ambig int
				var payload []byte
				var recvAt int64
				if err := rows.Scan(
					&legID, &card, &sim, &mid, &sender, &senderKey,
					&refBits, &refNum, &total, &seq, &content, &alphabet, &payload,
					&langLock, &langShift, &ambig, &at, &recvAt, &aid,
				); err != nil {
					return err
				}
				orig, ok := partByID[legID]
				if !ok {
					return fmt.Errorf("reconcile: sms_part provenance references unknown legacy row %s", legID)
				}
				payloadMatch := bytes.Equal(payload, orig.Payload) && (payload == nil) == (orig.Payload == nil)
				wantSIM := canonicalMigratedPartSIM(plan.partOwner[orig.ID], orig.SIM)
				if card != plan.partOwner[orig.ID] || sim != wantSIM || mid != orig.MessageID ||
					sender != orig.Sender || senderKey != orig.SenderKey ||
					refBits != orig.RefBits || refNum != orig.Ref || total != orig.Total || seq != orig.Seq ||
					content != orig.Content || alphabet != orig.Alphabet || !payloadMatch ||
					langLock != orig.LangLock || langShift != orig.LangShift || ambig != orig.Ambiguous ||
					at != orig.At || recvAt != orig.ReceivedAt || aid != orig.AssembledID {
					return fmt.Errorf("reconcile: sms_part %s in %s mismatches legacy row or planned owner", legID, table)
				}
				if strings.TrimSpace(aid) != "" && legacyDedupKeys[strings.TrimSpace(aid)] {
					var match int
					if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages WHERE dedup_key=? AND card_iccid=?`, aid, card).Scan(&match); err != nil {
						return err
					}
					if match != 1 {
						return fmt.Errorf("reconcile: sms_part %s assembled_id link missing or owner mismatch", legID)
					}
				}
			}
			return rows.Err()
		}
		if err := checkPartProv("sms_parts", "t.id = CAST(mp.target_id AS INTEGER)"); err != nil {
			return nil, nil, "", 0, err
		}
		if err := checkPartProv("migration_conflict_sms_parts", "t.archive_id = CAST(mp.target_id AS INTEGER)"); err != nil {
			return nil, nil, "", 0, err
		}
	}

	// Step 3g: verify SIP extension credentials and bindings inside the tx without logging secrets.
	lineByID := make(map[string]v1Line, len(lines))
	for _, l := range lines {
		lineByID[l.ID] = l
	}
	extRows, err := tx.QueryContext(ctx, `SELECT mp.legacy_row_id, e.username, e.password, e.bind_type, e.reader_id, e.card_iccid, e.enabled, e.legacy_line_id
		FROM migration_provenance mp
		JOIN sip_extensions e ON e.id = mp.target_id
		WHERE mp.entity_type='sip_ext'`)
	if err != nil {
		return nil, nil, "", 0, err
	}
	badExtCreds := 0
	extSeen := 0
	for extRows.Next() {
		var legID, user, pass, bindType, rdrID, card, legLine string
		var en int
		if err := extRows.Scan(&legID, &user, &pass, &bindType, &rdrID, &card, &en, &legLine); err != nil {
			_ = extRows.Close()
			return nil, nil, "", 0, err
		}
		extSeen++
		orig, ok := lineByID[legID]
		wantCard := plan.lineCard[legID]
		wantEn := boolInt(!strings.HasPrefix(wantCard, "unassigned:"))
		if !ok || user != orig.SIPUsername || pass != orig.SIPPassword || bindType != "card" || rdrID != "" || card != wantCard || en != wantEn || legLine != legID {
			badExtCreds++
		}
	}
	_ = extRows.Close()
	if badExtCreds != 0 || extSeen != len(lines) {
		return nil, nil, "", 0, fmt.Errorf("reconcile: sip_extensions credential/binding mismatch (bad=%d seen=%d want=%d)", badExtCreds, extSeen, len(lines))
	}

	// Step 3h: verify sim_cards policy fields match migration plan without logging PIN values.
	cRows, err := tx.QueryContext(ctx, `SELECT iccid, auto_start, needs_review, archived_unassigned, pin, proxy_mode, proxy_id, epdg_override, apn_override, epdg_skip_cert_verify, carrier_overrides_yaml, imei, user_agent FROM sim_cards`)
	if err != nil {
		return nil, nil, "", 0, err
	}
	seenCards := 0
	for cRows.Next() {
		var got expectedSimCard
		if err := cRows.Scan(&got.iccid, &got.autoStart, &got.needsReview, &got.archivedUnassigned, &got.pin, &got.proxyMode, &got.proxyID, &got.epdgOverride, &got.apnOverride, &got.epdgSkipCertVerify, &got.carrierOverridesYAML, &got.imei, &got.userAgent); err != nil {
			_ = cRows.Close()
			return nil, nil, "", 0, err
		}
		want, ok := expectedCards[got.iccid]
		if !ok {
			_ = cRows.Close()
			return nil, nil, "", 0, fmt.Errorf("reconcile: unexpected sim_cards row %s", got.iccid)
		}
		var diffs []string
		if got.autoStart != want.autoStart {
			diffs = append(diffs, "auto_start")
		}
		if got.needsReview != want.needsReview {
			diffs = append(diffs, "needs_review")
		}
		if got.archivedUnassigned != want.archivedUnassigned {
			diffs = append(diffs, "archived_unassigned")
		}
		if got.pin != want.pin {
			diffs = append(diffs, "pin")
		}
		if got.proxyMode != want.proxyMode {
			diffs = append(diffs, "proxy_mode")
		}
		if got.proxyID != want.proxyID {
			diffs = append(diffs, "proxy_id")
		}
		if got.epdgOverride != want.epdgOverride {
			diffs = append(diffs, "epdg_override")
		}
		if got.apnOverride != want.apnOverride {
			diffs = append(diffs, "apn_override")
		}
		if got.epdgSkipCertVerify != want.epdgSkipCertVerify {
			diffs = append(diffs, "epdg_skip_cert_verify")
		}
		if got.carrierOverridesYAML != want.carrierOverridesYAML {
			diffs = append(diffs, "carrier_overrides_yaml")
		}
		if got.imei != want.imei {
			diffs = append(diffs, "imei")
		}
		if got.userAgent != want.userAgent {
			diffs = append(diffs, "user_agent")
		}
		if len(diffs) > 0 {
			_ = cRows.Close()
			return nil, nil, "", 0, fmt.Errorf("reconcile: sim_cards %s policy mismatch on fields %v", got.iccid, diffs)
		}
		seenCards++
	}
	_ = cRows.Close()
	if seenCards != len(expectedCards) {
		return nil, nil, "", 0, fmt.Errorf("reconcile: sim_cards count mismatch got=%d want=%d", seenCards, len(expectedCards))
	}

	// Verify all idx_v2_* indexes point strictly to new v2 tables (never legacy_*_v1).
	expectedIdxTable := map[string]string{
		"idx_v2_sip_ext_reader_default": "sip_extensions",
		"idx_v2_sip_ext_card":           "sip_extensions",
		"idx_v2_messages_card_created":  "messages",
		"idx_v2_sms_parts_received":     "sms_parts",
		"idx_v2_sms_parts_assembled":    "sms_parts",
		"idx_v2_sms_parts_segment":      "sms_parts",
		"idx_v2_calls_card_started":     "calls",
		"idx_v2_conflicts_iccid":        "migration_conflicts",
		"idx_v2_prov_legacy":            "migration_provenance",
	}
	ixRows, err := tx.QueryContext(ctx, `SELECT name, tbl_name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_v2_%' ORDER BY name`)
	if err != nil {
		return nil, nil, "", 0, err
	}
	seenIdx := make(map[string]string)
	var verified []string
	for ixRows.Next() {
		var name, tbl string
		if err := ixRows.Scan(&name, &tbl); err != nil {
			_ = ixRows.Close()
			return nil, nil, "", 0, err
		}
		seenIdx[name] = tbl
		verified = append(verified, name+"->"+tbl)
	}
	_ = ixRows.Close()
	for name, wantTbl := range expectedIdxTable {
		if got := seenIdx[name]; got != wantTbl {
			return nil, nil, "", 0, fmt.Errorf("reconcile: index %s attached to %q, want %q", name, got, wantTbl)
		}
	}

	// Verify sip_extensions targets exist.
	var badExt int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sip_extensions e WHERE
		(e.bind_type='reader' AND NOT EXISTS (SELECT 1 FROM readers r WHERE r.id=e.reader_id)) OR
		(e.bind_type='card' AND NOT EXISTS (SELECT 1 FROM sim_cards c WHERE c.iccid=e.card_iccid))`).Scan(&badExt); err != nil {
		return nil, nil, "", 0, err
	}
	if badExt != 0 {
		return nil, nil, "", 0, fmt.Errorf("reconcile: %d sip_extensions reference missing targets", badExt)
	}

	// Verify unread messages and country_exits counts preserved.
	var gotUnread int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages WHERE direction='in' AND read=0`).Scan(&gotUnread); err != nil {
		return nil, nil, "", 0, err
	}
	if gotUnread != expectedUnread {
		return nil, nil, "", 0, fmt.Errorf("reconcile: unread mismatch got=%d want=%d", gotUnread, expectedUnread)
	}
	var gotExits int
	_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM country_exits`).Scan(&gotExits)
	if gotExits != expectedCountryExits {
		return nil, nil, "", 0, fmt.Errorf("reconcile: country_exits mismatch got=%d want=%d", gotExits, expectedCountryExits)
	}

	var integ string
	if err := tx.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integ); err != nil {
		return nil, nil, "", 0, err
	}
	if integ != "ok" {
		return nil, nil, "", 0, fmt.Errorf("reconcile: integrity_check=%q", integ)
	}
	fkRows, err := tx.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return nil, nil, "", 0, err
	}
	fkCount := 0
	for fkRows.Next() {
		fkCount++
	}
	_ = fkRows.Close()
	if fkCount != 0 {
		return nil, nil, "", 0, fmt.Errorf("reconcile: foreign_key_check returned %d violations", fkCount)
	}
	return out, verified, integ, fkCount, nil
}

type DeltaExport struct {
	Since               time.Time        `json:"since"`
	ExportedAt          time.Time        `json:"exported_at"`
	RestorePoint        string           `json:"restore_point,omitempty"`
	Scope               string           `json:"scope"`
	NewMessages         []map[string]any `json:"new_messages"`
	NewCalls            []map[string]any `json:"new_calls"`
	UpdatedCards        []map[string]any `json:"updated_cards"`
	OpenSMSParts        []map[string]any `json:"open_sms_parts"`
	UpdatedExtensions   []map[string]any `json:"updated_extensions"`
	UpdatedCountryExits []map[string]any `json:"updated_country_exits"`
	Caveat              string           `json:"caveat"`
}

// ExportDeltaSince reads post-upgrade records strictly read-only inside one
// read transaction using inclusive >= sinceMs boundaries (redacting PINs and
// SIP passwords). Keep the full pre-rollback v2 snapshot for complete recovery.
func ExportDeltaSince(ctx context.Context, v2DBPath string, since time.Time) (DeltaExport, error) {
	db, err := openReadOnlySQLite(ctx, v2DBPath)
	if err != nil {
		return DeltaExport{}, err
	}
	defer func() { _ = db.Close() }()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return DeltaExport{}, err
	}
	defer func() { _ = tx.Rollback() }()

	tbls, err := tableSet(ctx, tx)
	if err != nil {
		return DeltaExport{}, err
	}
	sinceMs := since.UTC().UnixMilli()
	out := DeltaExport{
		Since:               since.UTC(),
		ExportedAt:          time.Now().UTC(),
		Scope:               "inclusive_timestamp_delta_since_upgrade (retain pre-rollback-v2.db for full point-in-time recovery)",
		NewMessages:         []map[string]any{},
		NewCalls:            []map[string]any{},
		UpdatedCards:        []map[string]any{},
		OpenSMSParts:        []map[string]any{},
		UpdatedExtensions:   []map[string]any{},
		UpdatedCountryExits: []map[string]any{},
		Caveat:              "Database backup rollback only restores DB state at backup time; it cannot undo physical eUICC profile changes (enable/disable/delete/download).",
	}
	if tbls["schema_meta"] {
		_ = tx.QueryRowContext(ctx, `SELECT value FROM schema_meta WHERE key='migrated_at'`).Scan(&out.RestorePoint)
	}

	mCols, _ := columnSet(ctx, tx, "messages")
	var mRows *sql.Rows
	if mCols["persisted_at"] && tbls["sms_parts"] {
		mRows, err = tx.QueryContext(ctx,
			`SELECT id, card_iccid, direction, peer, body, status, read, incomplete, created_at, persisted_at
			 FROM messages
			 WHERE created_at >= ?
			    OR persisted_at >= ?
			    OR (dedup_key IS NOT NULL AND dedup_key <> '' AND EXISTS (
			        SELECT 1 FROM sms_parts sp WHERE sp.assembled_id = messages.dedup_key AND sp.received_at >= ?
			    ))
			 ORDER BY created_at, id`, sinceMs, sinceMs, sinceMs)
	} else if mCols["persisted_at"] {
		mRows, err = tx.QueryContext(ctx,
			`SELECT id, card_iccid, direction, peer, body, status, read, incomplete, created_at, persisted_at
			 FROM messages WHERE created_at >= ? OR persisted_at >= ? ORDER BY created_at, id`, sinceMs, sinceMs)
	} else {
		mRows, err = tx.QueryContext(ctx,
			`SELECT id, card_iccid, direction, peer, body, status, read, incomplete, created_at, 0
			 FROM messages WHERE created_at >= ? ORDER BY created_at, id`, sinceMs)
	}
	if err != nil {
		return DeltaExport{}, err
	}
	for mRows.Next() {
		var id, iccid, dir, peer, body, status string
		var rd, inc int
		var ms, persistedMs int64
		if err := mRows.Scan(&id, &iccid, &dir, &peer, &body, &status, &rd, &inc, &ms, &persistedMs); err != nil {
			_ = mRows.Close()
			return DeltaExport{}, err
		}
		entry := map[string]any{
			"id": id, "card_iccid": iccid, "direction": dir, "peer": peer, "body": body,
			"status": status, "read": rd != 0, "incomplete": inc != 0, "created_at": time.UnixMilli(ms).UTC().Format(time.RFC3339Nano),
		}
		if persistedMs > 0 {
			entry["persisted_at"] = time.UnixMilli(persistedMs).UTC().Format(time.RFC3339Nano)
		}
		out.NewMessages = append(out.NewMessages, entry)
	}
	_ = mRows.Close()

	cRows, err := tx.QueryContext(ctx, `SELECT id, card_iccid, call_id, direction, peer, state, codec, reason, started_at, answered_at, ended_at, duration_sec FROM calls WHERE started_at >= ? OR (ended_at IS NOT NULL AND ended_at >= ?) ORDER BY started_at, id`, sinceMs, sinceMs)
	if err != nil {
		return DeltaExport{}, err
	}
	for cRows.Next() {
		var id, iccid, cid, dir, peer, state, codec, reason string
		var ms int64
		var ans, end sql.NullInt64
		var dur int
		if err := cRows.Scan(&id, &iccid, &cid, &dir, &peer, &state, &codec, &reason, &ms, &ans, &end, &dur); err != nil {
			_ = cRows.Close()
			return DeltaExport{}, err
		}
		var ansVal, endVal any
		if ans.Valid {
			ansVal = time.UnixMilli(ans.Int64).UTC().Format(time.RFC3339Nano)
		}
		if end.Valid {
			endVal = time.UnixMilli(end.Int64).UTC().Format(time.RFC3339Nano)
		}
		out.NewCalls = append(out.NewCalls, map[string]any{
			"id": id, "card_iccid": iccid, "call_id": cid, "direction": dir, "peer": peer,
			"state": state, "codec": codec, "reason": reason,
			"started_at":   time.UnixMilli(ms).UTC().Format(time.RFC3339Nano),
			"answered_at":  ansVal,
			"ended_at":     endVal,
			"duration_sec": dur,
		})
	}
	_ = cRows.Close()

	cardRows, err := tx.QueryContext(ctx, `SELECT iccid, name, proxy_mode, proxy_id, auto_start, policy_version, needs_review, updated_at FROM sim_cards WHERE updated_at >= ? ORDER BY updated_at, iccid`, sinceMs)
	if err != nil {
		return DeltaExport{}, err
	}
	for cardRows.Next() {
		var iccid, name, pmode, pid string
		var autoS, nr int
		var pv, ms int64
		if err := cardRows.Scan(&iccid, &name, &pmode, &pid, &autoS, &pv, &nr, &ms); err != nil {
			_ = cardRows.Close()
			return DeltaExport{}, err
		}
		out.UpdatedCards = append(out.UpdatedCards, map[string]any{
			"iccid": iccid, "name": name, "proxy_mode": pmode, "proxy_id": pid,
			"auto_start": autoS != 0, "policy_version": pv, "needs_review": nr != 0,
			"updated_at": time.UnixMilli(ms).UTC().Format(time.RFC3339Nano),
		})
	}
	_ = cardRows.Close()

	if tbls["sms_parts"] {
		pRows, err := tx.QueryContext(ctx, `SELECT id, card_iccid, sim, message_id, sender, ref_bits, ref, total, seq, content, received_at FROM sms_parts WHERE assembled_id='' ORDER BY id`)
		if err != nil {
			return DeltaExport{}, err
		}
		for pRows.Next() {
			var id, ms int64
			var refBits, refNum, total, seq int
			var iccid, sim, mid, sender, content string
			if err := pRows.Scan(&id, &iccid, &sim, &mid, &sender, &refBits, &refNum, &total, &seq, &content, &ms); err != nil {
				_ = pRows.Close()
				return DeltaExport{}, err
			}
			out.OpenSMSParts = append(out.OpenSMSParts, map[string]any{
				"id": id, "card_iccid": iccid, "sim": sim, "message_id": mid,
				"sender": sender, "ref_bits": refBits, "ref": refNum, "total": total, "seq": seq,
				"content": content, "received_at": time.UnixMilli(ms).UTC().Format(time.RFC3339Nano),
			})
		}
		_ = pRows.Close()
	}

	if tbls["sip_extensions"] {
		eRows, err := tx.QueryContext(ctx, `SELECT id, username, password, bind_type, reader_id, card_iccid, priority, enabled, updated_at FROM sip_extensions WHERE updated_at >= ? ORDER BY updated_at, id`, sinceMs)
		if err != nil {
			return DeltaExport{}, err
		}
		for eRows.Next() {
			var id, user, pass, bindType, rdrID, card string
			var prio, en int
			var ms int64
			if err := eRows.Scan(&id, &user, &pass, &bindType, &rdrID, &card, &prio, &en, &ms); err != nil {
				_ = eRows.Close()
				return DeltaExport{}, err
			}
			out.UpdatedExtensions = append(out.UpdatedExtensions, map[string]any{
				"id": id, "username": user, "has_password": pass != "",
				"bind_type": bindType, "reader_id": rdrID, "card_iccid": card,
				"priority": prio, "enabled": en != 0,
				"updated_at": time.UnixMilli(ms).UTC().Format(time.RFC3339Nano),
			})
		}
		_ = eRows.Close()
	}

	if tbls["country_exits"] {
		ceRows, err := tx.QueryContext(ctx, `SELECT country_code, proxy_id, updated_at FROM country_exits WHERE updated_at >= ? ORDER BY updated_at, country_code`, sinceMs)
		if err != nil {
			return DeltaExport{}, err
		}
		for ceRows.Next() {
			var cc, pid string
			var ms int64
			if err := ceRows.Scan(&cc, &pid, &ms); err != nil {
				_ = ceRows.Close()
				return DeltaExport{}, err
			}
			out.UpdatedCountryExits = append(out.UpdatedCountryExits, map[string]any{
				"country_code": cc, "proxy_id": pid,
				"updated_at": time.UnixMilli(ms).UTC().Format(time.RFC3339Nano),
			})
		}
		_ = ceRows.Close()
	}
	return out, nil
}

type RollbackDrillResult struct {
	PreRollbackSnapshot string      `json:"pre_rollback_snapshot"`
	DeltaExportPath     string      `json:"delta_export_path"`
	BackupIntegrity     string      `json:"backup_integrity"`
	BackupKind          DBKind      `json:"backup_kind"`
	Delta               DeltaExport `json:"delta"`
}

func writeFile0600Exclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}

// RollbackDrill verifies backup provenance (schema_meta backup_sha256,
// migrated_from, DB kind, integrity_check) strictly read-only, then captures an
// isolated 0600 pre-rollback v2 snapshot and inclusive post-upgrade delta JSON.
func RollbackDrill(ctx context.Context, v2DBPath, backupPath, outDir string, upgradeTime time.Time) (RollbackDrillResult, error) {
	if strings.TrimSpace(outDir) == "" {
		return RollbackDrillResult{}, errors.New("store: rollback output directory is required")
	}
	v2Abs, err := filepath.Abs(v2DBPath)
	if err != nil {
		return RollbackDrillResult{}, err
	}
	backupAbs, err := filepath.Abs(backupPath)
	if err != nil {
		return RollbackDrillResult{}, err
	}
	if sameDir(outDir, filepath.Dir(v2Abs)) || sameDir(outDir, filepath.Dir(backupAbs)) {
		return RollbackDrillResult{}, errors.New("store: rollback output directory must be distinct from v2 and backup directories")
	}
	v2Info, err := os.Stat(v2Abs)
	if err != nil {
		return RollbackDrillResult{}, err
	}
	bInfo, err := os.Stat(backupAbs)
	if err != nil {
		return RollbackDrillResult{}, err
	}
	if os.SameFile(v2Info, bInfo) {
		return RollbackDrillResult{}, errors.New("store: backup path cannot be the v2 database itself")
	}

	v2Insp, err := InspectDatabaseReadOnly(ctx, v2Abs)
	if err != nil {
		return RollbackDrillResult{}, err
	}
	if v2Insp.Kind != DBKindV2 {
		return RollbackDrillResult{}, fmt.Errorf("store: rollback source %s is %s, expected v2", v2Abs, v2Insp.Kind)
	}
	v2RO, err := openReadOnlySQLite(ctx, v2Abs)
	if err != nil {
		return RollbackDrillResult{}, err
	}
	var expectedSHA, migratedFrom string
	_ = v2RO.QueryRowContext(ctx, `SELECT value FROM schema_meta WHERE key='backup_sha256'`).Scan(&expectedSHA)
	_ = v2RO.QueryRowContext(ctx, `SELECT value FROM schema_meta WHERE key='migrated_from'`).Scan(&migratedFrom)
	_ = v2RO.Close()
	if strings.TrimSpace(expectedSHA) == "" {
		return RollbackDrillResult{}, errors.New("store: v2 schema_meta missing backup_sha256 provenance")
	}

	bInsp, err := InspectDatabaseReadOnly(ctx, backupAbs)
	if err != nil {
		return RollbackDrillResult{}, err
	}
	if bInsp.Kind != DBKindV1Full && bInsp.Kind != DBKindV1Early {
		return RollbackDrillResult{}, fmt.Errorf("store: invalid backup database kind %s", bInsp.Kind)
	}
	if migratedFrom != "" && string(bInsp.Kind) != migratedFrom {
		return RollbackDrillResult{}, fmt.Errorf("store: backup kind %s does not match migrated_from %s", bInsp.Kind, migratedFrom)
	}
	actualSHA, err := fileSHA256(backupAbs)
	if err != nil {
		return RollbackDrillResult{}, err
	}
	if !strings.EqualFold(actualSHA, expectedSHA) {
		return RollbackDrillResult{}, fmt.Errorf("store: backup sha256 mismatch (backup does not belong to this migration)")
	}
	bDB, err := openReadOnlySQLite(ctx, backupAbs)
	if err != nil {
		return RollbackDrillResult{}, err
	}
	var integ string
	iErr := bDB.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integ)
	_ = bDB.Close()
	if iErr != nil {
		return RollbackDrillResult{}, fmt.Errorf("store: backup integrity_check failed: %w", iErr)
	}
	if integ != "ok" {
		return RollbackDrillResult{}, fmt.Errorf("store: backup integrity_check=%q", integ)
	}

	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return RollbackDrillResult{}, err
	}
	runDir, err := os.MkdirTemp(outDir, "rollback-*")
	if err != nil {
		return RollbackDrillResult{}, err
	}
	if err := os.Chmod(runDir, 0o700); err != nil {
		return RollbackDrillResult{}, err
	}
	snapPath := filepath.Join(runDir, "pre-rollback-v2.db")
	if err := CopyConsistentSnapshot(v2Abs, snapPath); err != nil {
		return RollbackDrillResult{}, err
	}
	delta, err := ExportDeltaSince(ctx, snapPath, upgradeTime)
	if err != nil {
		return RollbackDrillResult{}, err
	}
	deltaPath := filepath.Join(runDir, "post-upgrade-delta.json")
	rawDelta, _ := json.MarshalIndent(delta, "", "  ")
	if err := writeFile0600Exclusive(deltaPath, rawDelta); err != nil {
		return RollbackDrillResult{}, err
	}
	return RollbackDrillResult{
		PreRollbackSnapshot: snapPath,
		DeltaExportPath:     deltaPath,
		BackupIntegrity:     integ,
		BackupKind:          bInsp.Kind,
		Delta:               delta,
	}, nil
}
