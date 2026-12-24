package store

import (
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
	_ "modernc.org/sqlite"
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
		_ = db.QueryRowContext(ctx, `SELECT value FROM schema_meta WHERE key='version'`).Scan(&insp.SchemaVersion)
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
		insp.Kind = DBKindV2
		return insp, nil
	}
	if tbls["lines"] {
		if !tbls["sms_parts"] {
			insp.Kind = DBKindV1Early
			insp.Message = "early v1 schema (missing sms_parts)"
			return insp, nil
		}
		if tbls["messages"] {
			mCols, err := columnSet(ctx, db, "messages")
			if err != nil {
				return insp, err
			}
			if !mCols["incomplete"] {
				insp.Kind = DBKindV1Early
				insp.Message = "early v1 schema (missing messages.incomplete)"
				return insp, nil
			}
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

// CopyConsistentSnapshot copies a SQLite database file and any companion -wal/-shm
// files into dstPath with 0600 permissions so dry-run inspection/migration never
// writes to the source directory.
func CopyConsistentSnapshot(srcPath, dstPath string) error {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return err
	}
	if err := copyFile0600(srcPath, dstPath); err != nil {
		return err
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(srcPath + suffix); err == nil {
			if err := copyFile0600(srcPath+suffix, dstPath+suffix); err != nil {
				return err
			}
		}
	}
	return nil
}

func copyFile0600(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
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

type PreflightReport struct {
	Inspection            DBInspection            `json:"inspection"`
	Counts                MigrationCounts         `json:"counts"`
	PolicyConflicts       []PolicyConflictSummary `json:"policy_conflicts"`
	UnassignedLines       []string                `json:"unassigned_lines"`
	AmbiguousReaders      []string                `json:"ambiguous_readers"`
	CallCollisions        []CollisionSummary      `json:"call_collisions"`
	SMSPartCollisions     []CollisionSummary      `json:"sms_part_collisions"`
	SIMHashChecks         []SIMHashCheck          `json:"sim_hash_checks"`
	StrategyAWaitingCards []StrategyAWarning      `json:"strategy_a_waiting_cards"`
	SIPExtensionsPlan     []ExtensionPlan         `json:"sip_extensions_plan"`
}

type PreflightOptions struct {
	CountryResolver func(mcc string) string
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
	raw, _ := json.Marshal([]any{p.Sender, p.SenderKey, p.RefBits, p.Ref, p.Total, p.Seq, p.Content, p.Alphabet, hex.EncodeToString(p.Payload), p.LangLock, p.LangShift, p.Ambiguous, p.At, p.ReceivedAt, p.AssembledID})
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

// PreflightV1ToV2 runs a pure read-only preflight analysis using a file://?mode=ro
// SQLite URI. It never writes to the database or creates missing files.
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

	tbls, err := tableSet(ctx, db)
	if err != nil {
		return PreflightReport{}, err
	}
	lines, err := loadV1Lines(ctx, db, "lines")
	if err != nil {
		return PreflightReport{}, err
	}
	msgs, err := loadV1Messages(ctx, db, "messages")
	if err != nil {
		return PreflightReport{}, err
	}
	calls, err := loadV1Calls(ctx, db, "calls")
	if err != nil {
		return PreflightReport{}, err
	}
	var parts []v1SMSPart
	if tbls["sms_parts"] {
		parts, err = loadV1SMSParts(ctx, db, "sms_parts")
		if err != nil {
			return PreflightReport{}, err
		}
	}
	enabledProxies := make(map[string]bool)
	totalProxies := 0
	if tbls["proxies"] {
		rows, err := db.QueryContext(ctx, `SELECT id, enabled FROM proxies`)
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
		rows, err := db.QueryContext(ctx, `SELECT country_code, proxy_id FROM country_exits`)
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
	}

	lineToCard := make(map[string]string, len(lines))
	lineByID := make(map[string]v1Line, len(lines))
	byICCID := make(map[string][]v1Line)
	for _, l := range lines {
		lineByID[l.ID] = l
		iccid := strings.TrimSpace(l.ICCID)
		cardKey := iccid
		if iccid == "" {
			cardKey = "unassigned:" + l.ID
			rep.UnassignedLines = append(rep.UnassignedLines, l.ID)
		}
		lineToCard[l.ID] = cardKey
		byICCID[cardKey] = append(byICCID[cardKey], l)

		if _, amb := BuildReaderKey(l.ReaderPort, "", 0); amb {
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
		plan := ExtensionPlan{
			LegacyLineID: l.ID,
			Username:     l.SIPUsername,
			BindType:     "card",
			TargetCard:   cardKey,
			Enabled:      iccid != "",
			Reason:       "preserve legacy ICCID-bound extension as card-bound",
		}
		if iccid == "" {
			plan.Reason = "unassigned legacy line extension archived disabled"
		}
		rep.SIPExtensionsPlan = append(rep.SIPExtensionsPlan, plan)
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

	// Call collision preview
	callGroups := make(map[string][]v1Call)
	for _, c := range calls {
		ck := lineToCard[c.LineID] + "\x00" + c.CallID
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

	// SMS part collision & SHA-256 sim_id check
	partGroups := make(map[string][]v1SMSPart)
	seenSimCheck := make(map[string]bool)
	for _, p := range parts {
		card := lineToCard[p.LineID]
		pk := card + "\x00" + p.SIM + "\x00" + p.MessageID
		partGroups[pk] = append(partGroups[pk], p)
		if l, ok := lineByID[p.LineID]; ok && strings.TrimSpace(l.ICCID) != "" && p.SIM != "" {
			key := p.LineID + "\x00" + p.SIM
			if !seenSimCheck[key] {
				seenSimCheck[key] = true
				exp := iccidSHA256Hex(strings.TrimSpace(l.ICCID))
				rep.SIMHashChecks = append(rep.SIMHashChecks, SIMHashCheck{
					LineID:       p.LineID,
					ICCID:        strings.TrimSpace(l.ICCID),
					PartSIM:      p.SIM,
					ExpectedHash: exp,
					Matches:      strings.EqualFold(p.SIM, exp),
				})
			}
		}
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

// DryRunMigrateOnCopy copies srcPath (plus any -wal/-shm) into workDir and runs
// the full v1 -> v2 migration with backup and 3-step reconciliation against the copy.
func DryRunMigrateOnCopy(ctx context.Context, srcPath, workDir string, opts MigrateOptions) (MigrationResult, error) {
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return MigrationResult{}, err
	}
	copyPath := filepath.Join(workDir, filepath.Base(srcPath))
	if err := CopyConsistentSnapshot(srcPath, copyPath); err != nil {
		return MigrationResult{}, err
	}
	opts.BackupDir = workDir
	return MigrateV1ToV2(ctx, copyPath, opts)
}

// MigrateV1ToV2 creates a verified 0600 backup, renames v1 tables to legacy_*_v1
// (never dropping them), builds the revised v2 schema with idx_v2_* indexes,
// migrates all rows with provenance and conflict archiving, and enforces the
// 3-step reconciliation check inside the same transaction.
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

	// Build physical readers (never use transient index; never merge two distinct USB ports).
	readerIDByLine := make(map[string]string, len(lines))
	readerIDByKey := make(map[string]string)
	for _, l := range lines {
		port := strings.TrimSpace(l.ReaderPort)
		name := strings.TrimSpace(l.ReaderName)
		if port == "" && name == "" {
			continue
		}
		key, amb := BuildReaderKey(port, "", 0)
		if amb {
			key = "ambiguous:" + l.ID
		}
		if existing, ok := readerIDByKey[key]; ok {
			readerIDByLine[l.ID] = existing
			continue
		}
		rid := "rdr-" + uuid.NewString()[:8]
		imei := strings.TrimSpace(l.IMEI)
		if !isValidLuhnIMEI(imei) {
			imei = generateValidIMEI()
		}
		display := name
		if display == "" {
			display = port
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO readers
			(id, reader_key, usb_path, serial_no, slot_no, reader_name, display_name, default_imei, default_user_agent, identity_ambiguous, created_at, updated_at)
			VALUES (?,?,?,?,0,?,?,?,?,?,?,?)`,
			rid, key, port, "", name, display, imei, strings.TrimSpace(l.UserAgent), boolInt(amb), nowMs, nowMs,
		); err != nil {
			return MigrationResult{Preflight: preflight}, fmt.Errorf("store: insert reader for %s: %w", l.ID, err)
		}
		readerIDByKey[key] = rid
		readerIDByLine[l.ID] = rid
	}

	// Group lines by ICCID (or unassigned:<line_id>) and insert sim_cards + conflicts.
	byICCID := make(map[string][]v1Line)
	lineToCard := make(map[string]string, len(lines))
	for _, l := range lines {
		iccid := strings.TrimSpace(l.ICCID)
		cardKey := iccid
		if iccid == "" {
			cardKey = "unassigned:" + l.ID
		}
		lineToCard[l.ID] = cardKey
		byICCID[cardKey] = append(byICCID[cardKey], l)
	}
	cardKeys := make([]string, 0, len(byICCID))
	for k := range byICCID {
		cardKeys = append(cardKeys, k)
	}
	sort.Strings(cardKeys)

	for _, cardKey := range cardKeys {
		grp := byICCID[cardKey]
		base := grp[0]
		archived := strings.HasPrefix(cardKey, "unassigned:")
		conflicts := linePolicyConflicts(grp)
		needsReview := len(conflicts) > 0
		autoStart := base.Enabled != 0 && !needsReview && !archived
		pin := base.PIN
		if needsReview {
			// Do not guess a winning PIN across conflicting legacy rows.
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

	// Preserve every legacy SIP extension as card-bound (disabled if unassigned).
	for _, l := range lines {
		cardKey := lineToCard[l.ID]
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

	// Migrate messages 1:1.
	for _, m := range msgs {
		cardKey := lineToCard[m.LineID]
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

	// Migrate calls with exact dedup_merged vs conflict_archived provenance.
	type seenCall struct {
		targetID string
		sig      string
		lineID   string
		rowID    string
		marked   bool
	}
	seenCalls := make(map[string]*seenCall)
	for _, c := range calls {
		cardKey := lineToCard[c.LineID]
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

	// Migrate sms_parts (if present in source v1).
	seenParts := make(map[string]*seenCall)
	for _, p := range parts {
		cardKey := lineToCard[p.LineID]
		key := cardKey + "\x00" + p.SIM + "\x00" + p.MessageID
		sig := smsPartBusinessSig(p)
		oldRowID := fmt.Sprintf("%d", p.ID)
		if first, exists := seenParts[key]; !exists {
			r, err := tx.ExecContext(ctx, `INSERT INTO sms_parts
				(card_iccid, sim, message_id, legacy_line_id, legacy_part_id, sender, sender_key, ref_bits, ref, total, seq, content, alphabet, payload, lang_lock, lang_shift, ambiguous, at, received_at, assembled_id)
				VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				cardKey, p.SIM, p.MessageID, p.LineID, p.ID, p.Sender, p.SenderKey, p.RefBits, p.Ref, p.Total, p.Seq,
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
				cardKey, p.SIM, p.MessageID, p.LineID, p.ID, p.Sender, p.SenderKey, p.RefBits, p.Ref, p.Total, p.Seq,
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

	reconcile, verifiedIdx, integ, fkCount, err := reconcileMigrationTx(ctx, tx, hasSMSParts, preflight.Counts.UnreadMessages, preflight.Counts.CountryExits)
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

func reconcileMigrationTx(ctx context.Context, tx *sql.Tx, hasSMSParts bool, expectedUnread, expectedCountryExits int) ([]ReconciliationCounts, []string, string, int, error) {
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

	// Step 3: verify every provenance target row exists.
	targetPK := map[string]string{
		"sim_cards":                    "iccid",
		"sip_extensions":               "id",
		"messages":                     "id",
		"calls":                        "id",
		"sms_parts":                    "CAST(id AS TEXT)",
		"migration_conflict_calls":     "CAST(archive_id AS TEXT)",
		"migration_conflict_sms_parts": "CAST(archive_id AS TEXT)",
	}
	rows, err := tx.QueryContext(ctx, `SELECT entity_type, target_table, target_id FROM migration_provenance`)
	if err != nil {
		return nil, nil, "", 0, err
	}
	type ref struct{ entity, tbl, id string }
	var refs []ref
	for rows.Next() {
		var r ref
		if err := rows.Scan(&r.entity, &r.tbl, &r.id); err != nil {
			_ = rows.Close()
			return nil, nil, "", 0, err
		}
		refs = append(refs, r)
	}
	_ = rows.Close()
	for _, r := range refs {
		pkExpr, ok := targetPK[r.tbl]
		if !ok {
			return nil, nil, "", 0, fmt.Errorf("reconcile: unknown target_table %q", r.tbl)
		}
		var one int
		q := fmt.Sprintf(`SELECT 1 FROM %s WHERE %s = ?`, r.tbl, pkExpr)
		if err := tx.QueryRowContext(ctx, q, r.id).Scan(&one); err != nil {
			return nil, nil, "", 0, fmt.Errorf("reconcile: dangling target %s.%s=%s for %s", r.tbl, pkExpr, r.id, r.entity)
		}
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
	Since        time.Time        `json:"since"`
	ExportedAt   time.Time        `json:"exported_at"`
	NewMessages  []map[string]any `json:"new_messages"`
	NewCalls     []map[string]any `json:"new_calls"`
	UpdatedCards []map[string]any `json:"updated_cards"`
	Caveat       string           `json:"caveat"`
}

// ExportDeltaSince reads post-upgrade messages, calls, and card updates strictly
// read-only (redacting PINs) so operators preserve post-upgrade data before rollback.
func ExportDeltaSince(ctx context.Context, v2DBPath string, since time.Time) (DeltaExport, error) {
	db, err := openReadOnlySQLite(ctx, v2DBPath)
	if err != nil {
		return DeltaExport{}, err
	}
	defer func() { _ = db.Close() }()
	sinceMs := since.UTC().UnixMilli()
	out := DeltaExport{
		Since:        since.UTC(),
		ExportedAt:   time.Now().UTC(),
		NewMessages:  []map[string]any{},
		NewCalls:     []map[string]any{},
		UpdatedCards: []map[string]any{},
		Caveat:       "Database backup rollback only restores DB state at backup time; it cannot undo physical eUICC profile changes (enable/disable/delete/download).",
	}
	mRows, err := db.QueryContext(ctx, `SELECT id, card_iccid, direction, peer, body, status, read, incomplete, created_at FROM messages WHERE created_at > ? ORDER BY created_at`, sinceMs)
	if err != nil {
		return DeltaExport{}, err
	}
	for mRows.Next() {
		var id, iccid, dir, peer, body, status string
		var rd, inc int
		var ms int64
		if err := mRows.Scan(&id, &iccid, &dir, &peer, &body, &status, &rd, &inc, &ms); err != nil {
			_ = mRows.Close()
			return DeltaExport{}, err
		}
		out.NewMessages = append(out.NewMessages, map[string]any{
			"id": id, "card_iccid": iccid, "direction": dir, "peer": peer, "body": body,
			"status": status, "read": rd != 0, "incomplete": inc != 0, "created_at": time.UnixMilli(ms).UTC().Format(time.RFC3339Nano),
		})
	}
	_ = mRows.Close()

	cRows, err := db.QueryContext(ctx, `SELECT id, card_iccid, call_id, direction, peer, state, codec, reason, started_at, duration_sec FROM calls WHERE started_at > ? ORDER BY started_at`, sinceMs)
	if err != nil {
		return DeltaExport{}, err
	}
	for cRows.Next() {
		var id, iccid, cid, dir, peer, state, codec, reason string
		var ms int64
		var dur int
		if err := cRows.Scan(&id, &iccid, &cid, &dir, &peer, &state, &codec, &reason, &ms, &dur); err != nil {
			_ = cRows.Close()
			return DeltaExport{}, err
		}
		out.NewCalls = append(out.NewCalls, map[string]any{
			"id": id, "card_iccid": iccid, "call_id": cid, "direction": dir, "peer": peer,
			"state": state, "codec": codec, "reason": reason, "started_at": time.UnixMilli(ms).UTC().Format(time.RFC3339Nano), "duration_sec": dur,
		})
	}
	_ = cRows.Close()

	cardRows, err := db.QueryContext(ctx, `SELECT iccid, name, proxy_mode, proxy_id, auto_start, policy_version, needs_review, updated_at FROM sim_cards WHERE updated_at > ? ORDER BY updated_at`, sinceMs)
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
	return out, nil
}

type RollbackDrillResult struct {
	PreRollbackSnapshot string      `json:"pre_rollback_snapshot"`
	DeltaExportPath     string      `json:"delta_export_path"`
	BackupIntegrity     string      `json:"backup_integrity"`
	BackupKind          DBKind      `json:"backup_kind"`
	Delta               DeltaExport `json:"delta"`
}

// RollbackDrill captures a 0600 pre-rollback snapshot of the v2 database,
// exports incremental post-upgrade data, and verifies the v1 backup read-only
// without overwriting any live database file.
func RollbackDrill(ctx context.Context, v2DBPath, backupPath, outDir string, upgradeTime time.Time) (RollbackDrillResult, error) {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return RollbackDrillResult{}, err
	}
	snapPath := filepath.Join(outDir, "pre-rollback-v2.db")
	if err := CopyConsistentSnapshot(v2DBPath, snapPath); err != nil {
		return RollbackDrillResult{}, err
	}
	delta, err := ExportDeltaSince(ctx, snapPath, upgradeTime)
	if err != nil {
		return RollbackDrillResult{}, err
	}
	deltaPath := filepath.Join(outDir, "post-upgrade-delta.json")
	rawDelta, _ := json.MarshalIndent(delta, "", "  ")
	if err := os.WriteFile(deltaPath, rawDelta, 0o600); err != nil {
		return RollbackDrillResult{}, err
	}
	bInsp, err := InspectDatabaseReadOnly(ctx, backupPath)
	if err != nil {
		return RollbackDrillResult{}, err
	}
	bDB, err := openReadOnlySQLite(ctx, backupPath)
	if err != nil {
		return RollbackDrillResult{}, err
	}
	defer func() { _ = bDB.Close() }()
	var integ string
	if err := bDB.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integ); err != nil {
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
