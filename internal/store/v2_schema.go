package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

var (
	ErrLegacyVowifidDB          = errors.New("store: legacy vowifid.db detected (refused read-only)")
	ErrUnsupportedSchemaVersion = errors.New("store: unsupported database schema version")
	ErrVersionConflict          = errors.New("store: policy version conflict")
	ErrCardNeedsReview          = errors.New("store: card has unresolved migration conflicts")
	ErrInvalidTarget            = errors.New("store: invalid extension binding target")
	ErrAmbiguousReader          = errors.New("store: reader identity is ambiguous")
)

const CurrentV2SchemaVersion = "2"

// V2SchemaStatements creates the revised Reader-Centric v2 schema (13 tables)
// with strict CHECK constraints, provenance uniqueness, and independent idx_v2_*
// index names so retained legacy_*_v1 tables can never hijack v2 indexes.
var V2SchemaStatements = []string{
	`CREATE TABLE IF NOT EXISTS schema_meta (
		key        TEXT PRIMARY KEY,
		value      TEXT NOT NULL,
		updated_at INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS readers (
		id                 TEXT PRIMARY KEY,
		reader_key         TEXT NOT NULL UNIQUE,
		usb_path           TEXT NOT NULL DEFAULT '',
		serial_no          TEXT NOT NULL DEFAULT '',
		slot_no            INTEGER NOT NULL DEFAULT 0,
		reader_name        TEXT NOT NULL DEFAULT '',
		display_name       TEXT NOT NULL DEFAULT '',
		default_imei       TEXT NOT NULL,
		default_user_agent TEXT NOT NULL DEFAULT '',
		identity_ambiguous INTEGER NOT NULL DEFAULT 0,
		last_eid           TEXT NOT NULL DEFAULT '',
		last_iccid         TEXT NOT NULL DEFAULT '',
		last_seen_at       INTEGER,
		created_at         INTEGER NOT NULL,
		updated_at         INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS sim_cards (
		iccid                  TEXT PRIMARY KEY,
		name                   TEXT NOT NULL DEFAULT '',
		eid                    TEXT NOT NULL DEFAULT '',
		imsi                   TEXT NOT NULL DEFAULT '',
		mcc                    TEXT NOT NULL DEFAULT '',
		mnc                    TEXT NOT NULL DEFAULT '',
		msisdn                 TEXT NOT NULL DEFAULT '',
		smsc                   TEXT NOT NULL DEFAULT '',
		spn                    TEXT NOT NULL DEFAULT '',
		gid1                   TEXT NOT NULL DEFAULT '',
		gid2                   TEXT NOT NULL DEFAULT '',
		pin                    TEXT NOT NULL DEFAULT '',
		imei                   TEXT NOT NULL DEFAULT '',
		user_agent             TEXT NOT NULL DEFAULT '',
		epdg_override          TEXT NOT NULL DEFAULT '',
		apn_override           TEXT NOT NULL DEFAULT '',
		epdg_skip_cert_verify  INTEGER NOT NULL DEFAULT 0,
		carrier_overrides_yaml TEXT NOT NULL DEFAULT '',
		proxy_mode             TEXT NOT NULL DEFAULT 'auto' CHECK (proxy_mode IN ('auto', 'proxy', 'direct')),
		proxy_id               TEXT NOT NULL DEFAULT '',
		auto_start             INTEGER NOT NULL DEFAULT 0,
		policy_version         INTEGER NOT NULL DEFAULT 1,
		needs_review           INTEGER NOT NULL DEFAULT 0,
		fallback_to_reader_ext INTEGER NOT NULL DEFAULT 0,
		archived_unassigned    INTEGER NOT NULL DEFAULT 0,
		last_reader_id         TEXT NOT NULL DEFAULT '',
		last_seen_at           INTEGER,
		created_at             INTEGER NOT NULL,
		updated_at             INTEGER NOT NULL,
		CHECK (NOT (needs_review = 1 AND auto_start = 1)),
		CHECK (NOT (archived_unassigned = 1 AND auto_start = 1)),
		CHECK (NOT (iccid LIKE 'unassigned:%' AND auto_start = 1))
	)`,
	`CREATE TABLE IF NOT EXISTS euiccs (
		eid              TEXT PRIMARY KEY,
		last_reader_id   TEXT NOT NULL DEFAULT '',
		default_smdp     TEXT NOT NULL DEFAULT '',
		root_smds        TEXT NOT NULL DEFAULT '',
		profile_version  TEXT NOT NULL DEFAULT '',
		firmware_version TEXT NOT NULL DEFAULT '',
		free_nv_mem      INTEGER NOT NULL DEFAULT 0,
		free_vol_mem     INTEGER NOT NULL DEFAULT 0,
		last_synced_at   INTEGER,
		created_at       INTEGER NOT NULL,
		updated_at       INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS esim_profiles (
		eid           TEXT NOT NULL REFERENCES euiccs(eid) ON DELETE CASCADE,
		iccid         TEXT NOT NULL,
		isdp_aid      TEXT NOT NULL DEFAULT '',
		state         TEXT NOT NULL DEFAULT 'disabled' CHECK (state IN ('enabled', 'disabled')),
		nickname      TEXT NOT NULL DEFAULT '',
		provider      TEXT NOT NULL DEFAULT '',
		profile_name  TEXT NOT NULL DEFAULT '',
		profile_class TEXT NOT NULL DEFAULT '',
		updated_at    INTEGER NOT NULL,
		PRIMARY KEY (eid, iccid)
	)`,
	`CREATE TABLE IF NOT EXISTS sip_extensions (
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
		updated_at     INTEGER NOT NULL,
		CHECK (
			(bind_type = 'reader' AND reader_id <> '' AND card_iccid = '') OR
			(bind_type = 'card'   AND card_iccid <> '' AND reader_id = '')
		),
		CHECK (NOT (card_iccid LIKE 'unassigned:%' AND enabled = 1))
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_v2_sip_ext_reader_default
		ON sip_extensions(reader_id) WHERE bind_type = 'reader' AND reader_id <> ''`,
	`CREATE INDEX IF NOT EXISTS idx_v2_sip_ext_card
		ON sip_extensions(card_iccid, priority ASC) WHERE bind_type = 'card' AND card_iccid <> ''`,
	`CREATE TABLE IF NOT EXISTS messages (
		id             TEXT PRIMARY KEY,
		card_iccid     TEXT NOT NULL,
		reader_id      TEXT NOT NULL DEFAULT '',
		legacy_line_id TEXT NOT NULL DEFAULT '',
		direction      TEXT NOT NULL,
		peer           TEXT NOT NULL,
		body           TEXT NOT NULL,
		status         TEXT NOT NULL,
		dedup_key      TEXT UNIQUE,
		read           INTEGER NOT NULL DEFAULT 0,
		incomplete     INTEGER NOT NULL DEFAULT 0,
		created_at     INTEGER NOT NULL,
		persisted_at   INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_v2_messages_card_created ON messages(card_iccid, created_at DESC)`,
	`CREATE TABLE IF NOT EXISTS sms_parts (
		id             INTEGER PRIMARY KEY AUTOINCREMENT,
		card_iccid     TEXT NOT NULL,
		sim            TEXT NOT NULL,
		message_id     TEXT NOT NULL,
		legacy_line_id TEXT NOT NULL DEFAULT '',
		legacy_part_id INTEGER NOT NULL DEFAULT 0,
		sender         TEXT NOT NULL,
		sender_key     TEXT NOT NULL DEFAULT '',
		ref_bits       INTEGER NOT NULL DEFAULT 0,
		ref            INTEGER NOT NULL,
		total          INTEGER NOT NULL,
		seq            INTEGER NOT NULL,
		content        TEXT NOT NULL,
		alphabet       TEXT NOT NULL DEFAULT '',
		payload        BLOB,
		lang_lock      INTEGER NOT NULL DEFAULT -1,
		lang_shift     INTEGER NOT NULL DEFAULT -1,
		ambiguous      INTEGER NOT NULL DEFAULT 0,
		at             TEXT NOT NULL DEFAULT '',
		received_at    INTEGER NOT NULL,
		assembled_id   TEXT NOT NULL DEFAULT '',
		UNIQUE(card_iccid, sim, message_id)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_v2_sms_parts_received  ON sms_parts(received_at)`,
	`CREATE INDEX IF NOT EXISTS idx_v2_sms_parts_assembled ON sms_parts(card_iccid, sim, assembled_id)`,
	`CREATE INDEX IF NOT EXISTS idx_v2_sms_parts_segment   ON sms_parts(card_iccid, sim, sender_key, ref_bits, ref, total, seq)`,
	`CREATE TABLE IF NOT EXISTS calls (
		id             TEXT PRIMARY KEY,
		card_iccid     TEXT NOT NULL,
		reader_id      TEXT NOT NULL DEFAULT '',
		legacy_line_id TEXT NOT NULL DEFAULT '',
		call_id        TEXT NOT NULL,
		direction      TEXT NOT NULL,
		peer           TEXT NOT NULL,
		state          TEXT NOT NULL,
		codec          TEXT NOT NULL DEFAULT '',
		reason         TEXT NOT NULL DEFAULT '',
		started_at     INTEGER NOT NULL,
		answered_at    INTEGER,
		ended_at       INTEGER,
		duration_sec   INTEGER NOT NULL DEFAULT 0,
		UNIQUE(card_iccid, call_id)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_v2_calls_card_started ON calls(card_iccid, started_at DESC)`,
	`CREATE TABLE IF NOT EXISTS migration_conflicts (
		id              INTEGER PRIMARY KEY AUTOINCREMENT,
		iccid           TEXT NOT NULL,
		legacy_line_id  TEXT NOT NULL,
		conflict_fields TEXT NOT NULL,
		snapshot_json   TEXT NOT NULL,
		resolved        INTEGER NOT NULL DEFAULT 0,
		created_at      INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_v2_conflicts_iccid ON migration_conflicts(iccid, resolved)`,
	`CREATE TABLE IF NOT EXISTS migration_provenance (
		id             INTEGER PRIMARY KEY AUTOINCREMENT,
		entity_type    TEXT NOT NULL CHECK (entity_type IN ('line', 'message', 'sms_part', 'call', 'sip_ext')),
		legacy_line_id TEXT NOT NULL,
		legacy_row_id  TEXT NOT NULL,
		target_table   TEXT NOT NULL,
		target_id      TEXT NOT NULL,
		disposition    TEXT NOT NULL CHECK (disposition IN ('migrated', 'dedup_merged', 'conflict_archived')),
		created_at     INTEGER NOT NULL
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_v2_prov_legacy ON migration_provenance(entity_type, legacy_line_id, legacy_row_id)`,
	`CREATE TABLE IF NOT EXISTS migration_conflict_calls (
		archive_id     INTEGER PRIMARY KEY AUTOINCREMENT,
		card_iccid     TEXT NOT NULL,
		legacy_line_id TEXT NOT NULL,
		legacy_row_id  TEXT NOT NULL,
		call_id        TEXT NOT NULL,
		direction      TEXT NOT NULL,
		peer           TEXT NOT NULL,
		state          TEXT NOT NULL,
		codec          TEXT NOT NULL DEFAULT '',
		reason         TEXT NOT NULL DEFAULT '',
		started_at     INTEGER NOT NULL,
		answered_at    INTEGER,
		ended_at       INTEGER,
		duration_sec   INTEGER NOT NULL DEFAULT 0,
		conflict_with  TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS migration_conflict_sms_parts (
		archive_id     INTEGER PRIMARY KEY AUTOINCREMENT,
		card_iccid     TEXT NOT NULL,
		sim            TEXT NOT NULL,
		message_id     TEXT NOT NULL,
		legacy_line_id TEXT NOT NULL,
		legacy_part_id INTEGER NOT NULL,
		sender         TEXT NOT NULL,
		sender_key     TEXT NOT NULL DEFAULT '',
		ref_bits       INTEGER NOT NULL DEFAULT 0,
		ref            INTEGER NOT NULL,
		total          INTEGER NOT NULL,
		seq            INTEGER NOT NULL,
		content        TEXT NOT NULL,
		alphabet       TEXT NOT NULL DEFAULT '',
		payload        BLOB,
		lang_lock      INTEGER NOT NULL DEFAULT -1,
		lang_shift     INTEGER NOT NULL DEFAULT -1,
		ambiguous      INTEGER NOT NULL DEFAULT 0,
		at             TEXT NOT NULL DEFAULT '',
		received_at    INTEGER NOT NULL,
		assembled_id   TEXT NOT NULL DEFAULT '',
		conflict_with  TEXT NOT NULL
	)`,
}

// V2SharedTables ensures standalone v2 databases also have proxies, country_exits, and settings.
var V2SharedTables = []string{
	`CREATE TABLE IF NOT EXISTS proxies (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		protocol TEXT NOT NULL,
		raw_uri TEXT NOT NULL DEFAULT '',
		server_display TEXT NOT NULL DEFAULT '',
		outbound_json TEXT NOT NULL,
		country TEXT NOT NULL DEFAULT '',
		local_port INTEGER NOT NULL DEFAULT 0,
		enabled INTEGER NOT NULL DEFAULT 1,
		last_latency_ms INTEGER NOT NULL DEFAULT 0,
		last_exit_ip TEXT NOT NULL DEFAULT '',
		last_error TEXT NOT NULL DEFAULT '',
		last_checked_at INTEGER,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS country_exits (
		country_code TEXT PRIMARY KEY,
		proxy_id TEXT NOT NULL REFERENCES proxies(id) ON DELETE CASCADE,
		updated_at INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL,
		updated_at INTEGER NOT NULL
	)`,
}

// BuildReaderKey constructs a multi-slot-safe stable physical reader key.
// It never uses a transient PC/SC enumeration index.
func BuildReaderKey(usbPath, serialNo string, slotNo int) (key string, ambiguous bool) {
	if slotNo < 0 {
		slotNo = 0
	}
	if port := strings.ToLower(strings.TrimSpace(usbPath)); port != "" {
		return fmt.Sprintf("usb:%s#%d", port, slotNo), false
	}
	if sn := strings.TrimSpace(serialNo); sn != "" {
		return fmt.Sprintf("serial:%s#%d", sn, slotNo), false
	}
	return "", true
}

func isTwoHex(s string) bool {
	if len(s) != 2 {
		return false
	}
	_, err := strconv.ParseUint(s, 16, 16)
	return err == nil
}

// parsePCSCSlotFromName mirrors pcsc-lite 2.3.3 readerfactory.c ("<inst> <slot>").
func parsePCSCSlotFromName(name string) (int, bool) {
	fields := strings.Fields(strings.TrimSpace(name))
	if len(fields) >= 3 && isTwoHex(fields[len(fields)-2]) && isTwoHex(fields[len(fields)-1]) {
		v, err := strconv.ParseUint(fields[len(fields)-1], 16, 16)
		if err == nil {
			return int(v), true
		}
	}
	return 0, false
}

type Reader struct {
	ID                string     `json:"id"`
	ReaderKey         string     `json:"reader_key"`
	USBPath           string     `json:"usb_path"`
	SerialNo          string     `json:"serial_no"`
	SlotNo            int        `json:"slot_no"`
	ReaderName        string     `json:"reader_name"`
	DisplayName       string     `json:"display_name"`
	DefaultIMEI       string     `json:"default_imei"`
	DefaultUserAgent  string     `json:"default_user_agent"`
	IdentityAmbiguous bool       `json:"identity_ambiguous"`
	LastEID           string     `json:"last_eid"`
	LastICCID         string     `json:"last_iccid"`
	LastSeenAt        *time.Time `json:"last_seen_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

type SimCard struct {
	ICCID                string     `json:"iccid"`
	Name                 string     `json:"name"`
	EID                  string     `json:"eid"`
	IMSI                 string     `json:"imsi"`
	MCC                  string     `json:"mcc"`
	MNC                  string     `json:"mnc"`
	MSISDN               string     `json:"msisdn"`
	SMSC                 string     `json:"smsc"`
	SPN                  string     `json:"spn"`
	GID1                 string     `json:"gid1"`
	GID2                 string     `json:"gid2"`
	PIN                  string     `json:"pin,omitempty"`
	IMEI                 string     `json:"imei"`
	UserAgent            string     `json:"user_agent"`
	EPDGOverride         string     `json:"epdg_override"`
	APNOverride          string     `json:"apn_override"`
	EPDGSkipCertVerify   bool       `json:"epdg_skip_cert_verify"`
	CarrierOverridesYAML string     `json:"carrier_overrides_yaml"`
	ProxyMode            string     `json:"proxy_mode"`
	ProxyID              string     `json:"proxy_id"`
	AutoStart            bool       `json:"auto_start"`
	PolicyVersion        int64      `json:"policy_version"`
	NeedsReview          bool       `json:"needs_review"`
	FallbackToReaderExt  bool       `json:"fallback_to_reader_ext"`
	ArchivedUnassigned   bool       `json:"archived_unassigned"`
	LastReaderID         string     `json:"last_reader_id"`
	LastSeenAt           *time.Time `json:"last_seen_at,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

type EUICC struct {
	EID             string     `json:"eid"`
	LastReaderID    string     `json:"last_reader_id"`
	DefaultSMDP     string     `json:"default_smdp"`
	RootSMDS        string     `json:"root_smds"`
	ProfileVersion  string     `json:"profile_version"`
	FirmwareVersion string     `json:"firmware_version"`
	FreeNVMem       int64      `json:"free_nv_mem"`
	FreeVolMem      int64      `json:"free_vol_mem"`
	LastSyncedAt    *time.Time `json:"last_synced_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type ESIMProfile struct {
	EID          string    `json:"eid"`
	ICCID        string    `json:"iccid"`
	ISDPAID      string    `json:"isdp_aid"`
	State        string    `json:"state"`
	Nickname     string    `json:"nickname"`
	Provider     string    `json:"provider"`
	ProfileName  string    `json:"profile_name"`
	ProfileClass string    `json:"profile_class"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type SIPExtension struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	Password     string    `json:"password,omitempty"`
	BindType     string    `json:"bind_type"` // reader | card
	ReaderID     string    `json:"reader_id"`
	CardICCID    string    `json:"card_iccid"`
	Priority     int       `json:"priority"`
	Enabled      bool      `json:"enabled"`
	LegacyLineID string    `json:"legacy_line_id"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type MigrationConflict struct {
	ID             int64     `json:"id"`
	ICCID          string    `json:"iccid"`
	LegacyLineID   string    `json:"legacy_line_id"`
	ConflictFields string    `json:"conflict_fields"`
	SnapshotJSON   string    `json:"snapshot_json"`
	Resolved       bool      `json:"resolved"`
	CreatedAt      time.Time `json:"created_at"`
}

type MigrationProvenance struct {
	ID           int64     `json:"id"`
	EntityType   string    `json:"entity_type"`
	LegacyLineID string    `json:"legacy_line_id"`
	LegacyRowID  string    `json:"legacy_row_id"`
	TargetTable  string    `json:"target_table"`
	TargetID     string    `json:"target_id"`
	Disposition  string    `json:"disposition"`
	CreatedAt    time.Time `json:"created_at"`
}

// V2Store is the Stage-1 standalone v2 database handle used by unit tests,
// preflight tooling, and migration drills. Normal daemon startup stays on Store (v1).
type V2Store struct {
	db *sql.DB
}

func OpenV2(path string) (*V2Store, error) {
	if path == "" {
		return nil, errors.New("store: database path is empty")
	}
	if path != ":memory:" {
		if _, err := os.Stat(path); err == nil {
			insp, iErr := InspectDatabaseReadOnly(context.Background(), path)
			if iErr != nil {
				return nil, iErr
			}
			switch insp.Kind {
			case DBKindEmpty, DBKindV2:
				// Allowed schema kinds for v2 Store.
			case DBKindLegacyVowifid, DBKindMixedLegacy:
				return nil, fmt.Errorf("%w: %s (%s)", ErrLegacyVowifidDB, path, insp.Kind)
			case DBKindV1Early, DBKindV1Full:
				return nil, fmt.Errorf("%w: database %s is %s; run MigrateV1ToV2 first", ErrUnsupportedSchemaVersion, path, insp.Kind)
			default:
				return nil, fmt.Errorf("%w: database %s is %s (%s)", ErrUnsupportedSchemaVersion, path, insp.Kind, insp.Message)
			}
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, fmt.Errorf("store: mkdir %s: %w", filepath.Dir(path), err)
		}
	}
	dsn := path
	if path != ":memory:" {
		dsn = path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open v2 sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if path == ":memory:" {
		if _, err := db.Exec(`PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;`); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	for _, stmt := range append(append([]string(nil), V2SharedTables...), V2SchemaStatements...) {
		if _, err := db.Exec(stmt); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: v2 schema: %w", err)
		}
	}
	now := time.Now().UTC().UnixMilli()
	_, _ = db.Exec(`INSERT INTO schema_meta (key, value, updated_at) VALUES ('version', ?, ?)
		ON CONFLICT(key) DO NOTHING`, CurrentV2SchemaVersion, now)
	return &V2Store{db: db}, nil
}

func (s *V2Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *V2Store) UpsertReader(r Reader) (Reader, error) {
	now := time.Now().UTC()
	if r.ID == "" {
		r.ID = "rdr-" + uuid.NewString()[:8]
	}
	if strings.TrimSpace(r.ReaderKey) == "" {
		key, amb := BuildReaderKey(r.USBPath, r.SerialNo, r.SlotNo)
		if amb {
			return Reader{}, ErrAmbiguousReader
		}
		r.ReaderKey = key
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	incomingIMEI := strings.TrimSpace(r.DefaultIMEI)
	insertIMEI := incomingIMEI
	if insertIMEI == "" {
		insertIMEI = generateValidIMEI()
	}
	var lastSeen any
	if r.LastSeenAt != nil {
		lastSeen = r.LastSeenAt.UnixMilli()
	}
	_, err := s.db.Exec(`INSERT INTO readers
		(id, reader_key, usb_path, serial_no, slot_no, reader_name, display_name, default_imei, default_user_agent, identity_ambiguous, last_eid, last_iccid, last_seen_at, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(reader_key) DO UPDATE SET
			usb_path=CASE WHEN excluded.usb_path!='' THEN excluded.usb_path ELSE readers.usb_path END,
			serial_no=CASE WHEN excluded.serial_no!='' THEN excluded.serial_no ELSE readers.serial_no END,
			slot_no=excluded.slot_no,
			reader_name=CASE WHEN excluded.reader_name!='' THEN excluded.reader_name ELSE readers.reader_name END,
			display_name=CASE WHEN excluded.display_name!='' THEN excluded.display_name ELSE readers.display_name END,
			default_imei=CASE WHEN ? != '' THEN ? ELSE readers.default_imei END,
			default_user_agent=CASE WHEN excluded.default_user_agent!='' THEN excluded.default_user_agent ELSE readers.default_user_agent END,
			identity_ambiguous=excluded.identity_ambiguous,
			last_eid=CASE WHEN excluded.last_eid!='' THEN excluded.last_eid ELSE readers.last_eid END,
			last_iccid=CASE WHEN excluded.last_iccid!='' THEN excluded.last_iccid ELSE readers.last_iccid END,
			last_seen_at=COALESCE(excluded.last_seen_at, readers.last_seen_at),
			updated_at=excluded.updated_at`,
		r.ID, r.ReaderKey, r.USBPath, r.SerialNo, r.SlotNo, r.ReaderName, r.DisplayName, insertIMEI, r.DefaultUserAgent,
		boolInt(r.IdentityAmbiguous), r.LastEID, r.LastICCID, lastSeen, r.CreatedAt.UnixMilli(), r.UpdatedAt.UnixMilli(),
		incomingIMEI, incomingIMEI,
	)
	if err != nil {
		return Reader{}, err
	}
	return s.GetReaderByKey(r.ReaderKey)
}

// ReaderConfigPatch distinguishes omitted fields (nil) from explicit clears ("").
type ReaderConfigPatch struct {
	DisplayName      *string
	DefaultIMEI      *string
	DefaultUserAgent *string
}

func (s *V2Store) UpdateReaderConfig(id string, patch ReaderConfigPatch) (Reader, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return Reader{}, errors.New("store: reader id is required")
	}
	sets := []string{"updated_at=?"}
	args := []any{time.Now().UTC().UnixMilli()}
	if patch.DisplayName != nil {
		sets = append(sets, "display_name=?")
		args = append(args, strings.TrimSpace(*patch.DisplayName))
	}
	if patch.DefaultIMEI != nil {
		imei := strings.TrimSpace(*patch.DefaultIMEI)
		if imei == "" {
			return Reader{}, errors.New("store: default_imei cannot be empty")
		}
		sets = append(sets, "default_imei=?")
		args = append(args, imei)
	}
	if patch.DefaultUserAgent != nil {
		sets = append(sets, "default_user_agent=?")
		args = append(args, strings.TrimSpace(*patch.DefaultUserAgent))
	}
	args = append(args, id)
	res, err := s.db.Exec(`UPDATE readers SET `+strings.Join(sets, ", ")+` WHERE id=?`, args...)
	if err != nil {
		return Reader{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Reader{}, ErrNotFound
	}
	return s.GetReader(id)
}

func (s *V2Store) GetReader(id string) (Reader, error) {
	row := s.db.QueryRow(`SELECT id, reader_key, usb_path, serial_no, slot_no, reader_name, display_name, default_imei, default_user_agent, identity_ambiguous, last_eid, last_iccid, last_seen_at, created_at, updated_at FROM readers WHERE id=?`, id)
	return scanReader(row)
}

func (s *V2Store) GetReaderByKey(key string) (Reader, error) {
	row := s.db.QueryRow(`SELECT id, reader_key, usb_path, serial_no, slot_no, reader_name, display_name, default_imei, default_user_agent, identity_ambiguous, last_eid, last_iccid, last_seen_at, created_at, updated_at FROM readers WHERE reader_key=?`, key)
	return scanReader(row)
}

func (s *V2Store) ListReaders() ([]Reader, error) {
	rows, err := s.db.Query(`SELECT id, reader_key, usb_path, serial_no, slot_no, reader_name, display_name, default_imei, default_user_agent, identity_ambiguous, last_eid, last_iccid, last_seen_at, created_at, updated_at FROM readers ORDER BY reader_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Reader, 0)
	for rows.Next() {
		r, err := scanReader(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func scanReader(sc interface{ Scan(...any) error }) (Reader, error) {
	var r Reader
	var amb int
	var lastSeen sql.NullInt64
	var cMs, uMs int64
	err := sc.Scan(&r.ID, &r.ReaderKey, &r.USBPath, &r.SerialNo, &r.SlotNo, &r.ReaderName, &r.DisplayName,
		&r.DefaultIMEI, &r.DefaultUserAgent, &amb, &r.LastEID, &r.LastICCID, &lastSeen, &cMs, &uMs)
	if errors.Is(err, sql.ErrNoRows) {
		return Reader{}, ErrNotFound
	}
	if err != nil {
		return Reader{}, err
	}
	r.IdentityAmbiguous = amb != 0
	if lastSeen.Valid {
		t := time.UnixMilli(lastSeen.Int64).UTC()
		r.LastSeenAt = &t
	}
	r.CreatedAt = time.UnixMilli(cMs).UTC()
	r.UpdatedAt = time.UnixMilli(uMs).UTC()
	return r, nil
}

func (s *V2Store) UpsertSimCard(c SimCard) (SimCard, error) {
	c.ICCID = strings.TrimSpace(c.ICCID)
	if c.ICCID == "" {
		return SimCard{}, errors.New("store: card iccid is required")
	}
	if c.ProxyMode == "" {
		c.ProxyMode = "auto"
	}
	if c.PolicyVersion <= 0 {
		c.PolicyVersion = 1
	}
	now := time.Now().UTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	c.UpdatedAt = now
	var lastSeen any
	if c.LastSeenAt != nil {
		lastSeen = c.LastSeenAt.UnixMilli()
	}
	// On rediscovery, update ONLY observation fields; preserve all user policy fields.
	_, err := s.db.Exec(`INSERT INTO sim_cards
		(iccid, name, eid, imsi, mcc, mnc, msisdn, smsc, spn, gid1, gid2, pin, imei, user_agent, epdg_override, apn_override, epdg_skip_cert_verify, carrier_overrides_yaml, proxy_mode, proxy_id, auto_start, policy_version, needs_review, fallback_to_reader_ext, archived_unassigned, last_reader_id, last_seen_at, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(iccid) DO UPDATE SET
			eid=CASE WHEN excluded.eid!='' THEN excluded.eid ELSE sim_cards.eid END,
			imsi=CASE WHEN excluded.imsi!='' THEN excluded.imsi ELSE sim_cards.imsi END,
			mcc=CASE WHEN excluded.mcc!='' THEN excluded.mcc ELSE sim_cards.mcc END,
			mnc=CASE WHEN excluded.mnc!='' THEN excluded.mnc ELSE sim_cards.mnc END,
			msisdn=CASE WHEN excluded.msisdn!='' THEN excluded.msisdn ELSE sim_cards.msisdn END,
			smsc=CASE WHEN excluded.smsc!='' THEN excluded.smsc ELSE sim_cards.smsc END,
			spn=CASE WHEN excluded.spn!='' THEN excluded.spn ELSE sim_cards.spn END,
			gid1=CASE WHEN excluded.gid1!='' THEN excluded.gid1 ELSE sim_cards.gid1 END,
			gid2=CASE WHEN excluded.gid2!='' THEN excluded.gid2 ELSE sim_cards.gid2 END,
			last_reader_id=CASE WHEN excluded.last_reader_id!='' THEN excluded.last_reader_id ELSE sim_cards.last_reader_id END,
			last_seen_at=COALESCE(excluded.last_seen_at, sim_cards.last_seen_at),
			updated_at=excluded.updated_at`,
		c.ICCID, c.Name, c.EID, c.IMSI, c.MCC, c.MNC, c.MSISDN, c.SMSC, c.SPN, c.GID1, c.GID2, c.PIN, c.IMEI, c.UserAgent,
		c.EPDGOverride, c.APNOverride, boolInt(c.EPDGSkipCertVerify), c.CarrierOverridesYAML, c.ProxyMode, c.ProxyID,
		boolInt(c.AutoStart), c.PolicyVersion, boolInt(c.NeedsReview), boolInt(c.FallbackToReaderExt), boolInt(c.ArchivedUnassigned),
		c.LastReaderID, lastSeen, c.CreatedAt.UnixMilli(), c.UpdatedAt.UnixMilli(),
	)
	if err != nil {
		return SimCard{}, err
	}
	return s.GetSimCard(c.ICCID)
}

// SimCardPolicyPatch distinguishes omitted fields (nil) from explicit clears.
type SimCardPolicyPatch struct {
	Name                 *string
	PIN                  *string
	IMEI                 *string
	UserAgent            *string
	EPDGOverride         *string
	APNOverride          *string
	EPDGSkipCertVerify   *bool
	CarrierOverridesYAML *string
	ProxyMode            *string
	ProxyID              *string
	AutoStart            *bool
	NeedsReview          *bool
	FallbackToReaderExt  *bool
}

func (s *V2Store) UpdateSimCardPolicy(iccid string, expectedVersion int64, patch SimCardPolicyPatch) (SimCard, error) {
	iccid = strings.TrimSpace(iccid)
	if iccid == "" {
		return SimCard{}, errors.New("store: card iccid is required")
	}
	cur, err := s.GetSimCard(iccid)
	if err != nil {
		return SimCard{}, err
	}
	if cur.PolicyVersion != expectedVersion {
		return cur, fmt.Errorf("%w: expected %d, current %d", ErrVersionConflict, expectedVersion, cur.PolicyVersion)
	}
	nextAutoStart := cur.AutoStart
	if patch.AutoStart != nil {
		nextAutoStart = *patch.AutoStart
	}
	nextNeedsReview := cur.NeedsReview
	if patch.NeedsReview != nil {
		nextNeedsReview = *patch.NeedsReview
	}
	if nextAutoStart && (cur.ArchivedUnassigned || strings.HasPrefix(iccid, "unassigned:")) {
		return cur, ErrInvalidTarget
	}
	if nextAutoStart && nextNeedsReview {
		return cur, ErrCardNeedsReview
	}
	sets := []string{"policy_version=policy_version+1", "updated_at=?"}
	args := []any{time.Now().UTC().UnixMilli()}
	if patch.Name != nil {
		sets = append(sets, "name=?")
		args = append(args, strings.TrimSpace(*patch.Name))
	}
	if patch.PIN != nil {
		sets = append(sets, "pin=?")
		args = append(args, strings.TrimSpace(*patch.PIN))
	}
	if patch.IMEI != nil {
		sets = append(sets, "imei=?")
		args = append(args, strings.TrimSpace(*patch.IMEI))
	}
	if patch.UserAgent != nil {
		sets = append(sets, "user_agent=?")
		args = append(args, strings.TrimSpace(*patch.UserAgent))
	}
	if patch.EPDGOverride != nil {
		sets = append(sets, "epdg_override=?")
		args = append(args, strings.TrimSpace(*patch.EPDGOverride))
	}
	if patch.APNOverride != nil {
		sets = append(sets, "apn_override=?")
		args = append(args, strings.TrimSpace(*patch.APNOverride))
	}
	if patch.EPDGSkipCertVerify != nil {
		sets = append(sets, "epdg_skip_cert_verify=?")
		args = append(args, boolInt(*patch.EPDGSkipCertVerify))
	}
	if patch.CarrierOverridesYAML != nil {
		sets = append(sets, "carrier_overrides_yaml=?")
		args = append(args, *patch.CarrierOverridesYAML)
	}
	if patch.ProxyMode != nil {
		sets = append(sets, "proxy_mode=?")
		args = append(args, strings.ToLower(strings.TrimSpace(*patch.ProxyMode)))
	}
	if patch.ProxyID != nil {
		sets = append(sets, "proxy_id=?")
		args = append(args, strings.TrimSpace(*patch.ProxyID))
	}
	if patch.AutoStart != nil {
		sets = append(sets, "auto_start=?")
		args = append(args, boolInt(*patch.AutoStart))
	}
	if patch.NeedsReview != nil {
		sets = append(sets, "needs_review=?")
		args = append(args, boolInt(*patch.NeedsReview))
	}
	if patch.FallbackToReaderExt != nil {
		sets = append(sets, "fallback_to_reader_ext=?")
		args = append(args, boolInt(*patch.FallbackToReaderExt))
	}
	where := `iccid=? AND policy_version=?`
	if nextAutoStart {
		where += ` AND archived_unassigned=0 AND needs_review=0 AND iccid NOT LIKE 'unassigned:%'`
	}
	args = append(args, iccid, expectedVersion)
	res, err := s.db.Exec(`UPDATE sim_cards SET `+strings.Join(sets, ", ")+` WHERE `+where, args...)
	if err != nil {
		return cur, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return cur, err
	}
	if n == 0 {
		latest, gErr := s.GetSimCard(iccid)
		if gErr != nil {
			return cur, gErr
		}
		if latest.PolicyVersion != expectedVersion {
			return latest, fmt.Errorf("%w: expected %d, current %d", ErrVersionConflict, expectedVersion, latest.PolicyVersion)
		}
		if nextAutoStart && (latest.ArchivedUnassigned || strings.HasPrefix(iccid, "unassigned:")) {
			return latest, ErrInvalidTarget
		}
		if nextAutoStart && nextNeedsReview {
			return latest, ErrCardNeedsReview
		}
		return latest, ErrVersionConflict
	}
	return s.GetSimCard(iccid)
}

func (s *V2Store) GetSimCard(iccid string) (SimCard, error) {
	row := s.db.QueryRow(`SELECT iccid, name, eid, imsi, mcc, mnc, msisdn, smsc, spn, gid1, gid2, pin, imei, user_agent, epdg_override, apn_override, epdg_skip_cert_verify, carrier_overrides_yaml, proxy_mode, proxy_id, auto_start, policy_version, needs_review, fallback_to_reader_ext, archived_unassigned, last_reader_id, last_seen_at, created_at, updated_at FROM sim_cards WHERE iccid=?`, strings.TrimSpace(iccid))
	return scanSimCard(row)
}

func (s *V2Store) ListSimCards() ([]SimCard, error) {
	rows, err := s.db.Query(`SELECT iccid, name, eid, imsi, mcc, mnc, msisdn, smsc, spn, gid1, gid2, pin, imei, user_agent, epdg_override, apn_override, epdg_skip_cert_verify, carrier_overrides_yaml, proxy_mode, proxy_id, auto_start, policy_version, needs_review, fallback_to_reader_ext, archived_unassigned, last_reader_id, last_seen_at, created_at, updated_at FROM sim_cards ORDER BY iccid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SimCard, 0)
	for rows.Next() {
		c, err := scanSimCard(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func scanSimCard(sc interface{ Scan(...any) error }) (SimCard, error) {
	var c SimCard
	var skipCert, autoStart, needsRev, fallbackExt, archived int
	var lastSeen sql.NullInt64
	var cMs, uMs int64
	err := sc.Scan(&c.ICCID, &c.Name, &c.EID, &c.IMSI, &c.MCC, &c.MNC, &c.MSISDN, &c.SMSC, &c.SPN, &c.GID1, &c.GID2,
		&c.PIN, &c.IMEI, &c.UserAgent, &c.EPDGOverride, &c.APNOverride, &skipCert, &c.CarrierOverridesYAML,
		&c.ProxyMode, &c.ProxyID, &autoStart, &c.PolicyVersion, &needsRev, &fallbackExt, &archived,
		&c.LastReaderID, &lastSeen, &cMs, &uMs)
	if errors.Is(err, sql.ErrNoRows) {
		return SimCard{}, ErrNotFound
	}
	if err != nil {
		return SimCard{}, err
	}
	c.EPDGSkipCertVerify = skipCert != 0
	c.AutoStart = autoStart != 0
	c.NeedsReview = needsRev != 0
	c.FallbackToReaderExt = fallbackExt != 0
	c.ArchivedUnassigned = archived != 0
	if lastSeen.Valid {
		t := time.UnixMilli(lastSeen.Int64).UTC()
		c.LastSeenAt = &t
	}
	c.CreatedAt = time.UnixMilli(cMs).UTC()
	c.UpdatedAt = time.UnixMilli(uMs).UTC()
	return c, nil
}

// SetCardAutoStartChecked atomically updates a card's persisted auto_start intent
// using policy_version CAS. It inspects RowsAffected and never treats 0 rows as success.
func (s *V2Store) SetCardAutoStartChecked(iccid string, autoStart bool, expectedPolicyVersion int64) (int64, error) {
	iccid = strings.TrimSpace(iccid)
	if iccid == "" {
		return 0, errors.New("store: card iccid is required")
	}
	nowMs := time.Now().UTC().UnixMilli()
	var res sql.Result
	var err error
	if autoStart {
		res, err = s.db.Exec(
			`UPDATE sim_cards SET auto_start=1, policy_version=policy_version+1, updated_at=?
			 WHERE iccid=? AND policy_version=? AND needs_review=0 AND archived_unassigned=0`,
			nowMs, iccid, expectedPolicyVersion,
		)
	} else {
		res, err = s.db.Exec(
			`UPDATE sim_cards SET auto_start=0, policy_version=policy_version+1, updated_at=?
			 WHERE iccid=? AND policy_version=?`,
			nowMs, iccid, expectedPolicyVersion,
		)
	}
	if err != nil {
		return 0, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if affected == 1 {
		return expectedPolicyVersion + 1, nil
	}
	cur, gErr := s.GetSimCard(iccid)
	if gErr != nil {
		return 0, gErr
	}
	if cur.PolicyVersion != expectedPolicyVersion {
		return cur.PolicyVersion, fmt.Errorf("%w: expected %d, current %d", ErrVersionConflict, expectedPolicyVersion, cur.PolicyVersion)
	}
	if autoStart && cur.NeedsReview {
		return cur.PolicyVersion, ErrCardNeedsReview
	}
	if autoStart && cur.ArchivedUnassigned {
		return cur.PolicyVersion, ErrInvalidTarget
	}
	return cur.PolicyVersion, ErrVersionConflict
}

func validateExtensionTargetTx(tx *sql.Tx, ext SIPExtension) error {
	switch ext.BindType {
	case "reader":
		if strings.TrimSpace(ext.ReaderID) == "" || strings.TrimSpace(ext.CardICCID) != "" {
			return ErrInvalidTarget
		}
		var one int
		if err := tx.QueryRow(`SELECT 1 FROM readers WHERE id=?`, ext.ReaderID).Scan(&one); err != nil {
			return fmt.Errorf("%w: reader %s does not exist", ErrInvalidTarget, ext.ReaderID)
		}
	case "card":
		if strings.TrimSpace(ext.CardICCID) == "" || strings.TrimSpace(ext.ReaderID) != "" {
			return ErrInvalidTarget
		}
		if strings.HasPrefix(ext.CardICCID, "unassigned:") && ext.Enabled {
			return fmt.Errorf("%w: unassigned archive extension must remain disabled", ErrInvalidTarget)
		}
		var one int
		if err := tx.QueryRow(`SELECT 1 FROM sim_cards WHERE iccid=?`, ext.CardICCID).Scan(&one); err != nil {
			return fmt.Errorf("%w: card %s does not exist", ErrInvalidTarget, ext.CardICCID)
		}
	default:
		return fmt.Errorf("%w: unknown bind_type %q", ErrInvalidTarget, ext.BindType)
	}
	return nil
}

func (s *V2Store) CreateSIPExtension(ext SIPExtension) (SIPExtension, error) {
	if ext.ID == "" {
		ext.ID = "ext-" + uuid.NewString()[:8]
	}
	if ext.Priority <= 0 {
		ext.Priority = 100
	}
	now := time.Now().UTC()
	ext.CreatedAt = now
	ext.UpdatedAt = now
	tx, err := s.db.Begin()
	if err != nil {
		return SIPExtension{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := validateExtensionTargetTx(tx, ext); err != nil {
		return SIPExtension{}, err
	}
	if _, err := tx.Exec(`INSERT INTO sip_extensions
		(id, username, password, bind_type, reader_id, card_iccid, priority, enabled, legacy_line_id, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		ext.ID, ext.Username, ext.Password, ext.BindType, ext.ReaderID, ext.CardICCID,
		ext.Priority, boolInt(ext.Enabled), ext.LegacyLineID, ext.CreatedAt.UnixMilli(), ext.UpdatedAt.UnixMilli(),
	); err != nil {
		return SIPExtension{}, err
	}
	if err := tx.Commit(); err != nil {
		return SIPExtension{}, err
	}
	return ext, nil
}

func (s *V2Store) UpdateSIPExtension(ext SIPExtension) (SIPExtension, error) {
	if ext.Priority <= 0 {
		ext.Priority = 100
	}
	ext.UpdatedAt = time.Now().UTC()
	tx, err := s.db.Begin()
	if err != nil {
		return SIPExtension{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := validateExtensionTargetTx(tx, ext); err != nil {
		return SIPExtension{}, err
	}
	res, err := tx.Exec(`UPDATE sip_extensions SET username=?, password=?, bind_type=?, reader_id=?, card_iccid=?, priority=?, enabled=?, updated_at=? WHERE id=?`,
		ext.Username, ext.Password, ext.BindType, ext.ReaderID, ext.CardICCID, ext.Priority, boolInt(ext.Enabled), ext.UpdatedAt.UnixMilli(), ext.ID,
	)
	if err != nil {
		return SIPExtension{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return SIPExtension{}, ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return SIPExtension{}, err
	}
	return ext, nil
}

// DeleteOfflineCard removes a card record, disables any card-bound SIP extensions
// referencing it, and preserves SMS/call history unless purgeHistory is explicitly true.
func (s *V2Store) DeleteOfflineCard(iccid string, purgeHistory bool) error {
	iccid = strings.TrimSpace(iccid)
	if iccid == "" {
		return errors.New("store: card iccid is required")
	}
	nowMs := time.Now().UTC().UnixMilli()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(`DELETE FROM sim_cards WHERE iccid=?`, iccid)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(`UPDATE sip_extensions SET enabled=0, updated_at=? WHERE bind_type='card' AND card_iccid=?`, nowMs, iccid); err != nil {
		return err
	}
	if purgeHistory {
		if _, err := tx.Exec(`DELETE FROM messages WHERE card_iccid=?`, iccid); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM sms_parts WHERE card_iccid=?`, iccid); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM calls WHERE card_iccid=?`, iccid); err != nil {
			return err
		}
	}
	return tx.Commit()
}
