package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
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

// V2SchemaStatements creates the revised Reader-Centric v2 schema (15 tables,
// including Stage 3C sip_sms_deliveries and sip_sms_outbound_tx)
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
		id                      TEXT PRIMARY KEY,
		username                TEXT NOT NULL UNIQUE,
		password                TEXT NOT NULL,
		bind_type               TEXT NOT NULL CHECK (bind_type IN ('reader', 'card')),
		reader_id               TEXT NOT NULL DEFAULT '',
		card_iccid              TEXT NOT NULL DEFAULT '',
		priority                INTEGER NOT NULL DEFAULT 100,
		enabled                 INTEGER NOT NULL DEFAULT 1,
		sms_send_enabled        INTEGER NOT NULL DEFAULT 0,
		sms_receive_enabled     INTEGER NOT NULL DEFAULT 0,
		sms_grant_epoch         INTEGER NOT NULL DEFAULT 0,
		sms_receive_since_ms    INTEGER NOT NULL DEFAULT 0,
		sms_receive_exclude_ids TEXT NOT NULL DEFAULT '',
		legacy_line_id          TEXT NOT NULL DEFAULT '',
		created_at              INTEGER NOT NULL,
		updated_at              INTEGER NOT NULL,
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
	`CREATE TABLE IF NOT EXISTS sip_sms_deliveries (
		message_id         TEXT NOT NULL,
		extension_id       TEXT NOT NULL,
		extension_username TEXT NOT NULL,
		card_iccid         TEXT NOT NULL,
		grant_epoch        INTEGER NOT NULL DEFAULT 1,
		sensitive_otp      INTEGER NOT NULL DEFAULT 0,
		state              TEXT NOT NULL CHECK (state IN ('pending', 'delivered', 'failed', 'expired', 'revoked')),
		attempts           INTEGER NOT NULL DEFAULT 0,
		max_attempts       INTEGER NOT NULL DEFAULT 5,
		next_attempt_at    INTEGER NOT NULL,
		expires_at         INTEGER NOT NULL,
		last_sip_status    INTEGER NOT NULL DEFAULT 0,
		last_error         TEXT NOT NULL DEFAULT '',
		created_at         INTEGER NOT NULL,
		updated_at         INTEGER NOT NULL,
		delivered_at       INTEGER,
		PRIMARY KEY (message_id, extension_id)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_v2_sip_sms_del_state_next
		ON sip_sms_deliveries(state, next_attempt_at)`,
	`CREATE TABLE IF NOT EXISTS sip_sms_outbound_tx (
		tx_key            TEXT PRIMARY KEY,
		extension_id      TEXT NOT NULL,
		card_iccid        TEXT NOT NULL,
		reader_id         TEXT NOT NULL DEFAULT '',
		slot_version      TEXT NOT NULL DEFAULT '',
		client_msg_id     TEXT NOT NULL,
		recipient         TEXT NOT NULL,
		body_sha256       TEXT NOT NULL,
		sip_status        INTEGER NOT NULL,
		delivery_state    TEXT NOT NULL DEFAULT '',
		message_id        TEXT NOT NULL DEFAULT '',
		engine_executed   INTEGER NOT NULL DEFAULT 0,
		history_persisted INTEGER NOT NULL DEFAULT 0,
		error_code        TEXT NOT NULL DEFAULT '',
		created_at        INTEGER NOT NULL,
		updated_at        INTEGER NOT NULL
	)`,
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
	`CREATE INDEX IF NOT EXISTS idx_v2_messages_in_card_persisted ON messages(card_iccid, persisted_at, id) WHERE direction = 'in' AND incomplete = 0`,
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
	ID                   string    `json:"id"`
	Username             string    `json:"username"`
	Password             string    `json:"password,omitempty"`
	BindType             string    `json:"bind_type"` // reader | card
	ReaderID             string    `json:"reader_id"`
	CardICCID            string    `json:"card_iccid"`
	Priority             int       `json:"priority"`
	Enabled              bool      `json:"enabled"`
	SMSSendEnabled       bool      `json:"sms_send_enabled"`
	SMSReceiveEnabled    bool      `json:"sms_receive_enabled"`
	SMSGrantEpoch        int64     `json:"-"`
	SMSReceiveSinceMs    int64     `json:"-"`
	SMSReceiveExcludeIDs string    `json:"-"`
	LegacyLineID         string    `json:"legacy_line_id"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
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
	if err := ensureSIPExtensionSMSColumns(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: v2 sip_extensions sms columns: %w", err)
	}
	now := time.Now().UTC().UnixMilli()
	_, _ = db.Exec(`INSERT INTO schema_meta (key, value, updated_at) VALUES ('version', ?, ?)
		ON CONFLICT(key) DO NOTHING`, CurrentV2SchemaVersion, now)
	return &V2Store{db: db}, nil
}

func ensureSIPExtensionSMSColumns(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA table_info(sip_extensions)`)
	if err != nil {
		return err
	}
	cols := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		cols[strings.ToLower(strings.TrimSpace(name))] = true
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, spec := range []struct {
		col string
		def string
	}{
		{"sms_send_enabled", "INTEGER NOT NULL DEFAULT 0"},
		{"sms_receive_enabled", "INTEGER NOT NULL DEFAULT 0"},
		{"sms_grant_epoch", "INTEGER NOT NULL DEFAULT 0"},
		{"sms_receive_since_ms", "INTEGER NOT NULL DEFAULT 0"},
		{"sms_receive_exclude_ids", "TEXT NOT NULL DEFAULT ''"},
	} {
		if cols[spec.col] {
			continue
		}
		if _, err := db.Exec(`ALTER TABLE sip_extensions ADD COLUMN ` + spec.col + ` ` + spec.def); err != nil {
			return err
		}
	}
	var needBackfill int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sip_extensions WHERE bind_type='card' AND sms_receive_enabled=1 AND sms_grant_epoch=0`).Scan(&needBackfill); err != nil {
		return err
	}
	if needBackfill > 0 {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		sinceMs, excludeCSV, err := captureInboundWatermarkTx(tx, "", time.Now().UTC().UnixMilli())
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE sip_extensions
			SET sms_grant_epoch=1, sms_receive_since_ms=?, sms_receive_exclude_ids=?
			WHERE bind_type='card' AND sms_receive_enabled=1 AND sms_grant_epoch=0`,
			sinceMs, excludeCSV); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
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

// LinkCardEID fills an empty cached EID on an existing sim_cards row only; it
// never inserts stub card records and never overwrites a different non-empty EID.
func (s *V2Store) LinkCardEID(iccid, eid string) error {
	iccid = strings.TrimSpace(iccid)
	eid = strings.TrimSpace(eid)
	if iccid == "" || eid == "" {
		return nil
	}
	_, err := s.db.Exec(
		`UPDATE sim_cards SET eid = ?, updated_at = ? WHERE iccid = ? AND eid = ''`,
		eid, time.Now().UTC().UnixMilli(), iccid,
	)
	return err
}

// LookupEIDByICCID finds the most recent cached EID for an ICCID from
// esim_profiles (preferring enabled profiles), returning "" if absent.
func (s *V2Store) LookupEIDByICCID(iccid string) (string, error) {
	iccid = strings.TrimSpace(iccid)
	if iccid == "" {
		return "", nil
	}
	var eid string
	err := s.db.QueryRow(
		`SELECT eid FROM esim_profiles WHERE iccid = ? AND eid != '' ORDER BY CASE WHEN state = 'enabled' THEN 0 ELSE 1 END, updated_at DESC LIMIT 1`,
		iccid,
	).Scan(&eid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return eid, err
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
		if ext.SMSSendEnabled || ext.SMSReceiveEnabled {
			return fmt.Errorf("%w: reader-bound voice extension cannot enable SMS permissions", ErrInvalidTarget)
		}
		var one int
		if err := tx.QueryRow(`SELECT 1 FROM readers WHERE id=?`, ext.ReaderID).Scan(&one); err != nil {
			return fmt.Errorf("%w: reader %s does not exist", ErrInvalidTarget, ext.ReaderID)
		}
	case "card":
		if strings.TrimSpace(ext.CardICCID) == "" || strings.TrimSpace(ext.ReaderID) != "" {
			return ErrInvalidTarget
		}
		if strings.HasPrefix(ext.CardICCID, "unassigned:") && (ext.Enabled || ext.SMSSendEnabled || ext.SMSReceiveEnabled) {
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
	nowMs := now.UnixMilli()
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
	if ext.BindType == "card" && ext.SMSReceiveEnabled {
		sinceMs, excludeCSV, err := captureInboundWatermarkTx(tx, ext.CardICCID, nowMs)
		if err != nil {
			return SIPExtension{}, err
		}
		ext.SMSGrantEpoch = 1
		ext.SMSReceiveSinceMs = sinceMs
		ext.SMSReceiveExcludeIDs = excludeCSV
	} else {
		ext.SMSGrantEpoch = 0
		ext.SMSReceiveSinceMs = 0
		ext.SMSReceiveExcludeIDs = ""
	}
	if _, err := tx.Exec(`INSERT INTO sip_extensions
		(id, username, password, bind_type, reader_id, card_iccid, priority, enabled, sms_send_enabled, sms_receive_enabled, sms_grant_epoch, sms_receive_since_ms, sms_receive_exclude_ids, legacy_line_id, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		ext.ID, ext.Username, ext.Password, ext.BindType, ext.ReaderID, ext.CardICCID,
		ext.Priority, boolInt(ext.Enabled), boolInt(ext.SMSSendEnabled), boolInt(ext.SMSReceiveEnabled),
		ext.SMSGrantEpoch, ext.SMSReceiveSinceMs, ext.SMSReceiveExcludeIDs,
		ext.LegacyLineID, ext.CreatedAt.UnixMilli(), ext.UpdatedAt.UnixMilli(),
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
	nowMs := ext.UpdatedAt.UnixMilli()
	tx, err := s.db.Begin()
	if err != nil {
		return SIPExtension{}, err
	}
	defer func() { _ = tx.Rollback() }()
	cur, err := scanSIPExtension(tx.QueryRow(`SELECT `+sipExtSelectCols+` FROM sip_extensions WHERE id=?`, strings.TrimSpace(ext.ID)))
	if err != nil {
		return SIPExtension{}, err
	}
	if err := validateExtensionTargetTx(tx, ext); err != nil {
		return SIPExtension{}, err
	}
	epoch := cur.SMSGrantEpoch
	sinceMs := cur.SMSReceiveSinceMs
	excludeCSV := cur.SMSReceiveExcludeIDs
	revokePending := false

	cardChanged := cur.CardICCID != ext.CardICCID || cur.BindType != ext.BindType
	userChanged := cur.Username != ext.Username
	disabledNow := cur.Enabled && !ext.Enabled
	recvRevoked := cur.SMSReceiveEnabled && !ext.SMSReceiveEnabled
	recvGranted := (!cur.SMSReceiveEnabled && ext.SMSReceiveEnabled) ||
		(ext.SMSReceiveEnabled && (cardChanged || userChanged)) ||
		(ext.SMSReceiveEnabled && !cur.Enabled && ext.Enabled)

	if recvRevoked || disabledNow || cardChanged || userChanged {
		revokePending = true
		epoch++
	}
	if recvGranted && ext.BindType == "card" && ext.SMSReceiveEnabled {
		var wErr error
		sinceMs, excludeCSV, wErr = captureInboundWatermarkTx(tx, ext.CardICCID, nowMs)
		if wErr != nil {
			return SIPExtension{}, wErr
		}
		if !revokePending {
			epoch++
		}
	}
	if !ext.SMSReceiveEnabled {
		sinceMs = 0
		excludeCSV = ""
	}
	ext.SMSGrantEpoch = epoch
	ext.SMSReceiveSinceMs = sinceMs
	ext.SMSReceiveExcludeIDs = excludeCSV

	res, err := tx.Exec(`UPDATE sip_extensions
		SET username=?, password=?, bind_type=?, reader_id=?, card_iccid=?, priority=?, enabled=?, sms_send_enabled=?, sms_receive_enabled=?, sms_grant_epoch=?, sms_receive_since_ms=?, sms_receive_exclude_ids=?, updated_at=?
		WHERE id=?`,
		ext.Username, ext.Password, ext.BindType, ext.ReaderID, ext.CardICCID, ext.Priority,
		boolInt(ext.Enabled), boolInt(ext.SMSSendEnabled), boolInt(ext.SMSReceiveEnabled),
		ext.SMSGrantEpoch, ext.SMSReceiveSinceMs, ext.SMSReceiveExcludeIDs,
		nowMs, ext.ID,
	)
	if err != nil {
		return SIPExtension{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return SIPExtension{}, ErrNotFound
	}
	if revokePending {
		if _, err := tx.Exec(`UPDATE sip_sms_deliveries SET state='revoked', last_error='authorization_changed', updated_at=? WHERE extension_id=? AND state='pending'`, nowMs, ext.ID); err != nil {
			return SIPExtension{}, err
		}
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
	if _, err := tx.Exec(`UPDATE sip_extensions SET enabled=0, sms_grant_epoch=sms_grant_epoch+1, updated_at=? WHERE bind_type='card' AND card_iccid=?`, nowMs, iccid); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE sip_sms_deliveries SET state='revoked', last_error='card_deleted', updated_at=? WHERE card_iccid=? AND state='pending'`, nowMs, iccid); err != nil {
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

// UpsertObservedReader merges a serial-only reader row into a USB-pathed row
// in-place when serial+slot matches and usb_path was previously empty, keeping
// reader ID, default IMEI, display name, default UA, and bound SIP extensions.
func (s *V2Store) UpsertObservedReader(r Reader) (Reader, error) {
	return s.UpsertReaderObservation(r, false)
}

// MarkSerialConflict is independent of whether any USB slot is usable.
// The marker has no SIP extension of its own. Preserve existing reader IDs.
func (s *V2Store) MarkSerialConflict(serial string, slot int) error {
	sn := strings.TrimSpace(serial)
	if sn == "" || slot < 0 {
		return ErrAmbiguousReader
	}
	now := time.Now().UnixMilli()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := markSerialConflictTx(tx, sn, slot, now); err != nil {
		return err
	}
	return tx.Commit()
}

// A serial-only quarantine row must survive replacement of either USB reader.
// Do not provision a SIP extension on this marker.
func markSerialConflictTx(tx *sql.Tx, sn string, slot int, now int64) error {
	var err error
	if _, err = tx.Exec(`UPDATE readers SET identity_ambiguous=1, updated_at=?
		WHERE usb_path='' AND serial_no=? COLLATE NOCASE AND slot_no=? AND identity_ambiguous=0`, now, sn, slot); err != nil {
		return err
	}
	if _, err = tx.Exec(`INSERT INTO readers (id,reader_key,serial_no,slot_no,default_imei,identity_ambiguous,created_at,updated_at)
		SELECT ?,?,?,?,?,1,?,? WHERE NOT EXISTS (SELECT 1 FROM readers
			WHERE usb_path='' AND serial_no=? COLLATE NOCASE AND slot_no=?)`,
		"rdr-"+uuid.NewString()[:8], fmt.Sprintf("serial:%s#%d", sn, slot), sn, slot, generateValidIMEI(), now, now, sn, slot); err != nil {
		return err
	}
	return nil
}

// UpsertReaderObservation keeps the old serial ID and extension offline
// after a proven collision. A fresh USB path gets its own identity.
func (s *V2Store) UpsertReaderObservation(r Reader, shared bool) (Reader, error) {
	r.USBPath = strings.TrimSpace(r.USBPath)
	r.SerialNo = strings.TrimSpace(r.SerialNo)
	if r.SlotNo < 0 {
		r.SlotNo = 0
	}
	if strings.TrimSpace(r.ReaderKey) == "" {
		key, amb := BuildReaderKey(r.USBPath, r.SerialNo, r.SlotNo)
		if amb {
			return Reader{}, ErrAmbiguousReader
		}
		r.ReaderKey = key
	}
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	var lastSeen any
	if r.LastSeenAt != nil {
		lastSeen = r.LastSeenAt.UnixMilli()
	}

	tx, err := s.db.Begin()
	if err != nil {
		return Reader{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if r.SerialNo != "" {
		if !shared {
			if err := tx.QueryRow(`SELECT
				COALESCE(MAX(CASE WHEN usb_path='' THEN identity_ambiguous ELSE 0 END),0)=1
				OR COUNT(DISTINCT NULLIF(lower(usb_path),''))>1
				FROM readers WHERE serial_no=? COLLATE NOCASE AND slot_no=?`, r.SerialNo, r.SlotNo).Scan(&shared); err != nil {
				return Reader{}, err
			}
		}
		if shared {
			if err := markSerialConflictTx(tx, r.SerialNo, r.SlotNo, now.UnixMilli()); err != nil {
				return Reader{}, err
			}
		}
		if shared && r.USBPath == "" {
			if err := tx.Commit(); err != nil {
				return Reader{}, err
			}
			return Reader{}, ErrAmbiguousReader
		}
	}
	var existingID string
	err = tx.QueryRow(`SELECT id FROM readers WHERE reader_key=?`, r.ReaderKey).Scan(&existingID)
	if errors.Is(err, sql.ErrNoRows) && r.USBPath != "" && r.SerialNo != "" && !r.IdentityAmbiguous && !shared {
		serialKey := fmt.Sprintf("serial:%s#%d", r.SerialNo, r.SlotNo)
		var upgradeID string
		uErr := tx.QueryRow(`SELECT id FROM readers WHERE reader_key=? AND usb_path=''`, serialKey).Scan(&upgradeID)
		if uErr == nil {
			if _, err := tx.Exec(`UPDATE readers SET
				reader_key=?, usb_path=?, serial_no=?, slot_no=?,
				reader_name=CASE WHEN ? != '' THEN ? ELSE reader_name END,
				display_name=CASE WHEN ? != '' AND display_name='' THEN ? ELSE display_name END,
				default_user_agent=CASE WHEN ? != '' AND default_user_agent='' THEN ? ELSE default_user_agent END,
				identity_ambiguous=0,
				last_eid=CASE WHEN ? != '' THEN ? ELSE last_eid END,
				last_iccid=CASE WHEN ? != '' THEN ? ELSE last_iccid END,
				last_seen_at=COALESCE(?, last_seen_at),
				updated_at=?
				WHERE id=?`,
				r.ReaderKey, r.USBPath, r.SerialNo, r.SlotNo,
				r.ReaderName, r.ReaderName,
				r.DisplayName, r.DisplayName,
				r.DefaultUserAgent, r.DefaultUserAgent,
				r.LastEID, r.LastEID,
				r.LastICCID, r.LastICCID,
				lastSeen, r.UpdatedAt.UnixMilli(), upgradeID,
			); err != nil {
				return Reader{}, err
			}
			if err := tx.Commit(); err != nil {
				return Reader{}, err
			}
			return s.GetReader(upgradeID)
		} else if !errors.Is(uErr, sql.ErrNoRows) {
			return Reader{}, uErr
		}
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Reader{}, err
	}

	if err := tx.Commit(); err != nil {
		return Reader{}, err
	}
	return s.UpsertReader(r)
}

func (s *V2Store) UpsertEUICC(e EUICC) (EUICC, error) {
	e.EID = strings.TrimSpace(e.EID)
	if e.EID == "" {
		return EUICC{}, errors.New("store: euicc eid is required")
	}
	now := time.Now().UTC()
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	e.UpdatedAt = now
	var synced any
	if e.LastSyncedAt != nil {
		synced = e.LastSyncedAt.UnixMilli()
	}
	_, err := s.db.Exec(`INSERT INTO euiccs
		(eid, last_reader_id, default_smdp, root_smds, profile_version, firmware_version, free_nv_mem, free_vol_mem, last_synced_at, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(eid) DO UPDATE SET
			last_reader_id=CASE WHEN excluded.last_reader_id!='' THEN excluded.last_reader_id ELSE euiccs.last_reader_id END,
			default_smdp=CASE WHEN excluded.default_smdp!='' THEN excluded.default_smdp ELSE euiccs.default_smdp END,
			root_smds=CASE WHEN excluded.root_smds!='' THEN excluded.root_smds ELSE euiccs.root_smds END,
			profile_version=CASE WHEN excluded.profile_version!='' THEN excluded.profile_version ELSE euiccs.profile_version END,
			firmware_version=CASE WHEN excluded.firmware_version!='' THEN excluded.firmware_version ELSE euiccs.firmware_version END,
			free_nv_mem=excluded.free_nv_mem,
			free_vol_mem=excluded.free_vol_mem,
			last_synced_at=COALESCE(excluded.last_synced_at, euiccs.last_synced_at),
			updated_at=excluded.updated_at`,
		e.EID, e.LastReaderID, e.DefaultSMDP, e.RootSMDS, e.ProfileVersion, e.FirmwareVersion,
		e.FreeNVMem, e.FreeVolMem, synced, e.CreatedAt.UnixMilli(), e.UpdatedAt.UnixMilli(),
	)
	if err != nil {
		return EUICC{}, err
	}
	return s.GetEUICC(e.EID)
}

func scanEUICC(sc interface{ Scan(...any) error }) (EUICC, error) {
	var e EUICC
	var synced sql.NullInt64
	var cMs, uMs int64
	err := sc.Scan(&e.EID, &e.LastReaderID, &e.DefaultSMDP, &e.RootSMDS, &e.ProfileVersion,
		&e.FirmwareVersion, &e.FreeNVMem, &e.FreeVolMem, &synced, &cMs, &uMs)
	if errors.Is(err, sql.ErrNoRows) {
		return EUICC{}, ErrNotFound
	}
	if err != nil {
		return EUICC{}, err
	}
	if synced.Valid {
		t := time.UnixMilli(synced.Int64).UTC()
		e.LastSyncedAt = &t
	}
	e.CreatedAt = time.UnixMilli(cMs).UTC()
	e.UpdatedAt = time.UnixMilli(uMs).UTC()
	return e, nil
}

func (s *V2Store) GetEUICC(eid string) (EUICC, error) {
	row := s.db.QueryRow(`SELECT eid, last_reader_id, default_smdp, root_smds, profile_version, firmware_version, free_nv_mem, free_vol_mem, last_synced_at, created_at, updated_at FROM euiccs WHERE eid=?`, strings.TrimSpace(eid))
	return scanEUICC(row)
}

func (s *V2Store) ListEUICCs() ([]EUICC, error) {
	rows, err := s.db.Query(`SELECT eid, last_reader_id, default_smdp, root_smds, profile_version, firmware_version, free_nv_mem, free_vol_mem, last_synced_at, created_at, updated_at FROM euiccs ORDER BY eid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]EUICC, 0)
	for rows.Next() {
		e, err := scanEUICC(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func validateESIMProfilesForCache(profiles []ESIMProfile) error {
	seen := make(map[string]bool, len(profiles))
	for _, p := range profiles {
		iccid := strings.TrimSpace(p.ICCID)
		state := strings.ToLower(strings.TrimSpace(p.State))
		if iccid == "" {
			return errors.New("store: invalid eSIM profile: missing ICCID")
		}
		if seen[iccid] {
			return fmt.Errorf("store: invalid eSIM profile: duplicate ICCID %s", iccid)
		}
		if state != "enabled" && state != "disabled" {
			return fmt.Errorf("store: invalid eSIM profile state %q for ICCID %s", p.State, iccid)
		}
		seen[iccid] = true
	}
	return nil
}

func (s *V2Store) ReplaceESIMProfiles(eid string, profiles []ESIMProfile) error {
	eid = strings.TrimSpace(eid)
	if eid == "" {
		return errors.New("store: euicc eid is required")
	}
	if err := validateESIMProfilesForCache(profiles); err != nil {
		return err
	}
	nowMs := time.Now().UTC().UnixMilli()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`INSERT INTO euiccs (eid, created_at, updated_at) VALUES (?,?,?) ON CONFLICT(eid) DO UPDATE SET updated_at=excluded.updated_at`, eid, nowMs, nowMs); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM esim_profiles WHERE eid=?`, eid); err != nil {
		return err
	}
	for _, p := range profiles {
		iccid := strings.TrimSpace(p.ICCID)
		state := strings.ToLower(strings.TrimSpace(p.State))
		if _, err := tx.Exec(`INSERT INTO esim_profiles
			(eid, iccid, isdp_aid, state, nickname, provider, profile_name, profile_class, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?)`,
			eid, iccid, strings.TrimSpace(p.ISDPAID), state, p.Nickname, p.Provider, p.ProfileName, p.ProfileClass, nowMs,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SaveEUICCOverview atomically persists the eUICC row, optional profile cache
// replacement, and non-overwriting EID links on existing sim_cards rows in one
// SQLite transaction.
func (s *V2Store) SaveEUICCOverview(e EUICC, replaceProfiles bool, profiles []ESIMProfile) error {
	e.EID = strings.TrimSpace(e.EID)
	if e.EID == "" {
		return errors.New("store: euicc eid is required")
	}
	now := time.Now().UTC()
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	e.UpdatedAt = now
	nowMs := now.UnixMilli()
	var synced any
	if e.LastSyncedAt != nil {
		synced = e.LastSyncedAt.UnixMilli()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`INSERT INTO euiccs
		(eid, last_reader_id, default_smdp, root_smds, profile_version, firmware_version, free_nv_mem, free_vol_mem, last_synced_at, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(eid) DO UPDATE SET
			last_reader_id=CASE WHEN excluded.last_reader_id!='' THEN excluded.last_reader_id ELSE euiccs.last_reader_id END,
			default_smdp=CASE WHEN excluded.default_smdp!='' THEN excluded.default_smdp ELSE euiccs.default_smdp END,
			root_smds=CASE WHEN excluded.root_smds!='' THEN excluded.root_smds ELSE euiccs.root_smds END,
			profile_version=CASE WHEN excluded.profile_version!='' THEN excluded.profile_version ELSE euiccs.profile_version END,
			firmware_version=CASE WHEN excluded.firmware_version!='' THEN excluded.firmware_version ELSE euiccs.firmware_version END,
			free_nv_mem=excluded.free_nv_mem,
			free_vol_mem=excluded.free_vol_mem,
			last_synced_at=COALESCE(excluded.last_synced_at, euiccs.last_synced_at),
			updated_at=excluded.updated_at`,
		e.EID, e.LastReaderID, e.DefaultSMDP, e.RootSMDS, e.ProfileVersion, e.FirmwareVersion,
		e.FreeNVMem, e.FreeVolMem, synced, e.CreatedAt.UnixMilli(), e.UpdatedAt.UnixMilli(),
	); err != nil {
		return err
	}
	if replaceProfiles {
		if err := validateESIMProfilesForCache(profiles); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM esim_profiles WHERE eid=?`, e.EID); err != nil {
			return err
		}
		for _, p := range profiles {
			iccid := strings.TrimSpace(p.ICCID)
			state := strings.ToLower(strings.TrimSpace(p.State))
			if _, err := tx.Exec(`INSERT INTO esim_profiles
				(eid, iccid, isdp_aid, state, nickname, provider, profile_name, profile_class, updated_at)
				VALUES (?,?,?,?,?,?,?,?,?)`,
				e.EID, iccid, strings.TrimSpace(p.ISDPAID), state, p.Nickname, p.Provider, p.ProfileName, p.ProfileClass, nowMs,
			); err != nil {
				return err
			}
			if _, err := tx.Exec(
				`UPDATE sim_cards SET eid = ?, updated_at = ? WHERE iccid = ? AND eid = ''`,
				e.EID, nowMs, iccid,
			); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (s *V2Store) ListESIMProfiles(eid string) ([]ESIMProfile, error) {
	rows, err := s.db.Query(`SELECT eid, iccid, isdp_aid, state, nickname, provider, profile_name, profile_class, updated_at FROM esim_profiles WHERE eid=? ORDER BY iccid`, strings.TrimSpace(eid))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ESIMProfile, 0)
	for rows.Next() {
		var p ESIMProfile
		var uMs int64
		if err := rows.Scan(&p.EID, &p.ICCID, &p.ISDPAID, &p.State, &p.Nickname, &p.Provider, &p.ProfileName, &p.ProfileClass, &uMs); err != nil {
			return nil, err
		}
		p.UpdatedAt = time.UnixMilli(uMs).UTC()
		out = append(out, p)
	}
	return out, rows.Err()
}

func scanSIPExtension(sc interface{ Scan(...any) error }) (SIPExtension, error) {
	var e SIPExtension
	var en, smsSend, smsRecv int
	var cMs, uMs int64
	err := sc.Scan(&e.ID, &e.Username, &e.Password, &e.BindType, &e.ReaderID, &e.CardICCID,
		&e.Priority, &en, &smsSend, &smsRecv, &e.SMSGrantEpoch, &e.SMSReceiveSinceMs, &e.SMSReceiveExcludeIDs,
		&e.LegacyLineID, &cMs, &uMs)
	if errors.Is(err, sql.ErrNoRows) {
		return SIPExtension{}, ErrNotFound
	}
	if err != nil {
		return SIPExtension{}, err
	}
	e.Enabled = en != 0
	e.SMSSendEnabled = smsSend != 0
	e.SMSReceiveEnabled = smsRecv != 0
	e.CreatedAt = time.UnixMilli(cMs).UTC()
	e.UpdatedAt = time.UnixMilli(uMs).UTC()
	return e, nil
}

const sipExtSelectCols = `id, username, password, bind_type, reader_id, card_iccid, priority, enabled, sms_send_enabled, sms_receive_enabled, sms_grant_epoch, sms_receive_since_ms, sms_receive_exclude_ids, legacy_line_id, created_at, updated_at`

func (s *V2Store) GetSIPExtension(id string) (SIPExtension, error) {
	row := s.db.QueryRow(`SELECT `+sipExtSelectCols+` FROM sip_extensions WHERE id=?`, strings.TrimSpace(id))
	return scanSIPExtension(row)
}

func (s *V2Store) GetSIPExtensionByUsername(username string) (SIPExtension, error) {
	row := s.db.QueryRow(`SELECT `+sipExtSelectCols+` FROM sip_extensions WHERE username=?`, strings.TrimSpace(username))
	return scanSIPExtension(row)
}

func (s *V2Store) ListSIPExtensions() ([]SIPExtension, error) {
	rows, err := s.db.Query(`SELECT ` + sipExtSelectCols + ` FROM sip_extensions ORDER BY bind_type ASC, priority ASC, username ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SIPExtension, 0)
	for rows.Next() {
		e, err := scanSIPExtension(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *V2Store) ListSIPExtensionsForCard(cardICCID string) ([]SIPExtension, error) {
	rows, err := s.db.Query(`SELECT `+sipExtSelectCols+` FROM sip_extensions WHERE bind_type='card' AND card_iccid=? ORDER BY priority ASC, id ASC`, strings.TrimSpace(cardICCID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SIPExtension, 0)
	for rows.Next() {
		e, err := scanSIPExtension(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *V2Store) GetReaderDefaultSIPExtension(readerID string) (SIPExtension, error) {
	row := s.db.QueryRow(`SELECT `+sipExtSelectCols+` FROM sip_extensions WHERE bind_type='reader' AND reader_id=?`, strings.TrimSpace(readerID))
	return scanSIPExtension(row)
}

func (s *V2Store) DeleteSIPExtension(id string) error {
	id = strings.TrimSpace(id)
	nowMs := time.Now().UTC().UnixMilli()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(`DELETE FROM sip_extensions WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(`UPDATE sip_sms_deliveries SET state='revoked', last_error='extension_deleted', updated_at=? WHERE extension_id=? AND state='pending'`, nowMs, id); err != nil {
		return err
	}
	return tx.Commit()
}

func generateSIPSecret() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (s *V2Store) EnsureReaderDefaultSIPExtension(readerID string) (SIPExtension, error) {
	readerID = strings.TrimSpace(readerID)
	if readerID == "" {
		return SIPExtension{}, ErrInvalidTarget
	}
	if existing, err := s.GetReaderDefaultSIPExtension(readerID); err == nil {
		return existing, nil
	} else if !errors.Is(err, ErrNotFound) {
		return SIPExtension{}, err
	}
	now := time.Now().UTC()
	tx, err := s.db.Begin()
	if err != nil {
		return SIPExtension{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var one int
	if err := tx.QueryRow(`SELECT 1 FROM readers WHERE id=?`, readerID).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SIPExtension{}, ErrNotFound
		}
		return SIPExtension{}, err
	}
	if existing, gErr := scanSIPExtension(tx.QueryRow(`SELECT `+sipExtSelectCols+` FROM sip_extensions WHERE bind_type='reader' AND reader_id=?`, readerID)); gErr == nil {
		return existing, nil
	}
	rows, err := tx.Query(`SELECT username FROM sip_extensions`)
	if err != nil {
		return SIPExtension{}, err
	}
	used := make(map[string]bool)
	for rows.Next() {
		var u string
		if rows.Scan(&u) == nil {
			used[u] = true
		}
	}
	_ = rows.Close()
	username := ""
	for n := 1001; n <= 9999; n++ {
		cand := strconv.Itoa(n)
		if !used[cand] {
			username = cand
			break
		}
	}
	if username == "" {
		username = "ext" + uuid.NewString()[:6]
	}
	ext := SIPExtension{
		ID:        "ext-" + uuid.NewString()[:8],
		Username:  username,
		Password:  generateSIPSecret(),
		BindType:  "reader",
		ReaderID:  readerID,
		Priority:  100,
		Enabled:   true,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if _, err := tx.Exec(`INSERT INTO sip_extensions
		(id, username, password, bind_type, reader_id, card_iccid, priority, enabled, legacy_line_id, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		ext.ID, ext.Username, ext.Password, ext.BindType, ext.ReaderID, "", ext.Priority, 1, "", now.UnixMilli(), now.UnixMilli(),
	); err != nil {
		return SIPExtension{}, err
	}
	if err := tx.Commit(); err != nil {
		return SIPExtension{}, err
	}
	return ext, nil
}

type V2Message struct {
	ID           string    `json:"id"`
	CardICCID    string    `json:"card_iccid"`
	ReaderID     string    `json:"reader_id,omitempty"`
	LegacyLineID string    `json:"legacy_line_id,omitempty"`
	Direction    string    `json:"direction"`
	Peer         string    `json:"peer"`
	Body         string    `json:"body"`
	Status       string    `json:"status"`
	DedupKey     string    `json:"dedup_key,omitempty"`
	Read         bool      `json:"read"`
	Incomplete   bool      `json:"incomplete,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	PersistedAt  time.Time `json:"persisted_at"`
}

func scanV2Message(sc interface{ Scan(...any) error }) (V2Message, error) {
	return scanV2MessageFields(sc, nil)
}

func scanV2MessageFields(sc interface{ Scan(...any) error }, rowID *int64) (V2Message, error) {
	var m V2Message
	var rd, inc int
	var cMs, pMs int64
	fields := []any{&m.ID, &m.CardICCID, &m.ReaderID, &m.LegacyLineID, &m.Direction, &m.Peer, &m.Body, &m.Status, &m.DedupKey, &rd, &inc, &cMs, &pMs}
	if rowID != nil {
		fields = append(fields, rowID)
	}
	if err := sc.Scan(fields...); err != nil {
		return V2Message{}, err
	}
	m.Read = rd != 0
	m.Incomplete = inc != 0
	m.CreatedAt = time.UnixMilli(cMs).UTC()
	if pMs > 0 {
		m.PersistedAt = time.UnixMilli(pMs).UTC()
	}
	return m, nil
}

func (s *V2Store) SaveMessage(m V2Message) (V2Message, bool, error) {
	m.CardICCID = strings.TrimSpace(m.CardICCID)
	if m.CardICCID == "" {
		return V2Message{}, false, errors.New("store: card_iccid is required")
	}
	if m.ID == "" {
		m.ID = "msg-" + uuid.NewString()
	}
	now := time.Now().UTC()
	if m.CreatedAt.IsZero() {
		m.CreatedAt = now
	}
	if m.PersistedAt.IsZero() {
		m.PersistedAt = now
	}
	var dedup any
	if dk := strings.TrimSpace(m.DedupKey); dk != "" {
		dedup = dk
	}
	res, err := s.db.Exec(`INSERT INTO messages
		(id, card_iccid, reader_id, legacy_line_id, direction, peer, body, status, dedup_key, read, incomplete, created_at, persisted_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(dedup_key) DO NOTHING`,
		m.ID, m.CardICCID, m.ReaderID, m.LegacyLineID, m.Direction, m.Peer, m.Body, m.Status,
		dedup, boolInt(m.Read), boolInt(m.Incomplete), m.CreatedAt.UnixMilli(), m.PersistedAt.UnixMilli(),
	)
	if err != nil {
		return V2Message{}, false, err
	}
	n, _ := res.RowsAffected()
	if n == 0 && dedup != nil {
		existing, gErr := scanV2Message(s.db.QueryRow(`SELECT id, card_iccid, reader_id, legacy_line_id, direction, peer, body, status, COALESCE(dedup_key,''), read, incomplete, created_at, persisted_at FROM messages WHERE dedup_key=?`, dedup))
		if gErr == nil {
			return existing, false, nil
		}
		return m, false, nil
	}
	return m, true, nil
}

func (s *V2Store) ListMessages(cardICCID string, limit int) ([]V2Message, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	var rows *sql.Rows
	var err error
	if card := strings.TrimSpace(cardICCID); card != "" {
		rows, err = s.db.Query(`SELECT id, card_iccid, reader_id, legacy_line_id, direction, peer, body, status, COALESCE(dedup_key,''), read, incomplete, created_at, persisted_at
			FROM messages WHERE card_iccid=? ORDER BY created_at DESC, id DESC LIMIT ?`, card, limit)
	} else {
		rows, err = s.db.Query(`SELECT id, card_iccid, reader_id, legacy_line_id, direction, peer, body, status, COALESCE(dedup_key,''), read, incomplete, created_at, persisted_at
			FROM messages ORDER BY created_at DESC, id DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]V2Message, 0)
	for rows.Next() {
		m, err := scanV2Message(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *V2Store) GetMessageByDedupKey(dedupKey string) (V2Message, error) {
	dk := strings.TrimSpace(dedupKey)
	if dk == "" {
		return V2Message{}, ErrNotFound
	}
	m, err := scanV2Message(s.db.QueryRow(`SELECT id, card_iccid, reader_id, legacy_line_id, direction, peer, body, status, COALESCE(dedup_key,''), read, incomplete, created_at, persisted_at
		FROM messages WHERE dedup_key=?`, dk))
	if errors.Is(err, sql.ErrNoRows) {
		return V2Message{}, ErrNotFound
	}
	return m, err
}

func (s *V2Store) ListMessagesFiltered(cardICCID, scope string, limit int) ([]V2Message, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	const cols = `id, card_iccid, reader_id, legacy_line_id, direction, peer, body, status, COALESCE(dedup_key,''), read, incomplete, created_at, persisted_at`
	var (
		rows *sql.Rows
		err  error
	)
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "unassigned":
		rows, err = s.db.Query(`SELECT `+cols+` FROM messages WHERE card_iccid GLOB 'unassigned:*' ORDER BY created_at DESC, id DESC LIMIT ?`, limit)
	default:
		if card := strings.TrimSpace(cardICCID); card != "" {
			if strings.HasPrefix(card, "unassigned:") {
				return []V2Message{}, nil
			}
			rows, err = s.db.Query(`SELECT `+cols+` FROM messages WHERE card_iccid=? ORDER BY created_at DESC, id DESC LIMIT ?`, card, limit)
		} else {
			rows, err = s.db.Query(`SELECT `+cols+` FROM messages WHERE card_iccid NOT GLOB 'unassigned:*' ORDER BY created_at DESC, id DESC LIMIT ?`, limit)
		}
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]V2Message, 0)
	for rows.Next() {
		m, err := scanV2Message(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// InboundRow.Position is a process-local SQLite rowid scan position for
// Stage 3B append-only simulation history ONLY. Do NOT persist rowids as
// Stage 3C cross-restart delivery receipts (3C requires a dedicated table).
type InboundRow struct {
	V2Message
	Position int64
}

// ListInboundRowsAfter reads persisted, complete, assigned inbound SMS in
// append-only rowid order so same-millisecond inserts and multi-page retries
// never skip messages.
func (s *V2Store) ListInboundRowsAfter(position int64, limit int) ([]InboundRow, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id, card_iccid, reader_id, legacy_line_id, direction, peer, body, status,
		COALESCE(dedup_key,''), read, incomplete, created_at, persisted_at, rowid
		FROM messages
		WHERE rowid > ?
		  AND direction = 'in'
		  AND incomplete = 0
		  AND card_iccid <> ''
		  AND card_iccid NOT GLOB 'unassigned:*'
		ORDER BY rowid ASC LIMIT ?`, position, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]InboundRow, 0, limit)
	for rows.Next() {
		var pos int64
		m, err := scanV2MessageFields(rows, &pos)
		if err != nil {
			return nil, err
		}
		out = append(out, InboundRow{V2Message: m, Position: pos})
	}
	return out, rows.Err()
}

// MarkAssignedInboundRead marks unread inbound SMS belonging to assigned cards
// as read while leaving unassigned:* read-only history untouched.
func (s *V2Store) MarkAssignedInboundRead() error {
	_, err := s.db.Exec(`UPDATE messages SET read=1 WHERE read=0 AND direction='in' AND card_iccid<>'' AND card_iccid NOT GLOB 'unassigned:*'`)
	return err
}

func (s *V2Store) MarkMessagesRead(cardICCID string) error {
	if card := strings.TrimSpace(cardICCID); card != "" {
		if strings.HasPrefix(strings.ToLower(card), "unassigned:") {
			return ErrInvalidTarget
		}
		_, err := s.db.Exec(`UPDATE messages SET read=1 WHERE card_iccid=? AND direction='in' AND read=0`, card)
		return err
	}
	_, err := s.db.Exec(`UPDATE messages SET read=1 WHERE read=0`)
	return err
}

func (s *V2Store) CountUnreadMessages() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM messages WHERE direction='in' AND read=0`).Scan(&n)
	return n, err
}

// CountUnassignedHistory counts the whole history without loading message bodies.
func (s *V2Store) CountUnassignedHistory() (messages, calls int, err error) {
	err = s.db.QueryRow(`SELECT
  (SELECT COUNT(*) FROM messages WHERE card_iccid GLOB 'unassigned:*'),
  (SELECT COUNT(*) FROM calls WHERE card_iccid GLOB 'unassigned:*')`).Scan(&messages, &calls)
	return
}

type V2CallRecord struct {
	ID           string     `json:"id"`
	CardICCID    string     `json:"card_iccid"`
	ReaderID     string     `json:"reader_id,omitempty"`
	LegacyLineID string     `json:"legacy_line_id,omitempty"`
	CallID       string     `json:"call_id"`
	Direction    string     `json:"direction"`
	Peer         string     `json:"peer"`
	State        string     `json:"state"`
	Codec        string     `json:"codec"`
	Reason       string     `json:"reason"`
	StartedAt    time.Time  `json:"started_at"`
	AnsweredAt   *time.Time `json:"answered_at,omitempty"`
	EndedAt      *time.Time `json:"ended_at,omitempty"`
	DurationSec  int        `json:"duration_sec"`
}

func (s *V2Store) UpsertCall(c V2CallRecord) (V2CallRecord, error) {
	c.CardICCID = strings.TrimSpace(c.CardICCID)
	if c.CardICCID == "" {
		return V2CallRecord{}, errors.New("store: card_iccid is required")
	}
	if c.ID == "" {
		c.ID = "call-" + uuid.NewString()[:8]
	}
	if c.StartedAt.IsZero() {
		c.StartedAt = time.Now().UTC()
	}
	var ansMs, endMs any
	if c.AnsweredAt != nil {
		ansMs = c.AnsweredAt.UnixMilli()
	}
	if c.EndedAt != nil {
		endMs = c.EndedAt.UnixMilli()
		if c.AnsweredAt != nil && c.DurationSec == 0 {
			if dur := int(c.EndedAt.Sub(*c.AnsweredAt).Seconds()); dur > 0 {
				c.DurationSec = dur
			}
		}
	}
	_, err := s.db.Exec(`INSERT INTO calls
		(id, card_iccid, reader_id, legacy_line_id, call_id, direction, peer, state, codec, reason, started_at, answered_at, ended_at, duration_sec)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(card_iccid, call_id) DO UPDATE SET
			reader_id=CASE WHEN excluded.reader_id!='' THEN excluded.reader_id ELSE calls.reader_id END,
			peer=CASE WHEN excluded.peer!='' THEN excluded.peer ELSE calls.peer END,
			state=excluded.state,
			codec=CASE WHEN excluded.codec!='' THEN excluded.codec ELSE calls.codec END,
			reason=CASE WHEN excluded.reason!='' THEN excluded.reason ELSE calls.reason END,
			answered_at=COALESCE(calls.answered_at, excluded.answered_at),
			ended_at=COALESCE(calls.ended_at, excluded.ended_at),
			duration_sec=CASE
				WHEN excluded.duration_sec>0 THEN excluded.duration_sec
				WHEN COALESCE(calls.answered_at, excluded.answered_at) IS NOT NULL
				 AND COALESCE(calls.ended_at, excluded.ended_at) IS NOT NULL
				 AND COALESCE(calls.ended_at, excluded.ended_at) > COALESCE(calls.answered_at, excluded.answered_at)
				THEN CAST((COALESCE(calls.ended_at, excluded.ended_at) - COALESCE(calls.answered_at, excluded.answered_at)) / 1000 AS INTEGER)
				ELSE calls.duration_sec
			END`,
		c.ID, c.CardICCID, c.ReaderID, c.LegacyLineID, c.CallID, c.Direction, c.Peer, c.State, c.Codec, c.Reason,
		c.StartedAt.UnixMilli(), ansMs, endMs, c.DurationSec,
	)
	return c, err
}

func (s *V2Store) ListCallsFiltered(cardICCID, scope string, limit int) ([]V2CallRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	const cols = `id, card_iccid, reader_id, legacy_line_id, call_id, direction, peer, state, codec, reason, started_at, answered_at, ended_at, duration_sec`
	var (
		rows *sql.Rows
		err  error
	)
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "unassigned":
		rows, err = s.db.Query(`SELECT `+cols+` FROM calls WHERE card_iccid GLOB 'unassigned:*' ORDER BY started_at DESC, id DESC LIMIT ?`, limit)
	default:
		if card := strings.TrimSpace(cardICCID); card != "" {
			if strings.HasPrefix(card, "unassigned:") {
				return []V2CallRecord{}, nil
			}
			rows, err = s.db.Query(`SELECT `+cols+` FROM calls WHERE card_iccid=? ORDER BY started_at DESC, id DESC LIMIT ?`, card, limit)
		} else {
			rows, err = s.db.Query(`SELECT `+cols+` FROM calls WHERE card_iccid NOT GLOB 'unassigned:*' ORDER BY started_at DESC, id DESC LIMIT ?`, limit)
		}
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]V2CallRecord, 0)
	for rows.Next() {
		var c V2CallRecord
		var startMs int64
		var ansMs, endMs sql.NullInt64
		if err := rows.Scan(&c.ID, &c.CardICCID, &c.ReaderID, &c.LegacyLineID, &c.CallID, &c.Direction, &c.Peer, &c.State, &c.Codec, &c.Reason, &startMs, &ansMs, &endMs, &c.DurationSec); err != nil {
			return nil, err
		}
		c.StartedAt = time.UnixMilli(startMs).UTC()
		if ansMs.Valid {
			t := time.UnixMilli(ansMs.Int64).UTC()
			c.AnsweredAt = &t
		}
		if endMs.Valid {
			t := time.UnixMilli(endMs.Int64).UTC()
			c.EndedAt = &t
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *V2Store) ListCalls(cardICCID string, limit int) ([]V2CallRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var rows *sql.Rows
	var err error
	if card := strings.TrimSpace(cardICCID); card != "" {
		rows, err = s.db.Query(`SELECT id, card_iccid, reader_id, legacy_line_id, call_id, direction, peer, state, codec, reason, started_at, answered_at, ended_at, duration_sec
			FROM calls WHERE card_iccid=? ORDER BY started_at DESC LIMIT ?`, card, limit)
	} else {
		rows, err = s.db.Query(`SELECT id, card_iccid, reader_id, legacy_line_id, call_id, direction, peer, state, codec, reason, started_at, answered_at, ended_at, duration_sec
			FROM calls ORDER BY started_at DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]V2CallRecord, 0)
	for rows.Next() {
		var c V2CallRecord
		var startMs int64
		var ansMs, endMs sql.NullInt64
		if err := rows.Scan(&c.ID, &c.CardICCID, &c.ReaderID, &c.LegacyLineID, &c.CallID, &c.Direction, &c.Peer, &c.State, &c.Codec, &c.Reason, &startMs, &ansMs, &endMs, &c.DurationSec); err != nil {
			return nil, err
		}
		c.StartedAt = time.UnixMilli(startMs).UTC()
		if ansMs.Valid {
			t := time.UnixMilli(ansMs.Int64).UTC()
			c.AnsweredAt = &t
		}
		if endMs.Valid {
			t := time.UnixMilli(endMs.Int64).UTC()
			c.EndedAt = &t
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *V2Store) ListMigrationConflicts(iccid string) ([]MigrationConflict, error) {
	var rows *sql.Rows
	var err error
	if c := strings.TrimSpace(iccid); c != "" {
		rows, err = s.db.Query(`SELECT id, iccid, legacy_line_id, conflict_fields, snapshot_json, resolved, created_at FROM migration_conflicts WHERE iccid=? ORDER BY id ASC`, c)
	} else {
		rows, err = s.db.Query(`SELECT id, iccid, legacy_line_id, conflict_fields, snapshot_json, resolved, created_at FROM migration_conflicts ORDER BY id ASC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MigrationConflict, 0)
	for rows.Next() {
		var mc MigrationConflict
		var res int
		var ms int64
		if err := rows.Scan(&mc.ID, &mc.ICCID, &mc.LegacyLineID, &mc.ConflictFields, &mc.SnapshotJSON, &res, &ms); err != nil {
			return nil, err
		}
		mc.Resolved = res != 0
		mc.CreatedAt = time.UnixMilli(ms).UTC()
		out = append(out, mc)
	}
	return out, rows.Err()
}

func (s *V2Store) ResolveMigrationConflict(iccid string, expectedPolicyVersion int64, patch SimCardPolicyPatch) (SimCard, error) {
	iccid = strings.TrimSpace(iccid)
	if iccid == "" {
		return SimCard{}, errors.New("store: card iccid is required")
	}
	falseVal := false
	patch.NeedsReview = &falseVal
	tx, err := s.db.Begin()
	if err != nil {
		return SimCard{}, err
	}
	defer func() { _ = tx.Rollback() }()
	cur, err := scanSimCard(tx.QueryRow(`SELECT iccid, name, eid, imsi, mcc, mnc, msisdn, smsc, spn, gid1, gid2, pin, imei, user_agent, epdg_override, apn_override, epdg_skip_cert_verify, carrier_overrides_yaml, proxy_mode, proxy_id, auto_start, policy_version, needs_review, fallback_to_reader_ext, archived_unassigned, last_reader_id, last_seen_at, created_at, updated_at FROM sim_cards WHERE iccid=?`, iccid))
	if err != nil {
		return SimCard{}, err
	}
	if cur.PolicyVersion != expectedPolicyVersion {
		return cur, fmt.Errorf("%w: expected %d, current %d", ErrVersionConflict, expectedPolicyVersion, cur.PolicyVersion)
	}
	nextAutoStart := cur.AutoStart
	if patch.AutoStart != nil {
		nextAutoStart = *patch.AutoStart
	}
	if nextAutoStart && (cur.ArchivedUnassigned || strings.HasPrefix(iccid, "unassigned:")) {
		return cur, ErrInvalidTarget
	}
	sets := []string{"policy_version=policy_version+1", "needs_review=0", "updated_at=?"}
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
	if patch.FallbackToReaderExt != nil {
		sets = append(sets, "fallback_to_reader_ext=?")
		args = append(args, boolInt(*patch.FallbackToReaderExt))
	}
	args = append(args, iccid, expectedPolicyVersion)
	res, err := tx.Exec(`UPDATE sim_cards SET `+strings.Join(sets, ", ")+` WHERE iccid=? AND policy_version=?`, args...)
	if err != nil {
		return cur, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return cur, ErrVersionConflict
	}
	if _, err := tx.Exec(`UPDATE migration_conflicts SET resolved=1 WHERE iccid=?`, iccid); err != nil {
		return cur, err
	}
	if err := tx.Commit(); err != nil {
		return cur, err
	}
	return s.GetSimCard(iccid)
}

// Shared proxy, country_exits, and settings methods (mirrors *Store).

func (s *V2Store) CreateProxy(p Proxy) (Proxy, error) {
	now := time.Now().UTC()
	if p.ID == "" {
		p.ID = "px-" + uuid.NewString()[:8]
	}
	if p.Name == "" {
		p.Name = p.ServerDisplay
		if p.Name == "" {
			p.Name = p.ID
		}
	}
	p.Country = strings.ToLower(strings.TrimSpace(p.Country))
	p.CreatedAt = now
	p.UpdatedAt = now
	_, err := s.db.Exec(`INSERT INTO proxies (
		id, name, protocol, raw_uri, server_display, outbound_json, country,
		local_port, enabled, last_latency_ms, last_exit_ip, last_error, last_checked_at, created_at, updated_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.Name, p.Protocol, p.RawURI, p.ServerDisplay, p.OutboundJSON, p.Country,
		p.LocalPort, boolInt(p.Enabled), 0, "", "", nil, now.UnixMilli(), now.UnixMilli(),
	)
	if err != nil {
		return Proxy{}, err
	}
	return p, nil
}

func (s *V2Store) ListProxies() ([]Proxy, error) {
	rows, err := s.db.Query(`SELECT ` + proxySelectCols + ` FROM proxies ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Proxy, 0)
	for rows.Next() {
		p, err := scanProxy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *V2Store) GetProxy(id string) (Proxy, error) {
	row := s.db.QueryRow(`SELECT `+proxySelectCols+` FROM proxies WHERE id=?`, id)
	p, err := scanProxy(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Proxy{}, ErrNotFound
	}
	return p, err
}

func (s *V2Store) UpdateProxy(p Proxy) (Proxy, error) {
	existing, err := s.GetProxy(p.ID)
	if err != nil {
		return Proxy{}, err
	}
	now := time.Now().UTC()
	p.Country = strings.ToLower(strings.TrimSpace(p.Country))
	if p.Name == "" {
		p.Name = existing.Name
	}
	if p.OutboundJSON == "" {
		p.OutboundJSON = existing.OutboundJSON
		p.Protocol = existing.Protocol
		p.RawURI = existing.RawURI
		p.ServerDisplay = existing.ServerDisplay
	}
	p.CreatedAt = existing.CreatedAt
	p.UpdatedAt = now
	_, err = s.db.Exec(`UPDATE proxies SET
		name=?, protocol=?, raw_uri=?, server_display=?, outbound_json=?, country=?,
		local_port=?, enabled=?, updated_at=? WHERE id=?`,
		p.Name, p.Protocol, p.RawURI, p.ServerDisplay, p.OutboundJSON, p.Country,
		p.LocalPort, boolInt(p.Enabled), now.UnixMilli(), p.ID,
	)
	if err != nil {
		return Proxy{}, err
	}
	return s.GetProxy(p.ID)
}

func (s *V2Store) UpdateProxyPort(id string, port int) error {
	_, err := s.db.Exec(`UPDATE proxies SET local_port=?, updated_at=? WHERE id=?`, port, time.Now().UTC().UnixMilli(), id)
	return err
}

func (s *V2Store) UpdateProxyHealth(id string, latencyMs int, exitIP, lastErr string) error {
	now := time.Now().UTC().UnixMilli()
	_, err := s.db.Exec(`UPDATE proxies SET last_latency_ms=?, last_exit_ip=?, last_error=?, last_checked_at=?, updated_at=? WHERE id=?`,
		latencyMs, exitIP, lastErr, now, now, id)
	return err
}

func (s *V2Store) DeleteProxy(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// Keep proxy_mode='proxy' so pinned cards enter waiting_proxy under Strategy A
	// instead of silently switching to another country exit or direct egress.
	if _, err := tx.Exec(`UPDATE sim_cards SET proxy_id='' WHERE proxy_id=? AND proxy_mode='proxy'`, id); err != nil {
		return err
	}
	res, err := tx.Exec(`DELETE FROM proxies WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

func (s *V2Store) ListCountryExits() ([]CountryExit, error) {
	rows, err := s.db.Query(`SELECT country_code, proxy_id, updated_at FROM country_exits ORDER BY country_code ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CountryExit, 0)
	for rows.Next() {
		var ce CountryExit
		var ms int64
		if err := rows.Scan(&ce.CountryCode, &ce.ProxyID, &ms); err != nil {
			return nil, err
		}
		ce.UpdatedAt = time.UnixMilli(ms).UTC()
		out = append(out, ce)
	}
	return out, rows.Err()
}

func (s *V2Store) SetCountryExits(mapping map[string]string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM country_exits`); err != nil {
		return err
	}
	now := time.Now().UTC().UnixMilli()
	for code, proxyID := range mapping {
		c := strings.ToLower(strings.TrimSpace(code))
		p := strings.TrimSpace(proxyID)
		if c == "" || p == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO country_exits (country_code, proxy_id, updated_at) VALUES (?,?,?)`, c, p, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// CheckV2Purpose treats unmarked V2 files as ordinary stores. Never infer
// purpose from file names, sample ICCIDs or the allow-init flag.
func CheckV2Purpose(ctx context.Context, path string, simulation bool) error {
	db, err := openReadOnlySQLite(ctx, path)
	if err != nil {
		return err
	}
	defer db.Close()
	var purpose string
	err = db.QueryRowContext(ctx, `SELECT value FROM schema_meta WHERE key='runtime_purpose'`).Scan(&purpose)
	if errors.Is(err, sql.ErrNoRows) {
		if simulation {
			return errors.New("store: simulation requires a new or marked demo database")
		}
		return nil
	}
	if err != nil {
		return err
	}
	if purpose != "simulation" || !simulation {
		return errors.New("store: incompatible V2 database purpose")
	}
	return nil
}

// MarkSimulationOnly is called once on a newly initialized demo file,
// before any simulated data is written.
func (s *V2Store) MarkSimulationOnly() error {
	_, err := s.db.Exec(`INSERT INTO schema_meta(key,value,updated_at) VALUES ('runtime_purpose','simulation',?)`, time.Now().UTC().UnixMilli())
	return err
}

func (s *V2Store) GetSetting(key string) (string, error) {
	var val string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return val, err
}

func (s *V2Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings (key, value, updated_at) VALUES (?,?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		key, value, time.Now().UTC().UnixMilli(),
	)
	return err
}

func (s *V2Store) AllSettings() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT key, value FROM settings ORDER BY key ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}
