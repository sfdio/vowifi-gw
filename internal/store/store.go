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
	"strings"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("store: not found")

type Store struct {
	db *sql.DB
}

type Line struct {
	ID                   string    `json:"id"`
	Name                 string    `json:"name"`
	Enabled              bool      `json:"enabled"`
	ReaderPort           string    `json:"reader_port"`
	ReaderName           string    `json:"reader_name"`
	ICCID                string    `json:"iccid"`
	IMSI                 string    `json:"imsi"`
	MCC                  string    `json:"mcc"`
	MNC                  string    `json:"mnc"`
	MSISDN               string    `json:"msisdn"`
	SMSC                 string    `json:"smsc"`
	IMEI                 string    `json:"imei"`
	UserAgent            string    `json:"user_agent"`
	EPDGSkipCertVerify   bool      `json:"epdg_skip_cert_verify"`
	PIN                  string    `json:"pin,omitempty"`
	HasPIN               bool      `json:"has_pin"`
	EPDGOverride         string    `json:"epdg_override"`
	APNOverride          string    `json:"apn_override"`
	CarrierOverridesYAML string    `json:"carrier_overrides_yaml"`
	ProxyMode            string    `json:"proxy_mode"` // auto | proxy | direct
	ProxyID              string    `json:"proxy_id"`
	SIPUsername          string    `json:"sip_username"`
	SIPPassword          string    `json:"sip_password,omitempty"`
	HasSIPPassword       bool      `json:"has_sip_password"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

type Proxy struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Protocol      string     `json:"protocol"`
	RawURI        string     `json:"raw_uri,omitempty"`
	ServerDisplay string     `json:"server_display"`
	OutboundJSON  string     `json:"outbound_json,omitempty"`
	Country       string     `json:"country"`
	LocalPort     int        `json:"local_port"`
	Enabled       bool       `json:"enabled"`
	LastLatencyMs int        `json:"last_latency_ms"`
	LastExitIP    string     `json:"last_exit_ip"`
	LastError     string     `json:"last_error"`
	LastCheckedAt *time.Time `json:"last_checked_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

type CountryExit struct {
	CountryCode string    `json:"country_code"`
	ProxyID     string    `json:"proxy_id"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type Message struct {
	ID         string    `json:"id"`
	LineID     string    `json:"line_id"`
	Direction  string    `json:"direction"` // in | out
	Peer       string    `json:"peer"`
	Body       string    `json:"body"`
	Status     string    `json:"status"` // received | sent | failed
	DedupKey   string    `json:"dedup_key,omitempty"`
	Read       bool      `json:"read"`
	Incomplete bool      `json:"incomplete,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

type CallRecord struct {
	ID          string     `json:"id"`
	LineID      string     `json:"line_id"`
	CallID      string     `json:"call_id"`
	Direction   string     `json:"direction"` // in | out
	Peer        string     `json:"peer"`
	State       string     `json:"state"`
	Codec       string     `json:"codec"`
	Reason      string     `json:"reason"`
	StartedAt   time.Time  `json:"started_at"`
	AnsweredAt  *time.Time `json:"answered_at,omitempty"`
	EndedAt     *time.Time `json:"ended_at,omitempty"`
	DurationSec int        `json:"duration_sec"`
}

func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("store: database path is empty")
	}
	if path != ":memory:" {
		if _, statErr := os.Stat(path); statErr == nil {
			insp, iErr := InspectDatabaseReadOnly(context.Background(), path)
			if iErr != nil {
				return nil, fmt.Errorf("store: inspect %s: %w", path, iErr)
			}
			switch insp.Kind {
			case DBKindEmpty, DBKindV1Early, DBKindV1Full:
				// Allowed schema kinds for v1 Store.
			case DBKindLegacyVowifid, DBKindMixedLegacy:
				return nil, fmt.Errorf("%w: refused to open %s (%s)", ErrLegacyVowifidDB, path, insp.Message)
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
		return nil, fmt.Errorf("store: open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if path == ":memory:" {
		if _, err := db.Exec(`PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;`); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) migrate() error {
	stmts := []string{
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
		`CREATE TABLE IF NOT EXISTS lines (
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
			user_agent TEXT NOT NULL DEFAULT '',
			epdg_skip_cert_verify INTEGER NOT NULL DEFAULT 0,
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
		)`,
		`CREATE TABLE IF NOT EXISTS messages (
			id TEXT PRIMARY KEY,
			line_id TEXT NOT NULL REFERENCES lines(id) ON DELETE CASCADE,
			direction TEXT NOT NULL,
			peer TEXT NOT NULL,
			body TEXT NOT NULL,
			status TEXT NOT NULL,
			dedup_key TEXT UNIQUE,
			read INTEGER NOT NULL DEFAULT 0,
			incomplete INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_messages_line_created ON messages(line_id, created_at DESC)`,
		`CREATE TABLE IF NOT EXISTS sms_parts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			line_id TEXT NOT NULL REFERENCES lines(id) ON DELETE CASCADE,
			sim TEXT NOT NULL,
			message_id TEXT NOT NULL,
			sender TEXT NOT NULL,
			sender_key TEXT NOT NULL DEFAULT '',
			ref_bits INTEGER NOT NULL DEFAULT 0,
			ref INTEGER NOT NULL,
			total INTEGER NOT NULL,
			seq INTEGER NOT NULL,
			content TEXT NOT NULL,
			alphabet TEXT NOT NULL DEFAULT '',
			payload BLOB,
			lang_lock INTEGER NOT NULL DEFAULT -1,
			lang_shift INTEGER NOT NULL DEFAULT -1,
			ambiguous INTEGER NOT NULL DEFAULT 0,
			at TEXT NOT NULL DEFAULT '',
			received_at INTEGER NOT NULL,
			assembled_id TEXT NOT NULL DEFAULT '',
			UNIQUE(line_id, sim, message_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_sms_parts_received ON sms_parts(received_at)`,
		`CREATE INDEX IF NOT EXISTS idx_sms_parts_assembled ON sms_parts(line_id, sim, assembled_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sms_parts_segment ON sms_parts(line_id, sim, sender_key, ref_bits, ref, total, seq)`,
		`CREATE TABLE IF NOT EXISTS calls (
			id TEXT PRIMARY KEY,
			line_id TEXT NOT NULL REFERENCES lines(id) ON DELETE CASCADE,
			call_id TEXT NOT NULL,
			direction TEXT NOT NULL,
			peer TEXT NOT NULL,
			state TEXT NOT NULL,
			codec TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT '',
			started_at INTEGER NOT NULL,
			answered_at INTEGER,
			ended_at INTEGER,
			duration_sec INTEGER NOT NULL DEFAULT 0,
			UNIQUE(line_id, call_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_calls_line_started ON calls(line_id, started_at DESC)`,
		`CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("store: migrate: %w", err)
		}
	}
	if err := s.ensureColumn("lines", "user_agent", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := s.ensureColumn("lines", "epdg_skip_cert_verify", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := s.ensureColumn("messages", "incomplete", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	return nil
}

func (s *Store) ensureColumn(table, column, definition string) error {
	rows, err := s.db.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return fmt.Errorf("store: table_info %s: %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return fmt.Errorf("store: scan table_info %s: %w", table, err)
		}
		if strings.EqualFold(name, column) {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if _, err := s.db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, definition)); err != nil {
		return fmt.Errorf("store: add column %s.%s: %w", table, column, err)
	}
	return nil
}

func randomToken(bytesLen int) string {
	b := make([]byte, bytesLen)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func normalizeProxyMode(m string) string {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "proxy", "direct", "auto":
		return strings.ToLower(strings.TrimSpace(m))
	default:
		return "auto"
	}
}

func (s *Store) CreateLine(l Line) (Line, error) {
	now := time.Now().UTC()
	if l.ID == "" {
		l.ID = "line-" + uuid.NewString()[:8]
	}
	if l.Name == "" {
		l.Name = l.ID
	}
	l.ProxyMode = normalizeProxyMode(l.ProxyMode)
	if l.SIPUsername == "" {
		l.SIPUsername = "sim_" + randomToken(3)
	}
	if l.SIPPassword == "" {
		l.SIPPassword = randomToken(10)
	}
	l.CreatedAt = now
	l.UpdatedAt = now
	_, err := s.db.Exec(`INSERT INTO lines (
		id, name, enabled, reader_port, reader_name, iccid, imsi, mcc, mnc, msisdn, smsc,
		imei, user_agent, epdg_skip_cert_verify, pin, epdg_override, apn_override, carrier_overrides_yaml,
		proxy_mode, proxy_id, sip_username, sip_password, created_at, updated_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		l.ID, l.Name, boolInt(l.Enabled), strings.TrimSpace(l.ReaderPort), strings.TrimSpace(l.ReaderName),
		strings.TrimSpace(l.ICCID), strings.TrimSpace(l.IMSI), strings.TrimSpace(l.MCC), strings.TrimSpace(l.MNC),
		strings.TrimSpace(l.MSISDN), strings.TrimSpace(l.SMSC), strings.TrimSpace(l.IMEI), strings.TrimSpace(l.UserAgent),
		boolInt(l.EPDGSkipCertVerify), l.PIN,
		strings.TrimSpace(l.EPDGOverride), strings.TrimSpace(l.APNOverride), l.CarrierOverridesYAML,
		l.ProxyMode, strings.TrimSpace(l.ProxyID), strings.TrimSpace(l.SIPUsername), l.SIPPassword,
		now.UnixMilli(), now.UnixMilli(),
	)
	if err != nil {
		return Line{}, err
	}
	l.HasPIN = l.PIN != ""
	l.HasSIPPassword = l.SIPPassword != ""
	return l, nil
}

func scanLine(row interface{ Scan(...any) error }) (Line, error) {
	var l Line
	var enabled, skipCert int
	var createdMs, updatedMs int64
	err := row.Scan(
		&l.ID, &l.Name, &enabled, &l.ReaderPort, &l.ReaderName, &l.ICCID, &l.IMSI, &l.MCC, &l.MNC,
		&l.MSISDN, &l.SMSC, &l.IMEI, &l.UserAgent, &skipCert, &l.PIN, &l.EPDGOverride, &l.APNOverride, &l.CarrierOverridesYAML,
		&l.ProxyMode, &l.ProxyID, &l.SIPUsername, &l.SIPPassword, &createdMs, &updatedMs,
	)
	if err != nil {
		return Line{}, err
	}
	l.Enabled = enabled != 0
	l.EPDGSkipCertVerify = skipCert != 0
	l.HasPIN = l.PIN != ""
	l.HasSIPPassword = l.SIPPassword != ""
	l.CreatedAt = time.UnixMilli(createdMs).UTC()
	l.UpdatedAt = time.UnixMilli(updatedMs).UTC()
	return l, nil
}

const lineSelectCols = `id, name, enabled, reader_port, reader_name, iccid, imsi, mcc, mnc, msisdn, smsc,
	imei, user_agent, epdg_skip_cert_verify, pin, epdg_override, apn_override, carrier_overrides_yaml,
	proxy_mode, proxy_id, sip_username, sip_password, created_at, updated_at`

func (s *Store) ListLines() ([]Line, error) {
	rows, err := s.db.Query(`SELECT ` + lineSelectCols + ` FROM lines ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Line, 0)
	for rows.Next() {
		l, err := scanLine(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Store) GetLine(id string) (Line, error) {
	row := s.db.QueryRow(`SELECT `+lineSelectCols+` FROM lines WHERE id = ?`, id)
	l, err := scanLine(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Line{}, ErrNotFound
	}
	return l, err
}

func (s *Store) GetLineBySIPUsername(username string) (Line, error) {
	row := s.db.QueryRow(`SELECT `+lineSelectCols+` FROM lines WHERE sip_username = ?`, strings.TrimSpace(username))
	l, err := scanLine(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Line{}, ErrNotFound
	}
	return l, err
}

func (s *Store) UpdateLine(l Line) (Line, error) {
	existing, err := s.GetLine(l.ID)
	if err != nil {
		return Line{}, err
	}
	now := time.Now().UTC()
	if l.Name == "" {
		l.Name = existing.Name
	}
	l.ProxyMode = normalizeProxyMode(l.ProxyMode)
	if l.SIPUsername == "" {
		l.SIPUsername = existing.SIPUsername
	}
	if l.SIPPassword == "" {
		l.SIPPassword = existing.SIPPassword
	}
	l.CreatedAt = existing.CreatedAt
	l.UpdatedAt = now
	_, err = s.db.Exec(`UPDATE lines SET
		name=?, enabled=?, reader_port=?, reader_name=?, iccid=?, imsi=?, mcc=?, mnc=?,
		msisdn=?, smsc=?, imei=?, user_agent=?, epdg_skip_cert_verify=?, pin=?, epdg_override=?, apn_override=?, carrier_overrides_yaml=?,
		proxy_mode=?, proxy_id=?, sip_username=?, sip_password=?, updated_at=?
		WHERE id=?`,
		l.Name, boolInt(l.Enabled), strings.TrimSpace(l.ReaderPort), strings.TrimSpace(l.ReaderName),
		strings.TrimSpace(l.ICCID), strings.TrimSpace(l.IMSI), strings.TrimSpace(l.MCC), strings.TrimSpace(l.MNC),
		strings.TrimSpace(l.MSISDN), strings.TrimSpace(l.SMSC), strings.TrimSpace(l.IMEI), strings.TrimSpace(l.UserAgent),
		boolInt(l.EPDGSkipCertVerify), l.PIN,
		strings.TrimSpace(l.EPDGOverride), strings.TrimSpace(l.APNOverride), l.CarrierOverridesYAML,
		l.ProxyMode, strings.TrimSpace(l.ProxyID), strings.TrimSpace(l.SIPUsername), l.SIPPassword,
		now.UnixMilli(), l.ID,
	)
	if err != nil {
		return Line{}, err
	}
	l.HasPIN = l.PIN != ""
	l.HasSIPPassword = l.SIPPassword != ""
	return l, nil
}

func (s *Store) SetLineEnabled(id string, enabled bool) error {
	res, err := s.db.Exec(`UPDATE lines SET enabled=?, updated_at=? WHERE id=?`, boolInt(enabled), time.Now().UTC().UnixMilli(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateLineIdentity(id, iccid, imsi, mcc, mnc, msisdn, smsc string) error {
	_, err := s.db.Exec(`UPDATE lines SET
		iccid=CASE WHEN ?!='' THEN ? ELSE iccid END,
		imsi=CASE WHEN ?!='' THEN ? ELSE imsi END,
		mcc=CASE WHEN ?!='' THEN ? ELSE mcc END,
		mnc=CASE WHEN ?!='' THEN ? ELSE mnc END,
		msisdn=CASE WHEN ?!='' THEN ? ELSE msisdn END,
		smsc=CASE WHEN ?!='' THEN ? ELSE smsc END,
		updated_at=?
		WHERE id=?`,
		iccid, iccid, imsi, imsi, mcc, mcc, mnc, mnc, msisdn, msisdn, smsc, smsc,
		time.Now().UTC().UnixMilli(), id,
	)
	return err
}

func (s *Store) DeleteLine(id string) error {
	res, err := s.db.Exec(`DELETE FROM lines WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateProxy(p Proxy) (Proxy, error) {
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

func scanProxy(row interface{ Scan(...any) error }) (Proxy, error) {
	var p Proxy
	var enabled int
	var checkedMs sql.NullInt64
	var createdMs, updatedMs int64
	err := row.Scan(
		&p.ID, &p.Name, &p.Protocol, &p.RawURI, &p.ServerDisplay, &p.OutboundJSON, &p.Country,
		&p.LocalPort, &enabled, &p.LastLatencyMs, &p.LastExitIP, &p.LastError, &checkedMs, &createdMs, &updatedMs,
	)
	if err != nil {
		return Proxy{}, err
	}
	p.Enabled = enabled != 0
	if checkedMs.Valid {
		t := time.UnixMilli(checkedMs.Int64).UTC()
		p.LastCheckedAt = &t
	}
	p.CreatedAt = time.UnixMilli(createdMs).UTC()
	p.UpdatedAt = time.UnixMilli(updatedMs).UTC()
	return p, nil
}

const proxySelectCols = `id, name, protocol, raw_uri, server_display, outbound_json, country,
	local_port, enabled, last_latency_ms, last_exit_ip, last_error, last_checked_at, created_at, updated_at`

func (s *Store) ListProxies() ([]Proxy, error) {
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

func (s *Store) GetProxy(id string) (Proxy, error) {
	row := s.db.QueryRow(`SELECT `+proxySelectCols+` FROM proxies WHERE id=?`, id)
	p, err := scanProxy(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Proxy{}, ErrNotFound
	}
	return p, err
}

func (s *Store) UpdateProxy(p Proxy) (Proxy, error) {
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

func (s *Store) UpdateProxyPort(id string, port int) error {
	_, err := s.db.Exec(`UPDATE proxies SET local_port=?, updated_at=? WHERE id=?`, port, time.Now().UTC().UnixMilli(), id)
	return err
}

func (s *Store) UpdateProxyHealth(id string, latencyMs int, exitIP, lastErr string) error {
	now := time.Now().UTC().UnixMilli()
	_, err := s.db.Exec(`UPDATE proxies SET last_latency_ms=?, last_exit_ip=?, last_error=?, last_checked_at=?, updated_at=? WHERE id=?`,
		latencyMs, exitIP, lastErr, now, now, id)
	return err
}

func (s *Store) DeleteProxy(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	_, _ = tx.Exec(`UPDATE lines SET proxy_id='', proxy_mode='auto' WHERE proxy_id=? AND proxy_mode='proxy'`, id)
	res, err := tx.Exec(`DELETE FROM proxies WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

func (s *Store) ListCountryExits() ([]CountryExit, error) {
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

func (s *Store) SetCountryExits(mapping map[string]string) error {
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

func (s *Store) SaveMessage(m Message) (Message, bool, error) {
	if m.ID == "" {
		m.ID = "msg-" + uuid.NewString()
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC()
	}
	var dedup any
	if strings.TrimSpace(m.DedupKey) != "" {
		dedup = strings.TrimSpace(m.DedupKey)
	}
	res, err := s.db.Exec(`INSERT OR IGNORE INTO messages
		(id, line_id, direction, peer, body, status, dedup_key, read, incomplete, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		m.ID, m.LineID, m.Direction, m.Peer, m.Body, m.Status, dedup, boolInt(m.Read), boolInt(m.Incomplete), m.CreatedAt.UnixMilli(),
	)
	if err != nil {
		return Message{}, false, err
	}
	n, _ := res.RowsAffected()
	if n == 0 && dedup != nil {
		row := s.db.QueryRow(`SELECT id, line_id, direction, peer, body, status, COALESCE(dedup_key,''), read, incomplete, created_at FROM messages WHERE dedup_key=?`, dedup)
		var existing Message
		var readInt, incInt int
		var ms int64
		if err := row.Scan(&existing.ID, &existing.LineID, &existing.Direction, &existing.Peer, &existing.Body, &existing.Status, &existing.DedupKey, &readInt, &incInt, &ms); err == nil {
			existing.Read = readInt != 0
			existing.Incomplete = incInt != 0
			existing.CreatedAt = time.UnixMilli(ms).UTC()
			return existing, false, nil
		}
		return m, false, nil
	}
	return m, true, nil
}

func (s *Store) ListMessages(lineID string, limit int) ([]Message, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	var rows *sql.Rows
	var err error
	if strings.TrimSpace(lineID) != "" {
		rows, err = s.db.Query(`SELECT id, line_id, direction, peer, body, status, COALESCE(dedup_key,''), read, incomplete, created_at
			FROM messages WHERE line_id=? ORDER BY created_at DESC, id DESC LIMIT ?`, lineID, limit)
	} else {
		rows, err = s.db.Query(`SELECT id, line_id, direction, peer, body, status, COALESCE(dedup_key,''), read, incomplete, created_at
			FROM messages ORDER BY created_at DESC, id DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Message, 0)
	for rows.Next() {
		var m Message
		var readInt, incInt int
		var ms int64
		if err := rows.Scan(&m.ID, &m.LineID, &m.Direction, &m.Peer, &m.Body, &m.Status, &m.DedupKey, &readInt, &incInt, &ms); err != nil {
			return nil, err
		}
		m.Read = readInt != 0
		m.Incomplete = incInt != 0
		m.CreatedAt = time.UnixMilli(ms).UTC()
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) MarkMessagesRead(lineID string) error {
	if strings.TrimSpace(lineID) != "" {
		_, err := s.db.Exec(`UPDATE messages SET read=1 WHERE line_id=? AND read=0`, lineID)
		return err
	}
	_, err := s.db.Exec(`UPDATE messages SET read=1 WHERE read=0`)
	return err
}

func (s *Store) CountUnreadMessages() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM messages WHERE direction='in' AND read=0`).Scan(&n)
	return n, err
}

func (s *Store) UpsertCall(c CallRecord) (CallRecord, error) {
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
			dur := int(c.EndedAt.Sub(*c.AnsweredAt).Seconds())
			if dur > 0 {
				c.DurationSec = dur
			}
		}
	}
	_, err := s.db.Exec(`INSERT INTO calls
		(id, line_id, call_id, direction, peer, state, codec, reason, started_at, answered_at, ended_at, duration_sec)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(line_id, call_id) DO UPDATE SET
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
		c.ID, c.LineID, c.CallID, c.Direction, c.Peer, c.State, c.Codec, c.Reason,
		c.StartedAt.UnixMilli(), ansMs, endMs, c.DurationSec,
	)
	return c, err
}

func (s *Store) ListCalls(lineID string, limit int) ([]CallRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var rows *sql.Rows
	var err error
	if strings.TrimSpace(lineID) != "" {
		rows, err = s.db.Query(`SELECT id, line_id, call_id, direction, peer, state, codec, reason, started_at, answered_at, ended_at, duration_sec
			FROM calls WHERE line_id=? ORDER BY started_at DESC LIMIT ?`, lineID, limit)
	} else {
		rows, err = s.db.Query(`SELECT id, line_id, call_id, direction, peer, state, codec, reason, started_at, answered_at, ended_at, duration_sec
			FROM calls ORDER BY started_at DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CallRecord, 0)
	for rows.Next() {
		var c CallRecord
		var startMs int64
		var ansMs, endMs sql.NullInt64
		if err := rows.Scan(&c.ID, &c.LineID, &c.CallID, &c.Direction, &c.Peer, &c.State, &c.Codec, &c.Reason, &startMs, &ansMs, &endMs, &c.DurationSec); err != nil {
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

func (s *Store) GetSetting(key string) (string, error) {
	var val string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return val, err
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings (key, value, updated_at) VALUES (?,?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		key, value, time.Now().UTC().UnixMilli(),
	)
	return err
}

func (s *Store) AllSettings() (map[string]string, error) {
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
