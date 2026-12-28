package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

const (
	sipSMSSettingEnabled     = "sip_sms.enabled"
	sipSMSSettingEnabledAtMs = "sip_sms.enabled_at_ms"
	sipSMSSettingEnabledExcl = "sip_sms.enabled_exclude_ids"
	sipSMSSettingTTLSeconds  = "sip_sms.ttl_seconds"
	sipSMSSettingMaxAttempts = "sip_sms.max_attempts"
	DefaultSIPSMSTTLSeconds  = 86400
	DefaultSIPSMSMaxAttempts = 5
	MinSIPSMSTTLSeconds      = 60
	MaxSIPSMSTTLSeconds      = 604800
	MinSIPSMSMaxAttempts     = 1
	MaxSIPSMSMaxAttempts     = 20
)

// SIPSMSConfig holds the durable RFC 3428 SIP MESSAGE feature switch and
// watermark captured at enable time so historical SMS are never replayed.
type SIPSMSConfig struct {
	Enabled           bool     `json:"enabled"`
	EnabledAtMs       int64    `json:"enabled_at_ms"`
	EnabledExcludeIDs []string `json:"-"`
	OTPOfflineReplay  bool     `json:"otp_offline_replay"` // always false in Stage 3C batch 1
	TTLSeconds        int      `json:"ttl_seconds"`
	MaxAttempts       int      `json:"max_attempts"`
}

// SIPDeliveryRecord tracks durable per-(message_id, extension_id) SIP MESSAGE
// delivery state independently from SQLite rowids. Never stores message bodies.
type SIPDeliveryRecord struct {
	MessageID         string `json:"message_id"`
	ExtensionID       string `json:"extension_id"`
	ExtensionUsername string `json:"extension_username"`
	CardICCID         string `json:"card_iccid"`
	GrantEpoch        int64  `json:"grant_epoch"`
	SensitiveOTP      bool   `json:"sensitive_otp"`
	State             string `json:"state"` // pending | delivered | failed | expired | revoked
	Attempts          int    `json:"attempts"`
	MaxAttempts       int    `json:"max_attempts"`
	NextAttemptAtMs   int64  `json:"next_attempt_at_ms"`
	ExpiresAtMs       int64  `json:"expires_at_ms"`
	LastSIPStatus     int    `json:"last_sip_status"`
	LastError         string `json:"last_error,omitempty"`
	CreatedAtMs       int64  `json:"created_at_ms"`
	UpdatedAtMs       int64  `json:"updated_at_ms"`
	DeliveredAtMs     *int64 `json:"delivered_at_ms,omitempty"`
}

// SIPOutboundTxRecord persists outbound SIP MESSAGE transaction deduplication
// results using body SHA-256 only (never plaintext body) so retransmissions
// across restarts or card swaps never jump cards or re-execute engines.
type SIPOutboundTxRecord struct {
	TxKey            string
	ExtensionID      string
	CardICCID        string
	ReaderID         string
	SlotVersion      string
	ClientMsgID      string
	Recipient        string
	BodySHA256       string
	SIPStatus        int
	DeliveryState    string
	MessageID        string
	EngineExecuted   bool
	HistoryPersisted bool
	ErrorCode        string
	CreatedAtMs      int64
	UpdatedAtMs      int64
}

func splitExcludeIDs(csv string) []string {
	csv = strings.TrimSpace(csv)
	if csv == "" {
		return nil
	}
	var out []string
	if strings.HasPrefix(csv, "[") {
		if err := json.Unmarshal([]byte(csv), &out); err == nil {
			return out
		}
	}
	for _, part := range strings.Split(csv, ",") {
		if id := strings.TrimSpace(part); id != "" {
			out = append(out, id)
		}
	}
	return out
}

func captureInboundWatermarkTx(tx *sql.Tx, cardICCID string, nowMs int64) (int64, string, error) {
	var maxMs int64
	var err error
	if strings.TrimSpace(cardICCID) != "" {
		err = tx.QueryRow(`SELECT COALESCE(MAX(persisted_at), 0) FROM messages WHERE direction='in' AND card_iccid=?`, strings.TrimSpace(cardICCID)).Scan(&maxMs)
	} else {
		err = tx.QueryRow(`SELECT COALESCE(MAX(persisted_at), 0) FROM messages WHERE direction='in'`).Scan(&maxMs)
	}
	if err != nil {
		return 0, "", err
	}
	sinceMs := nowMs
	if maxMs > sinceMs {
		sinceMs = maxMs
	}
	var rows *sql.Rows
	if strings.TrimSpace(cardICCID) != "" {
		rows, err = tx.Query(`SELECT id FROM messages WHERE direction='in' AND card_iccid=? AND persisted_at=? ORDER BY id ASC`, strings.TrimSpace(cardICCID), sinceMs)
	} else {
		rows, err = tx.Query(`SELECT id FROM messages WHERE direction='in' AND persisted_at=? ORDER BY id ASC`, sinceMs)
	}
	if err != nil {
		return 0, "", err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return 0, "", err
		}
		if id != "" {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, "", err
	}
	raw, _ := json.Marshal(ids)
	return sinceMs, string(raw), nil
}

func getSettingTx(tx *sql.Tx, key string) (string, bool, error) {
	var v string
	err := tx.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

func setSettingTx(tx *sql.Tx, key, value string, nowMs int64) error {
	_, err := tx.Exec(`INSERT INTO settings (key, value, updated_at) VALUES (?,?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		key, value, nowMs)
	return err
}

func parseSIPSMSConfig(get func(string) (string, bool)) SIPSMSConfig {
	cfg := SIPSMSConfig{
		Enabled:          false,
		OTPOfflineReplay: false,
		TTLSeconds:       DefaultSIPSMSTTLSeconds,
		MaxAttempts:      DefaultSIPSMSMaxAttempts,
	}
	if v, ok := get(sipSMSSettingEnabled); ok && strings.EqualFold(strings.TrimSpace(v), "true") {
		cfg.Enabled = true
	}
	if v, ok := get(sipSMSSettingEnabledAtMs); ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n > 0 {
			cfg.EnabledAtMs = n
		}
	}
	if v, ok := get(sipSMSSettingEnabledExcl); ok {
		cfg.EnabledExcludeIDs = splitExcludeIDs(v)
	}
	if v, ok := get(sipSMSSettingTTLSeconds); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= MinSIPSMSTTLSeconds && n <= MaxSIPSMSTTLSeconds {
			cfg.TTLSeconds = n
		}
	}
	if v, ok := get(sipSMSSettingMaxAttempts); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= MinSIPSMSMaxAttempts && n <= MaxSIPSMSMaxAttempts {
			cfg.MaxAttempts = n
		}
	}
	return cfg
}

func (s *V2Store) GetSIPSMSConfig() (SIPSMSConfig, error) {
	all, err := s.AllSettings()
	if err != nil {
		return SIPSMSConfig{}, err
	}
	return parseSIPSMSConfig(func(k string) (string, bool) {
		v, ok := all[k]
		return v, ok
	}), nil
}

// SetSIPSMSConfig updates SIP MESSAGE settings transactionally. Transitioning
// enabled false -> true captures a fresh global inbound watermark so existing
// history is never replayed; keeping enabled=true preserves the watermark across restarts.
func (s *V2Store) SetSIPSMSConfig(enabled *bool, ttlSeconds *int, maxAttempts *int, now time.Time) (SIPSMSConfig, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowMs := now.UnixMilli()
	tx, err := s.db.Begin()
	if err != nil {
		return SIPSMSConfig{}, err
	}
	defer func() { _ = tx.Rollback() }()

	vals := make(map[string]string)
	for _, k := range []string{
		sipSMSSettingEnabled,
		sipSMSSettingEnabledAtMs,
		sipSMSSettingEnabledExcl,
		sipSMSSettingTTLSeconds,
		sipSMSSettingMaxAttempts,
	} {
		if v, ok, err := getSettingTx(tx, k); err != nil {
			return SIPSMSConfig{}, err
		} else if ok {
			vals[k] = v
		}
	}
	cur := parseSIPSMSConfig(func(k string) (string, bool) {
		v, ok := vals[k]
		return v, ok
	})

	if ttlSeconds != nil {
		if *ttlSeconds < MinSIPSMSTTLSeconds || *ttlSeconds > MaxSIPSMSTTLSeconds {
			return SIPSMSConfig{}, ErrInvalidTarget
		}
		cur.TTLSeconds = *ttlSeconds
		if err := setSettingTx(tx, sipSMSSettingTTLSeconds, strconv.Itoa(cur.TTLSeconds), nowMs); err != nil {
			return SIPSMSConfig{}, err
		}
	}
	if maxAttempts != nil {
		if *maxAttempts < MinSIPSMSMaxAttempts || *maxAttempts > MaxSIPSMSMaxAttempts {
			return SIPSMSConfig{}, ErrInvalidTarget
		}
		cur.MaxAttempts = *maxAttempts
		if err := setSettingTx(tx, sipSMSSettingMaxAttempts, strconv.Itoa(cur.MaxAttempts), nowMs); err != nil {
			return SIPSMSConfig{}, err
		}
	}
	if enabled != nil {
		if *enabled && !cur.Enabled {
			sinceMs, excludeCSV, err := captureInboundWatermarkTx(tx, "", nowMs)
			if err != nil {
				return SIPSMSConfig{}, err
			}
			cur.Enabled = true
			cur.EnabledAtMs = sinceMs
			cur.EnabledExcludeIDs = splitExcludeIDs(excludeCSV)
			if err := setSettingTx(tx, sipSMSSettingEnabled, "true", nowMs); err != nil {
				return SIPSMSConfig{}, err
			}
			if err := setSettingTx(tx, sipSMSSettingEnabledAtMs, strconv.FormatInt(sinceMs, 10), nowMs); err != nil {
				return SIPSMSConfig{}, err
			}
			if err := setSettingTx(tx, sipSMSSettingEnabledExcl, excludeCSV, nowMs); err != nil {
				return SIPSMSConfig{}, err
			}
		} else if !*enabled && cur.Enabled {
			cur.Enabled = false
			if err := setSettingTx(tx, sipSMSSettingEnabled, "false", nowMs); err != nil {
				return SIPSMSConfig{}, err
			}
			// Revoke pending deliveries when SIP SMS is explicitly disabled.
			if _, err := tx.Exec(`UPDATE sip_sms_deliveries SET state='revoked', last_error='feature_disabled', updated_at=? WHERE state='pending'`, nowMs); err != nil {
				return SIPSMSConfig{}, err
			}
		} else if *enabled {
			if err := setSettingTx(tx, sipSMSSettingEnabled, "true", nowMs); err != nil {
				return SIPSMSConfig{}, err
			}
		} else {
			if err := setSettingTx(tx, sipSMSSettingEnabled, "false", nowMs); err != nil {
				return SIPSMSConfig{}, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return SIPSMSConfig{}, err
	}
	cur.OTPOfflineReplay = false
	return cur, nil
}

func (s *V2Store) GetMessageByID(id string) (V2Message, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return V2Message{}, ErrNotFound
	}
	m, err := scanV2Message(s.db.QueryRow(`SELECT id, card_iccid, reader_id, legacy_line_id, direction, peer, body, status, COALESCE(dedup_key,''), read, incomplete, created_at, persisted_at FROM messages WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return V2Message{}, ErrNotFound
	}
	return m, err
}

// ListEligibleInboundMessagesForSIP reads complete, assigned inbound messages
// persisted at or after sinceMs (excluding exact-millisecond watermark IDs).
// It does not use SQLite rowids so semantics stay safe across restarts/VACUUM.
func (s *V2Store) ListEligibleInboundMessagesForSIP(sinceMs int64, excludeIDs []string, limit int) ([]V2Message, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	excl := make(map[string]bool, len(excludeIDs))
	for _, id := range excludeIDs {
		if t := strings.TrimSpace(id); t != "" {
			excl[t] = true
		}
	}
	rows, err := s.db.Query(`SELECT id, card_iccid, reader_id, legacy_line_id, direction, peer, body, status,
		COALESCE(dedup_key,''), read, incomplete, created_at, persisted_at
		FROM messages
		WHERE direction = 'in'
		  AND incomplete = 0
		  AND card_iccid <> ''
		  AND card_iccid NOT GLOB 'unassigned:*'
		  AND persisted_at >= ?
		ORDER BY persisted_at ASC, id ASC
		LIMIT ?`, sinceMs, limit)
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
		if m.PersistedAt.UnixMilli() == sinceMs && excl[m.ID] {
			continue
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListSMSReceivingExtensions returns enabled card-bound extensions that are
// authorized to receive inbound SMS over SIP MESSAGE.
func (s *V2Store) ListSMSReceivingExtensions() ([]SIPExtension, error) {
	rows, err := s.db.Query(`SELECT ` + sipExtSelectCols + `
		FROM sip_extensions
		WHERE enabled = 1
		  AND bind_type = 'card'
		  AND sms_receive_enabled = 1
		  AND sms_grant_epoch > 0
		  AND card_iccid <> ''
		  AND card_iccid NOT GLOB 'unassigned:*'
		ORDER BY card_iccid ASC, priority ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SIPExtension, 0)
	for rows.Next() {
		ext, err := scanSIPExtension(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ext)
	}
	return out, rows.Err()
}

// InboundMessageTail returns the current O(1) tail (rowid, id) of messages.
// It is used strictly as an in-process scan shortcut (never persisted).
func (s *V2Store) InboundMessageTail() (int64, string, error) {
	var rowID int64
	var id string
	err := s.db.QueryRow(`SELECT rowid, id FROM messages ORDER BY rowid DESC LIMIT 1`).Scan(&rowID, &id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	return rowID, id, nil
}

// MessageIDAtRowID verifies in O(1) that an in-process tail rowid still refers
// to the same message ID (detecting deletes or VACUUM shifts).
func (s *V2Store) MessageIDAtRowID(rowID int64) (string, bool, error) {
	if rowID <= 0 {
		return "", false, nil
	}
	var id string
	err := s.db.QueryRow(`SELECT id FROM messages WHERE rowid = ?`, rowID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return id, true, nil
}

// ListUndispatchedSIPPageForExtension uses keyset pagination over
// (persisted_at, id) and excludes messages already having a sip_sms_deliveries
// row for extID so processed rows never crowd out later rows past page 200.
// When minRowID > 0 (verified in-process tail checkpoint only), it narrows the
// scan to rows appended after minRowID without ever persisting rowid.
func (s *V2Store) ListUndispatchedSIPPageForExtension(extID, cardICCID string, sinceMs, minRowID, afterMs int64, afterID string, limit int) ([]V2Message, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	var (
		rows *sql.Rows
		err  error
	)
	if minRowID > 0 {
		rows, err = s.db.Query(`SELECT m.id, m.card_iccid, m.reader_id, m.legacy_line_id, m.direction, m.peer, m.body, m.status,
			COALESCE(m.dedup_key,''), m.read, m.incomplete, m.created_at, m.persisted_at
			FROM messages m
			WHERE m.rowid > ?
			  AND m.direction = 'in'
			  AND m.incomplete = 0
			  AND m.card_iccid = ?
			  AND m.persisted_at >= ?
			  AND (m.persisted_at, m.id) > (?, ?)
			  AND NOT EXISTS (SELECT 1 FROM sip_sms_deliveries d WHERE d.message_id = m.id AND d.extension_id = ?)
			ORDER BY m.persisted_at ASC, m.id ASC
			LIMIT ?`, minRowID, cardICCID, sinceMs, afterMs, afterID, extID, limit)
	} else {
		rows, err = s.db.Query(`SELECT m.id, m.card_iccid, m.reader_id, m.legacy_line_id, m.direction, m.peer, m.body, m.status,
			COALESCE(m.dedup_key,''), m.read, m.incomplete, m.created_at, m.persisted_at
			FROM messages m
			WHERE m.direction = 'in'
			  AND m.incomplete = 0
			  AND m.card_iccid = ?
			  AND m.persisted_at >= ?
			  AND (m.persisted_at, m.id) > (?, ?)
			  AND NOT EXISTS (SELECT 1 FROM sip_sms_deliveries d WHERE d.message_id = m.id AND d.extension_id = ?)
			ORDER BY m.persisted_at ASC, m.id ASC
			LIMIT ?`, cardICCID, sinceMs, afterMs, afterID, extID, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	page := make([]V2Message, 0)
	for rows.Next() {
		m, err := scanV2Message(rows)
		if err != nil {
			return nil, err
		}
		page = append(page, m)
	}
	return page, rows.Err()
}

// ExtensionAcceptsInboundWatermark reports whether msg arrived strictly after
// ext's receive authorization watermark.
func ExtensionAcceptsInboundWatermark(ext SIPExtension, msg V2Message) bool {
	if !ext.Enabled || ext.BindType != "card" || !ext.SMSReceiveEnabled || ext.SMSGrantEpoch <= 0 {
		return false
	}
	if strings.TrimSpace(ext.CardICCID) == "" || strings.HasPrefix(strings.ToLower(ext.CardICCID), "unassigned:") {
		return false
	}
	if ext.CardICCID != msg.CardICCID {
		return false
	}
	pMs := msg.PersistedAt.UnixMilli()
	if pMs < ext.SMSReceiveSinceMs {
		return false
	}
	if pMs == ext.SMSReceiveSinceMs && ext.SMSReceiveExcludeIDs != "" {
		for _, id := range splitExcludeIDs(ext.SMSReceiveExcludeIDs) {
			if id == msg.ID {
				return false
			}
		}
	}
	return true
}

func scanSIPDeliveryRecord(sc interface{ Scan(...any) error }) (SIPDeliveryRecord, error) {
	var r SIPDeliveryRecord
	var otp int
	var delAt sql.NullInt64
	err := sc.Scan(
		&r.MessageID, &r.ExtensionID, &r.ExtensionUsername, &r.CardICCID,
		&r.GrantEpoch, &otp, &r.State, &r.Attempts, &r.MaxAttempts,
		&r.NextAttemptAtMs, &r.ExpiresAtMs, &r.LastSIPStatus, &r.LastError,
		&r.CreatedAtMs, &r.UpdatedAtMs, &delAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return SIPDeliveryRecord{}, ErrNotFound
	}
	if err != nil {
		return SIPDeliveryRecord{}, err
	}
	r.SensitiveOTP = otp != 0
	if delAt.Valid {
		v := delAt.Int64
		r.DeliveredAtMs = &v
	}
	return r, nil
}

const sipDeliveryCols = `message_id, extension_id, extension_username, card_iccid, grant_epoch, sensitive_otp, state, attempts, max_attempts, next_attempt_at, expires_at, last_sip_status, last_error, created_at, updated_at, delivered_at`

func (s *V2Store) EnqueueSIPDelivery(rec SIPDeliveryRecord) (bool, error) {
	if strings.TrimSpace(rec.MessageID) == "" || strings.TrimSpace(rec.ExtensionID) == "" {
		return false, errors.New("store: message_id and extension_id are required")
	}
	if rec.MaxAttempts <= 0 {
		rec.MaxAttempts = DefaultSIPSMSMaxAttempts
	}
	if rec.State == "" {
		rec.State = "pending"
	}
	nowMs := time.Now().UTC().UnixMilli()
	if rec.CreatedAtMs <= 0 {
		rec.CreatedAtMs = nowMs
	}
	if rec.UpdatedAtMs <= 0 {
		rec.UpdatedAtMs = nowMs
	}
	var delAt any
	if rec.DeliveredAtMs != nil {
		delAt = *rec.DeliveredAtMs
	}
	res, err := s.db.Exec(`INSERT OR IGNORE INTO sip_sms_deliveries
		(message_id, extension_id, extension_username, card_iccid, grant_epoch, sensitive_otp, state, attempts, max_attempts, next_attempt_at, expires_at, last_sip_status, last_error, created_at, updated_at, delivered_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		rec.MessageID, rec.ExtensionID, rec.ExtensionUsername, rec.CardICCID,
		rec.GrantEpoch, boolInt(rec.SensitiveOTP), rec.State, rec.Attempts, rec.MaxAttempts,
		rec.NextAttemptAtMs, rec.ExpiresAtMs, rec.LastSIPStatus, rec.LastError,
		rec.CreatedAtMs, rec.UpdatedAtMs, delAt,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *V2Store) ListDueSIPDeliveries(nowMs int64, limit int) ([]SIPDeliveryRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT `+sipDeliveryCols+`
		FROM sip_sms_deliveries
		WHERE state='pending' AND next_attempt_at <= ?
		ORDER BY created_at ASC, message_id ASC, extension_id ASC
		LIMIT ?`, nowMs, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SIPDeliveryRecord, 0)
	for rows.Next() {
		r, err := scanSIPDeliveryRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *V2Store) GetSIPDelivery(messageID, extensionID string) (SIPDeliveryRecord, error) {
	return scanSIPDeliveryRecord(s.db.QueryRow(
		`SELECT `+sipDeliveryCols+` FROM sip_sms_deliveries WHERE message_id=? AND extension_id=?`,
		strings.TrimSpace(messageID), strings.TrimSpace(extensionID),
	))
}

// ClaimSIPDelivery atomically verifies feature switch, enable watermark,
// extension authorization, expiry, and pending state before network I/O.
// Existing schemas have no "uncertain" enum: failed + outcome_unknown marks
// rows requiring manual reconciliation if outcome write-back fails or crashes.
func (s *V2Store) ClaimSIPDelivery(d SIPDeliveryRecord, enabledAtMs, nowMs int64) (bool, error) {
	res, err := s.db.Exec(`UPDATE sip_sms_deliveries
		SET state='failed', last_error='outcome_unknown', updated_at=?
		WHERE message_id=? AND extension_id=? AND state='pending'
		  AND attempts=? AND grant_epoch=? AND expires_at>? AND next_attempt_at<=?
		  AND EXISTS(SELECT 1 FROM settings WHERE key='sip_sms.enabled' AND value='true')
		  AND EXISTS(SELECT 1 FROM settings WHERE key='sip_sms.enabled_at_ms' AND value=?)
		  AND EXISTS(SELECT 1 FROM sip_extensions e
		      WHERE e.id=? AND e.username=? AND e.enabled=1
		        AND e.bind_type='card' AND e.card_iccid=?
		        AND e.sms_receive_enabled=1 AND e.sms_grant_epoch=?)`,
		nowMs,
		strings.TrimSpace(d.MessageID), strings.TrimSpace(d.ExtensionID),
		d.Attempts, d.GrantEpoch, nowMs, nowMs,
		strconv.FormatInt(enabledAtMs, 10),
		strings.TrimSpace(d.ExtensionID), d.ExtensionUsername, d.CardICCID, d.GrantEpoch,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *V2Store) UpdateSIPDeliveryOutcome(messageID, extensionID, state string, attempts int, nextAttemptAtMs int64, lastSIPStatus int, lastErr string, deliveredAtMs *int64, nowMs int64) error {
	return s.UpdateSIPDeliveryOutcomeChecked(messageID, extensionID, state, attempts, nextAttemptAtMs, lastSIPStatus, lastErr, deliveredAtMs, 0, nowMs)
}

// UpdateSIPDeliveryOutcomeChecked persists the final or retry state while
// preventing stale callbacks from reviving revoked/expired/delivered/definite-
// failed rows, and converting pending reschedules to revoked if the switch or
// extension authorization changed concurrently.
func (s *V2Store) UpdateSIPDeliveryOutcomeChecked(messageID, extensionID, state string, attempts int, nextAttemptAtMs int64, lastSIPStatus int, lastErr string, deliveredAtMs *int64, enabledAtMs, nowMs int64) error {
	var delAt any
	if deliveredAtMs != nil {
		delAt = *deliveredAtMs
	}
	enabledAtStr := strconv.FormatInt(enabledAtMs, 10)
	_, err := s.db.Exec(`UPDATE sip_sms_deliveries
		SET state = CASE
			WHEN ? = 'pending' AND (
				NOT EXISTS(SELECT 1 FROM settings WHERE key='sip_sms.enabled' AND value='true')
				OR (? > 0 AND NOT EXISTS(SELECT 1 FROM settings WHERE key='sip_sms.enabled_at_ms' AND value=?))
				OR NOT EXISTS(SELECT 1 FROM sip_extensions e
					WHERE e.id = sip_sms_deliveries.extension_id
					  AND e.username = sip_sms_deliveries.extension_username
					  AND e.card_iccid = sip_sms_deliveries.card_iccid
					  AND e.bind_type = 'card'
					  AND e.enabled = 1
					  AND e.sms_receive_enabled = 1
					  AND e.sms_grant_epoch = sip_sms_deliveries.grant_epoch)
			) THEN 'revoked'
			ELSE ?
		END,
		last_error = CASE
			WHEN ? = 'pending' AND (
				NOT EXISTS(SELECT 1 FROM settings WHERE key='sip_sms.enabled' AND value='true')
				OR (? > 0 AND NOT EXISTS(SELECT 1 FROM settings WHERE key='sip_sms.enabled_at_ms' AND value=?))
				OR NOT EXISTS(SELECT 1 FROM sip_extensions e
					WHERE e.id = sip_sms_deliveries.extension_id
					  AND e.username = sip_sms_deliveries.extension_username
					  AND e.card_iccid = sip_sms_deliveries.card_iccid
					  AND e.bind_type = 'card'
					  AND e.enabled = 1
					  AND e.sms_receive_enabled = 1
					  AND e.sms_grant_epoch = sip_sms_deliveries.grant_epoch)
			) THEN 'authorization_revoked'
			ELSE ?
		END,
		attempts=?, next_attempt_at=?, last_sip_status=?, delivered_at=COALESCE(?, delivered_at), updated_at=?
		WHERE message_id=? AND extension_id=?
		  AND (state='pending' OR (state='failed' AND last_error='outcome_unknown'))`,
		state, enabledAtMs, enabledAtStr, state,
		state, enabledAtMs, enabledAtStr, lastErr,
		attempts, nextAttemptAtMs, lastSIPStatus, delAt, nowMs,
		strings.TrimSpace(messageID), strings.TrimSpace(extensionID),
	)
	return err
}

func (s *V2Store) WakePendingSIPDeliveriesForExtension(extID string, nowMs int64) error {
	_, err := s.db.Exec(`UPDATE sip_sms_deliveries
		SET next_attempt_at=?, updated_at=?
		WHERE extension_id=? AND state='pending' AND sensitive_otp=0 AND next_attempt_at > ?`,
		nowMs, nowMs, strings.TrimSpace(extID), nowMs,
	)
	return err
}

// SummarizeSIPDeliveries returns delivery state counts and recent metadata rows
// ONLY (never plaintext message bodies, OTP codes, or SIP credentials).
func (s *V2Store) SummarizeSIPDeliveries(recentLimit int) (map[string]int, []SIPDeliveryRecord, error) {
	counts := map[string]int{
		"pending":         0,
		"delivered":       0,
		"outcome_unknown": 0,
		"failed":          0,
		"expired":         0,
		"revoked":         0,
	}
	rows, err := s.db.Query(`SELECT
		CASE WHEN state='failed' AND last_error='outcome_unknown' THEN 'outcome_unknown' ELSE state END AS bucket,
		COUNT(*)
		FROM sip_sms_deliveries
		GROUP BY bucket`)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			_ = rows.Close()
			return nil, nil, err
		}
		counts[st] = n
	}
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if recentLimit <= 0 || recentLimit > 100 {
		recentLimit = 20
	}
	rRows, err := s.db.Query(`SELECT `+sipDeliveryCols+`
		FROM sip_sms_deliveries
		ORDER BY updated_at DESC, message_id DESC
		LIMIT ?`, recentLimit)
	if err != nil {
		return nil, nil, err
	}
	defer rRows.Close()
	recent := make([]SIPDeliveryRecord, 0)
	for rRows.Next() {
		r, err := scanSIPDeliveryRecord(rRows)
		if err != nil {
			return nil, nil, err
		}
		recent = append(recent, r)
	}
	return counts, recent, rRows.Err()
}

func (s *V2Store) GetSIPOutboundTx(txKey string) (SIPOutboundTxRecord, error) {
	var r SIPOutboundTxRecord
	var engExec, histPers int
	err := s.db.QueryRow(`SELECT tx_key, extension_id, card_iccid, reader_id, slot_version, client_msg_id, recipient, body_sha256, sip_status, delivery_state, message_id, engine_executed, history_persisted, error_code, created_at, updated_at
		FROM sip_sms_outbound_tx WHERE tx_key=?`, strings.TrimSpace(txKey)).Scan(
		&r.TxKey, &r.ExtensionID, &r.CardICCID, &r.ReaderID, &r.SlotVersion,
		&r.ClientMsgID, &r.Recipient, &r.BodySHA256, &r.SIPStatus, &r.DeliveryState,
		&r.MessageID, &engExec, &histPers, &r.ErrorCode, &r.CreatedAtMs, &r.UpdatedAtMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return SIPOutboundTxRecord{}, ErrNotFound
	}
	if err != nil {
		return SIPOutboundTxRecord{}, err
	}
	r.EngineExecuted = engExec != 0
	r.HistoryPersisted = histPers != 0
	return r, nil
}

// ReserveSIPOutboundTx atomically claims an outbound SIP MESSAGE transaction
// before invoking ReaderManager.SendSMSEx so an interrupted or failed final
// status write remains durably non-replayable (504/unknown) across restarts
// and extension rebinds.
func (s *V2Store) ReserveSIPOutboundTx(r SIPOutboundTxRecord) error {
	if r.CreatedAtMs <= 0 {
		r.CreatedAtMs = time.Now().UTC().UnixMilli()
	}
	res, err := s.db.Exec(`INSERT INTO sip_sms_outbound_tx
		(tx_key, extension_id, card_iccid, reader_id, slot_version, client_msg_id, recipient, body_sha256,
		 sip_status, delivery_state, error_code, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,504,'unknown','sms_outcome_unknown',?,?)
		ON CONFLICT(tx_key) DO NOTHING`,
		r.TxKey, r.ExtensionID, r.CardICCID, r.ReaderID, r.SlotVersion,
		r.ClientMsgID, r.Recipient, r.BodySHA256, r.CreatedAtMs, r.CreatedAtMs,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("store: SIP outbound transaction already reserved")
	}
	return nil
}

// SaveSIPOutboundTx updates an already-reserved outbound SIP transaction only
// when extension, card, recipient, and body SHA-256 all still match.
func (s *V2Store) SaveSIPOutboundTx(r SIPOutboundTxRecord) error {
	if r.UpdatedAtMs <= 0 {
		r.UpdatedAtMs = time.Now().UTC().UnixMilli()
	}
	res, err := s.db.Exec(`UPDATE sip_sms_outbound_tx
		SET sip_status=?, delivery_state=?, message_id=?, engine_executed=?, history_persisted=?, error_code=?, updated_at=?
		WHERE tx_key=? AND extension_id=? AND card_iccid=? AND recipient=? AND body_sha256=?`,
		r.SIPStatus, r.DeliveryState, r.MessageID, boolInt(r.EngineExecuted), boolInt(r.HistoryPersisted),
		r.ErrorCode, r.UpdatedAtMs,
		r.TxKey, r.ExtensionID, r.CardICCID, r.Recipient, r.BodySHA256,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}
