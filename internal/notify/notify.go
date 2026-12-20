// Package notify sends incoming SMS / call notifications to Telegram and a
// generic webhook through a persistent SQLite outbox.
//
// Send writes one outbox row per configured channel and returns; a worker
// delivers due rows with exponential backoff until they succeed, hit a
// permanent error, or pass their deadline (retry.max_age). Rows survive
// restarts and are never dropped for lack of queue space: the outbox is
// bounded only by retention. Rows are unique per (channel, event key), so
// sending the same SMS or call twice notifies once.
package notify

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/sfdio/vowifi-gw/internal/config"
)

// Channels.
const (
	ChannelTelegram = "telegram"
	ChannelWebhook  = "webhook"
)

// Outbox row states.
const (
	StatusPending = "pending"
	StatusSent    = "sent"
	StatusFailed  = "failed"
)

// Event is what gets delivered.
type Event struct {
	// Key identifies the event for deduplication ("sms:<sim>:<message_id>",
	// "call:<sim>:<call_id>"); empty means a random key (no dedupe).
	Key        string `json:"id,omitempty"`
	Type       string `json:"type"` // "sms", "call" or "health"
	SIM        string `json:"sim"`
	Peer       string `json:"peer"`
	Content    string `json:"content,omitempty"`
	BodyHidden bool   `json:"body_hidden,omitempty"` // include_body: false
	State      string `json:"state,omitempty"`
	// Detail explains a health event (never an SMS body).
	Detail string `json:"detail,omitempty"`
	At     string `json:"at"`
}

// Text renders a human-readable message.
func (e Event) Text() string {
	switch e.Type {
	case "sms":
		if e.BodyHidden {
			return fmt.Sprintf("📩 [%s] SMS from %s (content hidden)", e.SIM, e.Peer)
		}
		return fmt.Sprintf("📩 [%s] SMS from %s\n%s", e.SIM, e.Peer, e.Content)
	case "call":
		return fmt.Sprintf("📞 [%s] incoming call from %s", e.SIM, e.Peer)
	case "health":
		if e.State == "up" {
			return fmt.Sprintf("✅ [%s] service healthy again. %s", e.SIM, e.Detail)
		}
		return fmt.Sprintf("⚠️ [%s] service unhealthy. %s", e.SIM, e.Detail)
	}
	return fmt.Sprintf("[%s] %s %s", e.SIM, e.Type, e.Peer)
}

// Item is one outbox row as shown by the API (no message body).
type Item struct {
	ID            int64  `json:"id"`
	Channel       string `json:"channel"`
	Key           string `json:"key"`
	Type          string `json:"type"`
	SIM           string `json:"sim"`
	Status        string `json:"status"`
	Attempts      int    `json:"attempts"`
	NextAttemptAt string `json:"next_attempt_at,omitempty"`
	Deadline      string `json:"deadline"`
	LastError     string `json:"last_error,omitempty"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

const schema = `
CREATE TABLE IF NOT EXISTS notify_outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  channel TEXT NOT NULL,
  event_key TEXT NOT NULL,
  event_type TEXT NOT NULL,
  sim TEXT NOT NULL,
  payload TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL,
  deadline_at INTEGER NOT NULL,
  last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (channel, event_key)
);
CREATE INDEX IF NOT EXISTS notify_outbox_due ON notify_outbox(status, next_attempt_at);
CREATE INDEX IF NOT EXISTS notify_outbox_status_updated ON notify_outbox(status, updated_at);
CREATE INDEX IF NOT EXISTS notify_outbox_updated ON notify_outbox(updated_at);
`

// Options tune the worker (tests shorten them).
type Options struct {
	Now  func() time.Time
	Poll time.Duration // longest idle wait between outbox scans (default 30s)
}

// Notifier owns the outbox and its delivery worker.
type Notifier struct {
	cfg    config.Notify
	db     *sql.DB
	client *http.Client
	log    *slog.Logger
	now    func() time.Time
	poll   time.Duration

	wake      chan struct{}
	stop      chan struct{}
	stopped   chan struct{}
	closeOnce sync.Once
	lastPurge time.Time

	bodySource atomic.Pointer[func(ctx context.Context, e Event) (string, bool)]

	// held are rows whose outcome is known but could not be written back
	// (database busy / locked / failing). They are excluded from delivery
	// until the write-back succeeds, so a notification the receiver already
	// accepted is not sent again while the process runs. Owned by the
	// worker goroutine.
	held map[int64]*writeback
}

// writeback is an outbox status update to retry.
type writeback struct {
	query string
	args  []any
	tries int
	next  time.Time // wall-clock time of the next try (monotonic)
}

const (
	writebackFirstRetry = 100 * time.Millisecond
	writebackMaxRetry   = 30 * time.Second
)

// New creates the outbox table in db (the gateway's SQLite database) and
// starts the delivery worker; Close stops it. cfg must have its defaults
// applied (config.Notify.ApplyDefaults / config validation).
func New(cfg config.Notify, db *sql.DB, log *slog.Logger, opts ...Options) (*Notifier, error) {
	if db == nil {
		return nil, errors.New("notify: a database is required for the outbox")
	}
	if log == nil {
		log = slog.Default()
	}
	cfg.ApplyDefaults()
	n := &Notifier{cfg: cfg, db: db, client: &http.Client{Timeout: 15 * time.Second}, log: log, now: time.Now, poll: 30 * time.Second,
		wake: make(chan struct{}, 1), stop: make(chan struct{}), stopped: make(chan struct{}), held: map[int64]*writeback{}}
	for _, o := range opts {
		if o.Now != nil {
			n.now = o.Now
		}
		if o.Poll > 0 {
			n.poll = o.Poll
		}
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("notify: create outbox: %w", err)
	}
	if err := migrate(db); err != nil {
		return nil, fmt.Errorf("notify: migrate outbox: %w", err)
	}
	n.logPrivacy()
	if err := n.reconcile(); err != nil {
		n.log.Warn("notify: applying the current privacy settings to queued notifications failed; they are applied again before each attempt", "error", err)
	}
	go n.run()
	return n, nil
}

func migrate(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA table_info(notify_outbox)`)
	if err != nil {
		return err
	}
	has := false
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		has = has || name == "body_purged"
	}
	rows.Close()
	if !has {
		_, err = db.Exec(`ALTER TABLE notify_outbox ADD COLUMN body_purged INTEGER NOT NULL DEFAULT 0`)
	}
	return err
}

// logPrivacy states once, at start, what each channel receives.
func (n *Notifier) logPrivacy() {
	for _, channel := range n.channels() {
		p := n.privacy(channel)
		switch {
		case channel == ChannelWebhook && n.cfg.Webhook.PlainHTTP() && n.cfg.Webhook.IncludeBody == nil:
			n.log.Warn("notify.webhook is plain http to a remote host: SMS text is not sent (set include_body: true to send it anyway, or use https)")
		case p.IncludeBody == nil:
			n.log.Info("notify: SMS text is sent to this channel (include_body not set; set include_body: false or mask_codes: true to limit it)", "channel", channel)
		}
	}
}

// SetBodySource lets a re-queued notification whose stored body was purged
// after it finished (sent / failed) fetch the text again from where it is
// kept (the SMS table), at delivery time. Without it such a retry is sent
// without the text.
func (n *Notifier) SetBodySource(f func(ctx context.Context, e Event) (string, bool)) {
	if n != nil {
		n.bodySource.Store(&f)
	}
}

// Enabled reports whether any channel is configured.
func (n *Notifier) Enabled() bool { return n != nil && (n.cfg.Telegram != nil || n.cfg.Webhook != nil) }

func (n *Notifier) channels() []string {
	var out []string
	if n.cfg.Telegram != nil {
		out = append(out, ChannelTelegram)
	}
	if n.cfg.Webhook != nil {
		out = append(out, ChannelWebhook)
	}
	return out
}

func (n *Notifier) privacy(channel string) config.Privacy {
	switch channel {
	case ChannelTelegram:
		if n.cfg.Telegram != nil {
			return n.cfg.Telegram.Privacy
		}
	case ChannelWebhook:
		if n.cfg.Webhook != nil {
			return n.cfg.Webhook.EffectivePrivacy()
		}
	}
	return config.Privacy{}
}

// ApplyPrivacy returns e as a channel with privacy p may see it: without the
// body (include_body: false) or with likely one-time codes masked.
func ApplyPrivacy(e Event, p config.Privacy) Event {
	if e.Content == "" {
		return e
	}
	if !p.BodyIncluded() {
		e.Content, e.BodyHidden = "", true
		return e
	}
	if p.MaskCodes {
		e.Content = MaskCodes(e.Content)
	}
	return e
}

// MaskCodes replaces the digits of every run of 4 to 8 digits (optionally
// grouped by single spaces or hyphens, e.g. "123 456", "12-34-56") with '*'.
// Such runs are what OTP / verification codes look like; longer runs (phone
// numbers, card numbers) and shorter ones are left alone. Dates or amounts
// of that length are masked too, which errs on the private side.
func MaskCodes(text string) string {
	runes := []rune(text)
	isDigit := func(r rune) bool { return r >= '0' && r <= '9' }
	for i := 0; i < len(runes); {
		if !isDigit(runes[i]) {
			i++
			continue
		}
		start, digits, end := i, 0, i
		for j := i; j < len(runes); {
			if isDigit(runes[j]) {
				digits++
				j++
				end = j
				continue
			}
			if (runes[j] == ' ' || runes[j] == '-') && j+1 < len(runes) && isDigit(runes[j+1]) {
				j++
				continue
			}
			break
		}
		if digits >= 4 && digits <= 8 {
			for k := start; k < end; k++ {
				if isDigit(runes[k]) {
					runes[k] = '*'
				}
			}
		}
		i = end
	}
	return string(runes)
}

// Send durably queues e for every configured channel and returns once the
// rows are committed. A key already in the outbox for a channel is not
// queued again.
func (n *Notifier) Send(e Event) error {
	if !n.Enabled() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := n.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := n.EnqueueTx(ctx, tx, e); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	n.Kick()
	return nil
}

// EnqueueTx queues e for every configured channel inside tx, the caller's
// transaction that also stores what e is about (the SMS row), so both commit
// or neither does. It is idempotent per (channel, key). Call Kick after the
// commit to deliver at once. tx must belong to the database the Notifier
// was created on.
func (n *Notifier) EnqueueTx(ctx context.Context, tx *sql.Tx, e Event) error {
	if !n.Enabled() {
		return nil
	}
	now := n.now()
	if e.At == "" {
		e.At = now.UTC().Format(time.RFC3339)
	}
	if e.Key == "" {
		e.Key = "rand:" + uuid.NewString()
	}
	for _, channel := range n.channels() {
		payload, err := json.Marshal(ApplyPrivacy(e, n.privacy(channel)))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO notify_outbox (channel, event_key, event_type, sim, payload, next_attempt_at, deadline_at, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT (channel, event_key) DO NOTHING`,
			channel, e.Key, e.Type, e.SIM, string(payload), now.UnixMilli(), now.Add(n.cfg.Retry.MaxAge).UnixMilli(), now.UnixMilli(), now.UnixMilli()); err != nil {
			return fmt.Errorf("notify: queue %s: %w", channel, err)
		}
	}
	return nil
}

// Kick wakes the delivery worker (after committing EnqueueTx rows).
func (n *Notifier) Kick() {
	if n.Enabled() {
		n.kick()
	}
}

func (n *Notifier) kick() {
	select {
	case n.wake <- struct{}{}:
	default:
	}
}

// Close stops the worker, waiting for an in-flight delivery. Undelivered
// rows stay in the outbox for the next start.
func (n *Notifier) Close() {
	if n == nil {
		return
	}
	n.closeOnce.Do(func() { close(n.stop) })
	<-n.stopped
}

func (n *Notifier) run() {
	defer close(n.stopped)
	defer n.flushWritebacks(true)
	for {
		n.flushWritebacks(false)
		n.deliverDue()
		n.purge()
		wait := n.poll
		var next sql.NullInt64
		notHeld, args := n.notHeld()
		if err := n.db.QueryRow(`SELECT MIN(next_attempt_at) FROM notify_outbox WHERE status='pending'`+notHeld, args...).Scan(&next); err == nil && next.Valid {
			if d := time.UnixMilli(next.Int64).Sub(n.now()); d < wait {
				wait = d
			}
		}
		for _, w := range n.held {
			if d := time.Until(w.next); d < wait {
				wait = d
			}
		}
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-n.stop:
			timer.Stop()
			return
		case <-n.wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

type dueRow struct {
	id       int64
	channel  string
	payload  string
	attempts int
	deadline int64
	purged   bool
}

// deliverDue attempts every due row once.
func (n *Notifier) deliverDue() {
	for {
		select {
		case <-n.stop:
			return
		default:
		}
		now := n.now()
		// A retry scheduled further ahead than the longest possible backoff
		// was computed before the wall clock went backwards: due now.
		horizon := now.Add(n.cfg.Retry.MaxBackoff + n.cfg.Retry.MaxBackoff/10 + time.Second)
		notHeld, args := n.notHeld()
		rows, err := n.db.Query(`SELECT id, channel, payload, attempts, deadline_at, body_purged FROM notify_outbox WHERE status='pending' AND (next_attempt_at<=? OR next_attempt_at>?)`+notHeld+` ORDER BY next_attempt_at, id LIMIT 50`, append([]any{now.UnixMilli(), horizon.UnixMilli()}, args...)...)
		if err != nil {
			n.log.Warn("notification outbox scan failed", "error", err)
			return
		}
		var batch []dueRow
		for rows.Next() {
			var r dueRow
			if err := rows.Scan(&r.id, &r.channel, &r.payload, &r.attempts, &r.deadline, &r.purged); err == nil {
				batch = append(batch, r)
			}
		}
		rows.Close()
		if len(batch) == 0 {
			return
		}
		for _, r := range batch {
			n.attempt(r)
		}
	}
}

func (n *Notifier) attempt(r dueRow) {
	now := n.now()
	if now.UnixMilli() > r.deadline {
		// Past retry.max_age before it could be attempted (the daemon or the
		// network was down): a stale SMS / call alert is worse than none.
		n.finish(r, StatusFailed, r.attempts, "expired: not delivered within retry.max_age", now)
		n.log.Warn("notification expired before delivery", "id", r.id, "channel", r.channel)
		return
	}
	var e Event
	err := json.Unmarshal([]byte(r.payload), &e)
	if err == nil {
		e = n.render(e, r.channel, r.purged)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err = n.deliverChannel(ctx, r.channel, e)
		cancel()
	}
	now = n.now()
	attempts := r.attempts + 1
	if err == nil {
		n.finish(r, StatusSent, attempts, "", now)
		return
	}
	next := now.Add(n.backoff(attempts))
	if permanent(err) || next.UnixMilli() > r.deadline {
		n.log.Warn("notification failed permanently", "id", r.id, "channel", r.channel, "attempts", attempts, "error", err)
		n.finish(r, StatusFailed, attempts, truncate(err.Error(), 500), now)
		return
	}
	n.log.Warn("notification failed; will retry", "id", r.id, "channel", r.channel, "attempts", attempts, "retry_in", next.Sub(now).Round(time.Millisecond), "error", err)
	n.writeBack(r.id, `UPDATE notify_outbox SET attempts=?, last_error=?, next_attempt_at=?, updated_at=? WHERE id=?`, attempts, truncate(err.Error(), 500), next.UnixMilli(), now.UnixMilli(), r.id)
}

// finish records a terminal state and drops the message text from the
// stored payload: it is only needed while delivery is pending.
func (n *Notifier) finish(r dueRow, status string, attempts int, lastError string, now time.Time) {
	payload, _ := stripBody(r.payload)
	n.writeBack(r.id, `UPDATE notify_outbox SET status=?, attempts=?, last_error=?, payload=?, body_purged=1, updated_at=? WHERE id=?`, status, attempts, lastError, payload, now.UnixMilli(), r.id)
}

// writeBack records the outcome of an attempt. When the database refuses
// the update the row is held out of delivery and the update retried with
// backoff (flushWritebacks) until it lands: the row stays "pending" in the
// database meanwhile, and without the hold the worker would send it again
// at once. Across a restart the hold is lost; receivers deduplicate by the
// event id (Idempotency-Key header / "id" field).
func (n *Notifier) writeBack(id int64, query string, args ...any) {
	_, err := n.db.Exec(query, args...)
	if err == nil {
		delete(n.held, id)
		return
	}
	n.log.Warn("notification outcome not saved; holding the row and retrying the write-back", "id", id, "error", err)
	n.held[id] = &writeback{query: query, args: args, tries: 1, next: time.Now().Add(writebackFirstRetry)}
}

// flushWritebacks retries held write-backs that are due (all of them when
// final, at shutdown).
func (n *Notifier) flushWritebacks(final bool) {
	for id, w := range n.held {
		if !final && time.Now().Before(w.next) {
			continue
		}
		if _, err := n.db.Exec(w.query, w.args...); err != nil {
			w.tries++
			d := writebackFirstRetry << min(w.tries, 10)
			if d > writebackMaxRetry {
				d = writebackMaxRetry
			}
			w.next = time.Now().Add(d)
			if final {
				n.log.Warn("notification outcome still not saved at shutdown; it may be sent again after restart (receivers can deduplicate by event id)", "id", id, "error", err)
			} else if w.tries%10 == 0 {
				n.log.Warn("notification outcome still not saved", "id", id, "tries", w.tries, "error", err)
			}
			continue
		}
		delete(n.held, id)
	}
}

// notHeld is the SQL condition excluding held rows.
func (n *Notifier) notHeld() (string, []any) {
	if len(n.held) == 0 {
		return "", nil
	}
	args := make([]any, 0, len(n.held))
	for id := range n.held {
		args = append(args, id)
	}
	return ` AND id NOT IN (?` + strings.Repeat(",?", len(args)-1) + `)`, args
}

// stripBody removes the message text from a stored payload.
func stripBody(payload string) (string, bool) {
	var e Event
	if err := json.Unmarshal([]byte(payload), &e); err != nil {
		return "{}", true
	}
	if e.Content == "" {
		return payload, false
	}
	e.Content = ""
	raw, _ := json.Marshal(e)
	return string(raw), true
}

// render is what channel receives for a queued event under the CURRENT
// privacy settings, whatever they were when the row was queued: an SMS
// whose stored body was purged, or hidden by an older include_body: false,
// gets its text again from the body source when the channel may now see
// it; then include_body / mask_codes apply (masking is idempotent).
func (n *Notifier) render(e Event, channel string, purged bool) Event {
	if e.Type != "sms" {
		return e
	}
	p := n.privacy(channel)
	if p.BodyIncluded() && (purged || e.BodyHidden) {
		e = n.refillBody(e)
	}
	return ApplyPrivacy(e, p)
}

// refillBody restores the text of an SMS notification from the body
// source; without one (or when the message is gone) the body stays hidden.
func (n *Notifier) refillBody(e Event) Event {
	if src := n.bodySource.Load(); src != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		content, ok := (*src)(ctx, e)
		cancel()
		if ok {
			e.Content, e.BodyHidden = content, false
			return e
		}
	}
	e.Content, e.BodyHidden = "", true
	return e
}

// reconcile brings queued rows in line with the current configuration at
// start-up: a pending row for a channel no longer configured is failed and
// its body dropped; a pending row's stored payload is reduced to what its
// channel may see now (a body include_body: false no longer allows is
// removed from the database, codes are masked). Bodies are never added
// here; render adds them back at delivery time when allowed.
func (n *Notifier) reconcile() error {
	rows, err := n.db.Query(`SELECT id, channel, payload FROM notify_outbox WHERE status='pending'`)
	if err != nil {
		return err
	}
	type row struct {
		id               int64
		channel, payload string
	}
	var todo []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.channel, &r.payload); err != nil {
			rows.Close()
			return err
		}
		todo = append(todo, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	configured := map[string]bool{}
	for _, c := range n.channels() {
		configured[c] = true
	}
	now := n.now().UnixMilli()
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, r := range todo {
		if !configured[r.channel] {
			payload, _ := stripBody(r.payload)
			_, err := n.db.Exec(`UPDATE notify_outbox SET status='failed', last_error=?, payload=?, body_purged=1, updated_at=? WHERE id=?`, "channel no longer configured", payload, now, r.id)
			keep(err)
			continue
		}
		var e Event
		if json.Unmarshal([]byte(r.payload), &e) != nil {
			continue
		}
		raw, err := json.Marshal(ApplyPrivacy(e, n.privacy(r.channel)))
		if err != nil || string(raw) == r.payload {
			continue
		}
		_, err = n.db.Exec(`UPDATE notify_outbox SET payload=? WHERE id=? AND status='pending'`, string(raw), r.id)
		keep(err)
	}
	return firstErr
}

// backoff is initial*2^(attempts-1) capped at max_backoff, plus up to 10%
// jitter so many queued rows do not retry in lockstep.
func (n *Notifier) backoff(attempts int) time.Duration {
	d := n.cfg.Retry.Initial
	for i := 1; i < attempts && d < n.cfg.Retry.MaxBackoff; i++ {
		d *= 2
	}
	if d > n.cfg.Retry.MaxBackoff {
		d = n.cfg.Retry.MaxBackoff
	}
	if jitter := int64(d / 10); jitter > 0 {
		d += time.Duration(rand.Int64N(jitter))
	}
	return d
}

func (n *Notifier) purge() {
	now := n.now()
	if !n.lastPurge.IsZero() && now.Sub(n.lastPurge) < time.Hour && now.After(n.lastPurge) {
		return
	}
	n.lastPurge = now
	if _, err := n.db.Exec(`DELETE FROM notify_outbox WHERE status IN ('sent','failed') AND updated_at < ?`, now.Add(-n.cfg.Retention).UnixMilli()); err != nil {
		n.log.Warn("notification outbox purge failed", "error", err)
	}
	// Rows finished by an older version still hold their text.
	rows, err := n.db.Query(`SELECT id, payload FROM notify_outbox WHERE status IN ('sent','failed') AND body_purged=0 LIMIT 1000`)
	if err != nil {
		n.log.Warn("notification outbox purge failed", "error", err)
		return
	}
	type row struct {
		id      int64
		payload string
	}
	var todo []row
	for rows.Next() {
		var r row
		if rows.Scan(&r.id, &r.payload) == nil {
			todo = append(todo, r)
		}
	}
	rows.Close()
	for _, r := range todo {
		payload, _ := stripBody(r.payload)
		_, _ = n.db.Exec(`UPDATE notify_outbox SET payload=?, body_purged=1 WHERE id=?`, payload, r.id)
	}
}

// Deliver sends e synchronously to every configured channel, bypassing the
// outbox (privacy settings still apply).
func (n *Notifier) Deliver(ctx context.Context, e Event) error {
	var errs []string
	for _, channel := range n.channels() {
		if err := n.deliverChannel(ctx, channel, ApplyPrivacy(e, n.privacy(channel))); err != nil {
			errs = append(errs, channel+": "+err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func (n *Notifier) deliverChannel(ctx context.Context, channel string, e Event) error {
	switch channel {
	case ChannelTelegram:
		t := n.cfg.Telegram
		if t == nil {
			return permanentError{errors.New("telegram is no longer configured")}
		}
		base := strings.TrimRight(t.APIBase, "/")
		if base == "" {
			base = "https://api.telegram.org"
		}
		form := url.Values{"chat_id": {t.ChatID}, "text": {e.Text()}, "disable_web_page_preview": {"true"}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/bot"+t.BotToken+"/sendMessage", strings.NewReader(form.Encode()))
		if err != nil {
			return permanentError{errors.New(redact(err.Error(), t.BotToken))}
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := n.do(req); err != nil {
			// Never include the bot token (part of the URL) in the error.
			return rewrap(err, redact(err.Error(), t.BotToken))
		}
		return nil
	case ChannelWebhook:
		w := n.cfg.Webhook
		if w == nil {
			return permanentError{errors.New("webhook is no longer configured")}
		}
		body, _ := json.Marshal(e)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
		if err != nil {
			return permanentError{err}
		}
		req.Header.Set("Content-Type", "application/json")
		if e.Key != "" {
			// Stable per event across retries and restarts (also the
			// body's "id"): a receiver can drop a repeat delivery.
			req.Header.Set("Idempotency-Key", e.Key)
			req.Header.Set("X-Vowifi-Event-Id", e.Key)
		}
		for k, v := range w.Headers {
			req.Header.Set(k, v)
		}
		return n.do(req)
	}
	return permanentError{fmt.Errorf("unknown channel %q", channel)}
}

type permanentError struct{ err error }

func (p permanentError) Error() string { return p.err.Error() }

func permanent(err error) bool { var p permanentError; return errors.As(err, &p) }

func rewrap(err error, text string) error {
	if permanent(err) {
		return permanentError{errors.New(text)}
	}
	return errors.New(text)
}

// do performs req. 4xx answers other than 408/425/429 are permanent (bad
// chat id, bad token, rejected payload): retrying cannot help.
func (n *Notifier) do(req *http.Request) error {
	resp, err := n.client.Do(req)
	if err != nil {
		// *url.Error quotes the full URL, which can carry a webhook secret
		// (or the bot token); keep only the operation and the cause.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return fmt.Errorf("%s: %w", uerr.Op, uerr.Err)
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 2 {
		return nil
	}
	err = fmt.Errorf("HTTP %d", resp.StatusCode)
	if resp.StatusCode/100 == 4 && resp.StatusCode != 408 && resp.StatusCode != 425 && resp.StatusCode != 429 {
		return permanentError{err}
	}
	return err
}

// ---- outbox administration (API / panel) ----

// List returns outbox rows newest first, optionally filtered by status.
func (n *Notifier) List(ctx context.Context, status string, limit int) ([]Item, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := n.db.QueryContext(ctx, `SELECT id, channel, event_key, event_type, sim, status, attempts, next_attempt_at, deadline_at, last_error, created_at, updated_at FROM notify_outbox WHERE (?='' OR status=?) ORDER BY id DESC LIMIT ?`, status, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Item{}
	for rows.Next() {
		var it Item
		var next, deadline, created, updated int64
		if err := rows.Scan(&it.ID, &it.Channel, &it.Key, &it.Type, &it.SIM, &it.Status, &it.Attempts, &next, &deadline, &it.LastError, &created, &updated); err != nil {
			return nil, err
		}
		if it.Status == StatusPending {
			it.NextAttemptAt = stamp(next)
		}
		it.Deadline, it.CreatedAt, it.UpdatedAt = stamp(deadline), stamp(created), stamp(updated)
		out = append(out, it)
	}
	return out, rows.Err()
}

// Stats counts outbox rows per status.
func (n *Notifier) Stats(ctx context.Context) (map[string]int, error) {
	out := map[string]int{StatusPending: 0, StatusSent: 0, StatusFailed: 0}
	rows, err := n.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM notify_outbox GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return nil, err
		}
		out[status] = count
	}
	return out, rows.Err()
}

// Retry re-queues a failed (or pending) row now with a fresh deadline and
// backoff; id 0 re-queues every failed row. It returns how many rows moved.
func (n *Notifier) Retry(ctx context.Context, id int64) (int64, error) {
	now := n.now()
	query := `UPDATE notify_outbox SET status='pending', attempts=0, next_attempt_at=?, deadline_at=?, updated_at=? WHERE `
	args := []any{now.UnixMilli(), now.Add(n.cfg.Retry.MaxAge).UnixMilli(), now.UnixMilli()}
	if id == 0 {
		query += `status='failed'`
	} else {
		query += `id=? AND status IN ('failed','pending')`
		args = append(args, id)
	}
	res, err := n.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	moved, _ := res.RowsAffected()
	if moved > 0 {
		n.kick()
	}
	return moved, nil
}

func stamp(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.RFC3339) }

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func redact(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "<redacted>")
}
