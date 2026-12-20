// Package notify sends incoming SMS / call notifications to Telegram and a
// generic webhook. Sends are asynchronous and never block the core callback.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
)

// Event is what gets delivered.
type Event struct {
	Type    string `json:"type"` // "sms" or "call"
	SIM     string `json:"sim"`
	Peer    string `json:"peer"`
	Content string `json:"content,omitempty"`
	State   string `json:"state,omitempty"`
	At      string `json:"at"`
}

// Text renders a human-readable message.
func (e Event) Text() string {
	switch e.Type {
	case "sms":
		return fmt.Sprintf("📩 [%s] SMS from %s\n%s", e.SIM, e.Peer, e.Content)
	case "call":
		return fmt.Sprintf("📞 [%s] incoming call from %s", e.SIM, e.Peer)
	}
	return fmt.Sprintf("[%s] %s %s", e.SIM, e.Type, e.Peer)
}

// Notifier fans out events.
type Notifier struct {
	cfg    config.Notify
	client *http.Client
	queue  chan Event
	log    *slog.Logger
}

// New starts the delivery worker; Close stops it.
func New(cfg config.Notify, log *slog.Logger) *Notifier {
	n := &Notifier{cfg: cfg, client: &http.Client{Timeout: 15 * time.Second}, queue: make(chan Event, 64), log: log}
	go n.run()
	return n
}

func (n *Notifier) Enabled() bool { return n != nil && (n.cfg.Telegram != nil || n.cfg.Webhook != nil) }

// Send queues an event, dropping it if the queue is full.
func (n *Notifier) Send(e Event) {
	if !n.Enabled() {
		return
	}
	if e.At == "" {
		e.At = time.Now().UTC().Format(time.RFC3339)
	}
	select {
	case n.queue <- e:
	default:
		n.log.Warn("notification queue full; dropping event", "type", e.Type)
	}
}

func (n *Notifier) Close() { close(n.queue) }

func (n *Notifier) run() {
	for e := range n.queue {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		if err := n.Deliver(ctx, e); err != nil {
			n.log.Warn("notification failed", "type", e.Type, "error", err)
		}
		cancel()
	}
}

// Deliver sends e synchronously to every configured sink.
func (n *Notifier) Deliver(ctx context.Context, e Event) error {
	var errs []string
	if t := n.cfg.Telegram; t != nil {
		base := strings.TrimRight(t.APIBase, "/")
		if base == "" {
			base = "https://api.telegram.org"
		}
		form := url.Values{"chat_id": {t.ChatID}, "text": {e.Text()}, "disable_web_page_preview": {"true"}}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/bot"+t.BotToken+"/sendMessage", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := n.do(req); err != nil {
			// Never include the bot token (part of the URL) in the error.
			errs = append(errs, "telegram: "+redact(err.Error(), t.BotToken))
		}
	}
	if w := n.cfg.Webhook; w != nil {
		body, _ := json.Marshal(e)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range w.Headers {
			req.Header.Set(k, v)
		}
		if err := n.do(req); err != nil {
			errs = append(errs, "webhook: "+err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func (n *Notifier) do(req *http.Request) error {
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func redact(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "<redacted>")
}
