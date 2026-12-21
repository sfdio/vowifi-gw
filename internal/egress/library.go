package egress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
)

// maxSubscriptionBytes bounds a subscription download.
const maxSubscriptionBytes = 4 << 20

// ParseSubscription decodes a subscription body: base64 of newline-separated
// share links (plain text lists are accepted too). Lines that do not parse
// are skipped and reported in skipped; it is an error when no node remains.
// Duplicate node names get a " #2", " #3"... suffix.
func ParseSubscription(body []byte) (nodes []*Node, skipped []string, err error) {
	text := strings.TrimSpace(string(body))
	if !strings.Contains(text, "://") {
		decoded, err := decodeBase64(text)
		if err != nil {
			return nil, nil, errors.New("subscription is neither base64 nor a list of share links")
		}
		text = string(decoded)
	}
	seen := map[string]int{}
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		node, err := ParseLink(line)
		if err != nil {
			// Report the line number and reason only: the line holds secrets.
			skipped = append(skipped, fmt.Sprintf("line %d: %v", i+1, err))
			continue
		}
		seen[node.Name]++
		if n := seen[node.Name]; n > 1 {
			node.Name = fmt.Sprintf("%s #%d", node.Name, n)
		}
		nodes = append(nodes, node)
	}
	if len(nodes) == 0 {
		if len(skipped) > 0 {
			return nil, skipped, fmt.Errorf("subscription has no usable node (%s)", skipped[0])
		}
		return nil, nil, errors.New("subscription is empty")
	}
	return nodes, skipped, nil
}

type libEntry struct {
	cfg       config.Proxy
	nodes     []*Node
	fetched   time.Time // last successful download in this process
	retryAt   time.Time
	backoff   time.Duration
	lastError string
	fetching  sync.Mutex
}

// Library resolves proxies entries to nodes and keeps subscriptions fresh.
// It is shared by all SIMs.
type Library struct {
	dir    string
	client *http.Client
	log    *slog.Logger
	now    func() time.Time

	mu      sync.Mutex
	entries map[string]*libEntry
}

// NewLibrary parses every single-link entry up front (so a bad link fails
// at startup) and loads cached subscription bodies from dataDir.
func NewLibrary(proxies []config.Proxy, dataDir string, log *slog.Logger) (*Library, error) {
	if log == nil {
		log = slog.Default()
	}
	l := &Library{
		dir:     filepath.Join(dataDir, "egress", "subscriptions"),
		client:  &http.Client{Timeout: 30 * time.Second},
		log:     log,
		now:     time.Now,
		entries: map[string]*libEntry{},
	}
	for _, p := range proxies {
		entry := &libEntry{cfg: p}
		switch p.Kind() {
		case "socks5", "link":
			node, err := ParseLink(p.URL)
			if err != nil {
				return nil, fmt.Errorf("proxy %s: %w", p.Name, err)
			}
			if node.Name == net.JoinHostPort(node.Server, strconv.Itoa(node.Port)) {
				node.Name = p.Name // link had no label of its own
			}
			entry.nodes = []*Node{node}
		case "subscription":
			if raw, err := os.ReadFile(l.cachePath(p.Name)); err == nil {
				if nodes, _, err := ParseSubscription(raw); err == nil {
					entry.nodes = nodes
				}
			}
		}
		l.entries[p.Name] = entry
	}
	return l, nil
}

func (l *Library) cachePath(name string) string { return filepath.Join(l.dir, name+".txt") }

// Nodes returns the nodes of a proxies entry, refreshing a subscription
// when it is stale. A failed refresh falls back to the last good list (from
// memory or the on-disk cache) and only errors when there is none.
func (l *Library) Nodes(ctx context.Context, name string) ([]*Node, error) {
	l.mu.Lock()
	entry := l.entries[name]
	l.mu.Unlock()
	if entry == nil {
		return nil, fmt.Errorf("unknown proxy %q", name)
	}
	if entry.cfg.Kind() != "subscription" {
		return entry.nodes, nil
	}
	entry.fetching.Lock()
	defer entry.fetching.Unlock()
	now := l.now()
	if !entry.retryAt.IsZero() && now.Before(entry.retryAt) {
		if len(entry.nodes) == 0 {
			return nil, fmt.Errorf("subscription %s: %s", name, entry.lastError)
		}
		return entry.nodes, nil
	}
	if !entry.retryAt.IsZero() || entry.fetched.IsZero() || now.Sub(entry.fetched) >= entry.cfg.Refresh {
		if err := l.refresh(ctx, entry); err != nil {
			if len(entry.nodes) == 0 {
				return nil, fmt.Errorf("subscription %s: %w", name, err)
			}
			l.log.Warn("subscription refresh failed; using last good list", "proxy", name, "error", err)
		}
	}
	return entry.nodes, nil
}

// Refresh forces a subscription download now.
func (l *Library) Refresh(ctx context.Context, name string) error {
	l.mu.Lock()
	entry := l.entries[name]
	l.mu.Unlock()
	if entry == nil {
		return fmt.Errorf("unknown proxy %q", name)
	}
	if entry.cfg.Kind() != "subscription" {
		return nil
	}
	entry.fetching.Lock()
	defer entry.fetching.Unlock()
	return l.refresh(ctx, entry)
}

func (l *Library) refresh(ctx context.Context, entry *libEntry) error {
	// All SIMs sharing this entry share one retry schedule. A failed download
	// must neither advance the success timestamp nor erase cached nodes.
	if err := l.download(ctx, entry); err != nil {
		entry.lastError = err.Error()
		entry.backoff = min(5*time.Minute, max(30*time.Second, 2*entry.backoff))
		entry.retryAt = l.now().Add(entry.backoff)
		return err
	}
	entry.fetched = l.now()
	entry.lastError = ""
	entry.retryAt = time.Time{}
	entry.backoff = 0
	return nil
}

func (l *Library) download(ctx context.Context, entry *libEntry) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, entry.cfg.URL, nil)
	if err != nil {
		return errors.New("invalid subscription URL")
	}
	req.Header.Set("User-Agent", "vowifid (sing-box)")
	resp, err := l.client.Do(req)
	if err != nil {
		// url.Error repeats the URL, which may embed a token.
		return errors.New("download failed: " + redactURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSubscriptionBytes+1))
	if err != nil {
		return errors.New("download failed: " + redactURLError(err))
	}
	if len(body) > maxSubscriptionBytes {
		return errors.New("subscription larger than 4 MiB")
	}
	nodes, skipped, err := ParseSubscription(body)
	if err != nil {
		return err
	}
	if len(skipped) > 0 {
		l.log.Warn("subscription lines skipped", "proxy", entry.cfg.Name, "count", len(skipped), "first", skipped[0])
	}
	entry.nodes = nodes
	if err := writePrivate(l.cachePath(entry.cfg.Name), body); err != nil {
		l.log.Warn("subscription cache not written", "proxy", entry.cfg.Name, "error", err)
	}
	return nil
}

func redactURLError(err error) string {
	var ue interface{ Unwrap() error }
	if errors.As(err, &ue) {
		if inner := ue.Unwrap(); inner != nil {
			return inner.Error()
		}
	}
	return "request error"
}

// SubscriptionInfo describes a subscription's refresh state for the status API.
type SubscriptionInfo struct {
	FetchedAt *time.Time `json:"fetched_at,omitempty"`
	RetryAt   *time.Time `json:"retry_at,omitempty"`
	Error     string     `json:"error,omitempty"`
	Nodes     int        `json:"nodes"`
}

// Info returns refresh state for a subscription entry (nil for others).
func (l *Library) Info(name string) *SubscriptionInfo {
	l.mu.Lock()
	entry := l.entries[name]
	l.mu.Unlock()
	if entry == nil || entry.cfg.Kind() != "subscription" {
		return nil
	}
	if !entry.fetching.TryLock() {
		return &SubscriptionInfo{Error: "refreshing"}
	}
	defer entry.fetching.Unlock()
	info := &SubscriptionInfo{Error: entry.lastError, Nodes: len(entry.nodes)}
	if !entry.fetched.IsZero() {
		at := entry.fetched.UTC()
		info.FetchedAt = &at
	}
	if !entry.retryAt.IsZero() {
		at := entry.retryAt.UTC()
		info.RetryAt = &at
	}
	return info
}

// writePrivate writes data with mode 0600 (directories 0700), atomically.
func writePrivate(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Validate checks every proxies entry and SIM egress selection in cfg
// without starting anything: share links must parse and be convertible for
// the configured cores. Subscriptions are only checked for syntax.
func Validate(cfg *config.Config) error {
	lib, err := NewLibrary(cfg.Proxies, cfg.DataDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return err
	}
	for _, sim := range cfg.SIMs {
		if sim.Egress == nil {
			continue
		}
		entry := lib.entries[sim.Egress.Proxy]
		if entry.cfg.Kind() == "subscription" {
			continue
		}
		node := entry.nodes[0]
		if sel := sim.Egress.Node; sel != "auto" && sel != node.Name {
			return fmt.Errorf("sim %s: egress.node %q does not match proxy %s (a single link has one node; use auto)", sim.ID, sel, entry.cfg.Name)
		}
		if err := nodeUsable(node, cfg.Egress.Xray != ""); err != nil {
			return fmt.Errorf("sim %s: proxy %s: %w", sim.ID, entry.cfg.Name, err)
		}
	}
	return nil
}

// nodeUsable reports whether node can be run with the configured cores.
func nodeUsable(node *Node, xray bool) error {
	if !SupportsUDP(node) {
		return fmt.Errorf("%s cannot carry UDP", node.Protocol)
	}
	if NeedsXray(node, xray) {
		if !xray {
			return errors.New("this node needs Xray-core (set egress.xray)")
		}
		_, err := XrayOutbound(node, OutboundTag)
		return err
	}
	if node.Protocol == "socks" && node.Username == "" && node.Password == "" {
		return nil // used directly
	}
	_, err := SingBoxOutbound(node, OutboundTag)
	return err
}
