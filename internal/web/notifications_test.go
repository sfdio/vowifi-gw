package web

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/notify"
	"github.com/sfdio/vowifi-gw/internal/store"
)

func TestNotificationsAPIListsAndRetries(t *testing.T) {
	var ok atomic.Bool
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ok.Load() {
			w.WriteHeader(http.StatusForbidden) // permanent: fails at once
		}
	}))
	defer hook.Close()
	st, err := store.Open(filepath.Join(t.TempDir(), "web.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	n, err := notify.New(config.Notify{Webhook: &config.Webhook{URL: hook.URL}, Retry: config.Retry{Initial: 10 * time.Millisecond, MaxBackoff: 20 * time.Millisecond, MaxAge: time.Hour}}, st.DB(), log, notify.Options{Poll: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	srv := httptest.NewServer(New(config.Web{Token: "tok-fake"}, map[string]SIM{"sim1": &fakeSIM{}}, []string{"sim1"}, st, log).WithNotifications(n))
	defer srv.Close()
	auth := func(r *http.Request) { r.Header.Set("Authorization", "Bearer tok-fake") }

	if resp, _ := request(t, "GET", srv.URL+"/api/notifications", "", nil); resp.StatusCode != 401 {
		t.Fatalf("unauthenticated list: %d", resp.StatusCode)
	}
	_ = n.Send(notify.Event{Key: "sms:sim1:m1", Type: "sms", SIM: "sim1", Peer: "+15550100001", Content: "secret body"})
	var list struct {
		Stats map[string]int `json:"stats"`
		Items []notify.Item  `json:"items"`
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, body := request(t, "GET", srv.URL+"/api/notifications?status=failed", "", auth)
		if err := json.Unmarshal([]byte(body), &list); err != nil {
			t.Fatal(body)
		}
		if len(list.Items) == 1 {
			if strings.Contains(body, "secret body") {
				t.Fatal("API exposes the notification body")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no failed row: %s", body)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if list.Stats["failed"] != 1 || list.Items[0].LastError == "" || list.Items[0].Channel != "webhook" {
		t.Fatalf("list %+v", list)
	}
	if resp, _ := request(t, "GET", srv.URL+"/api/notifications?status=bogus", "", auth); resp.StatusCode != 400 {
		t.Fatalf("bad status filter: %d", resp.StatusCode)
	}
	if resp, _ := request(t, "POST", srv.URL+"/api/notifications/retry", `{}`, auth); resp.StatusCode != 400 {
		t.Fatalf("empty retry: %d", resp.StatusCode)
	}
	ok.Store(true)
	resp, body := request(t, "POST", srv.URL+"/api/notifications/retry", `{"id":`+jsonInt(list.Items[0].ID)+`}`, auth)
	if resp.StatusCode != 200 || !strings.Contains(body, `"requeued":1`) {
		t.Fatalf("retry: %d %s", resp.StatusCode, body)
	}
	for {
		_, body := request(t, "GET", srv.URL+"/api/notifications?status=sent", "", auth)
		_ = json.Unmarshal([]byte(body), &list)
		if len(list.Items) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("retry never delivered: %s", body)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func jsonInt(v int64) string { raw, _ := json.Marshal(v); return string(raw) }
