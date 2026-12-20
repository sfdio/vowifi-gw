package notify

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/sfdio/vowifi-gw/internal/config"
)

func TestDeliverTelegramAndWebhook(t *testing.T) {
	var mu sync.Mutex
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got[r.URL.Path] = string(body)
		got[r.URL.Path+"#auth"] = r.Header.Get("X-Auth")
		mu.Unlock()
	}))
	defer srv.Close()
	n := New(config.Notify{
		Telegram: &config.Telegram{BotToken: "123:fake", ChatID: "42", APIBase: srv.URL},
		Webhook:  &config.Webhook{URL: srv.URL + "/hook", Headers: map[string]string{"X-Auth": "fake"}},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer n.Close()
	err := n.Deliver(context.Background(), Event{Type: "sms", SIM: "sim1", Peer: "+15550100001", Content: "hi"})
	if err != nil {
		t.Fatal(err)
	}
	form, _ := url.ParseQuery(got["/bot123:fake/sendMessage"])
	if form.Get("chat_id") != "42" || !strings.Contains(form.Get("text"), "+15550100001") {
		t.Fatalf("telegram form=%v", form)
	}
	var hook Event
	if err := json.Unmarshal([]byte(got["/hook"]), &hook); err != nil || hook.Content != "hi" || got["/hook#auth"] != "fake" {
		t.Fatalf("webhook=%q err=%v", got["/hook"], err)
	}
}

func TestDeliverErrorRedactsToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	n := New(config.Notify{Telegram: &config.Telegram{BotToken: "999:secret-fake", ChatID: "1", APIBase: srv.URL}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer n.Close()
	err := n.Deliver(context.Background(), Event{Type: "call", SIM: "s", Peer: "p"})
	if err == nil || strings.Contains(err.Error(), "secret-fake") {
		t.Fatalf("err=%v", err)
	}
}
