package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/sms"
	"github.com/sfdio/vowifi-gw/internal/store"
)

type submissionSIM struct {
	fakeSIM
	attempts atomic.Int32
}

func (s *submissionSIM) SendSMS(ctx context.Context, to, text string) (json.RawMessage, error) {
	s.attempts.Add(1)
	if text == "timeout" {
		return nil, errors.New("timeout")
	}
	if text == "offline" && s.attempts.Load() == 1 {
		return nil, sms.NotSubmitted(errors.New("IMS is not ready"))
	}
	return s.fakeSIM.SendSMS(ctx, to, text)
}

func TestSubmissionRetryAfterIMSRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "submissions.db")
	sim := &submissionSIM{}
	send := func(text string) *httptest.ResponseRecorder {
		st, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		h := New(config.Web{}, map[string]SIM{"a": sim}, []string{"a"}, st, slog.Default())
		req := httptest.NewRequest("POST", "/api/sms?sim=a", strings.NewReader(`{"to":"123","text":"`+text+`"}`))
		req.Header.Set("Idempotency-Key", "retry")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	if w := send("offline"); w.Code != 502 || !strings.Contains(w.Body.String(), `"submitted":false`) || !strings.Contains(w.Body.String(), `"retryable":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := send("different"); w.Code != 409 {
		t.Fatal("changed payload was allowed", w.Code)
	}
	if w := send("offline"); w.Code != 200 || w.Header().Get("Idempotency-Replayed") != "" {
		t.Fatal("retry was not sent", w.Code, w.Body.String())
	}
	if w := send("offline"); w.Code != 200 || w.Header().Get("Idempotency-Replayed") != "true" || sim.attempts.Load() != 2 {
		t.Fatal("replay dispatched another SMS", w.Code)
	}
}

func TestSubmissionReplayAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "submissions.db")
	sim := &submissionSIM{}
	send := func(h http.Handler, id, key, text string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/sms?sim="+id, strings.NewReader(`{"to":"123","text":"`+text+`"}`))
		req.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	for pass := range 2 {
		st, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		h := New(config.Web{}, map[string]SIM{"a": sim, "b": sim}, []string{"a", "b"}, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if pass == 0 {
			if w := send(h, "a", "invalid key", "hi"); w.Code != 400 {
				t.Fatal(w.Code)
			}
			if w := send(h, "a", "k1", "hi"); w.Code != 200 {
				t.Fatal(w.Body.String())
			}
			if w := send(h, "a", "k2", "timeout"); w.Code != 502 {
				t.Fatal(w.Code)
			}
		} else {
			if w := send(h, "a", "k1", "hi"); w.Code != 200 || w.Header().Get("Idempotency-Replayed") != "true" || !strings.Contains(w.Body.String(), "out-1") {
				t.Fatal(w.Body.String())
			}
			if w := send(h, "a", "k1", "changed"); w.Code != 409 {
				t.Fatal(w.Code)
			}
			if w := send(h, "a", "k2", "timeout"); w.Code != 409 {
				t.Fatal(w.Code)
			}
			if w := send(h, "b", "k1", "hi"); w.Code != 200 {
				t.Fatal(w.Code)
			}
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if n := sim.attempts.Load(); n != 3 {
		t.Fatalf("got %d actual sends, want 3", n)
	}
}
