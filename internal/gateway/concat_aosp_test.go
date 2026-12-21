package gateway

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/store"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *syncBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *syncBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// A part waiting on disk at a restart is stored incomplete at its timeout
// by the sweeper's own deadline timer, without a new part arriving and
// long before the periodic tick (concat_timeout/4, at most a minute).
func TestConcatSweeperDeadlineAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "restart.db")
	ctx := context.Background()
	received := time.Date(2026, 5, 6, 7, 8, 0, 0, time.UTC)
	func() {
		st, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		p := store.SMSPart{SIM: "sim1", MessageID: "q1", Sender: "+15550100009", Content: "Quebec-1 ", At: received.Format(time.RFC3339), RefBits: 8, Ref: 40, Total: 2, Seq: 1, LockingShift: -1, SingleShift: -1}
		if _, err := st.SaveSMSPart(ctx, p, received, nil); err != nil {
			t.Fatal(err)
		}
	}()
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// The process comes back 300 ms before the part's 1 h timeout.
	boot := received.Add(time.Hour - 300*time.Millisecond)
	start := time.Now()
	clock := func() time.Time { return boot.Add(time.Since(start)) }
	s := NewSession(config.SIM{ID: "sim1"}, Deps{Store: st, Clock: clock, ConcatTimeout: time.Hour, SuperviseEvery: time.Hour, Recovery: config.Recovery{Disabled: true},
		Factory: func(h mobilecore.Host) Engine { return &fakeEngine{host: h} }})
	defer s.Close()
	for time.Since(start) < 5*time.Second {
		list, err := st.ListSMS(ctx, "sim1", 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) > 0 {
			if len(list) != 1 || list[0].Content != store.IncompleteMarker+"Quebec-1 "+store.MissingPartMarker {
				t.Fatalf("stored %+v", list)
			}
			if since := time.Since(start); since < 250*time.Millisecond {
				t.Fatalf("stored %s after boot, before the timeout", since)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("part on disk at the restart not stored at its timeout")
}

// A part with the reference and sequence number of a waiting part but other
// text replaces it (as on Android); the displaced part is kept as its own
// incomplete message, and the gateway logs that.
func TestStoreSMSReplacedPartIsLogged(t *testing.T) {
	logs := &syncBuffer{}
	st, err := store.Open(filepath.Join(t.TempDir(), "gw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	engine := &fakeEngine{}
	s := NewSession(config.SIM{ID: "sim1"}, Deps{Store: st, Log: slog.New(slog.NewTextHandler(logs, nil)), SuperviseEvery: time.Hour, Recovery: config.Recovery{Disabled: true},
		Factory: func(h mobilecore.Host) Engine { engine.host = h; return engine }})
	defer s.Close()
	for _, e := range []string{
		partEvent("r1-old", 8, 41, 2, 1, "Romeo-old "),
		partEvent("r1-new", 8, 41, 2, 1, "Romeo-new "),
		partEvent("r2", 8, 41, 2, 2, "two"),
	} {
		if err := engine.host.StoreSMS(e); err != nil {
			t.Fatal(err)
		}
	}
	list, _ := st.ListSMS(context.Background(), "sim1", 0)
	if len(list) != 2 || list[0].Content != "Romeo-new two" || list[1].Content != store.IncompleteMarker+"Romeo-old "+store.MissingPartMarker {
		t.Fatalf("messages %+v", list)
	}
	if out := logs.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "replaced=r1-old") {
		t.Fatalf("replacement not logged: %s", out)
	}
}
