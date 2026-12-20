package gateway

import (
	"context"
	"fmt"
	"io"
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

func partEvent(id string, bits, ref, total, seq int, content string) string {
	return fmt.Sprintf(`{"type":"sms","message_id":%q,"sender":"+15550100001","content":%q,"at":"2026-01-02T03:04:0%dZ","concat_reference":%d,"concat_total":%d,"concat_sequence":%d,"concat_ref_bits":%d}`, id, content, seq, ref, total, seq, bits)
}

func TestStoreSMSReassemblesMultipart(t *testing.T) {
	_, engine, st := newTestSession(t, config.SIM{ID: "sim1", Transport: config.Transport{Type: "at", Device: "/dev/null"}})
	ctx := context.Background()
	events := []string{
		partEvent("b", 16, 513, 2, 2, "界"),
		partEvent("a", 16, 513, 2, 1, "你好世"),
		partEvent("b", 16, 513, 2, 2, "界"), // retransmission after completion
	}
	for i, e := range events {
		if err := engine.host.StoreSMS(e); err != nil {
			t.Fatalf("event %d: %v", i, err)
		}
		list, _ := st.ListSMS(ctx, "sim1", 0)
		if i == 0 && len(list) != 0 {
			t.Fatal("a lone part was stored as a message")
		}
	}
	list, _ := st.ListSMS(ctx, "sim1", 0)
	if len(list) != 1 || list[0].Content != "你好世界" {
		t.Fatalf("messages %+v", list)
	}
	// A single-part message (total 1) is stored directly.
	if err := engine.host.StoreSMS(partEvent("c", 8, 1, 1, 1, "solo")); err != nil {
		t.Fatal(err)
	}
	if list, _ = st.ListSMS(ctx, "sim1", 0); len(list) != 2 {
		t.Fatalf("messages %+v", list)
	}
	// Bad metadata never withholds the acknowledgement (the network would
	// retransmit forever): the text is kept as a standalone message.
	if err := engine.host.StoreSMS(partEvent("d", 8, 1, 2, 3, "x")); err != nil {
		t.Fatalf("invalid part rejected: %v", err)
	}
	if list, _ = st.ListSMS(ctx, "sim1", 0); len(list) != 3 || list[0].Content != "x" && list[1].Content != "x" && list[2].Content != "x" {
		t.Fatalf("messages %+v", list)
	}
}

func TestConcatSweeperStoresIncompleteAfterTimeout(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "gw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var mu sync.Mutex
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	engine := &fakeEngine{}
	s := NewSession(config.SIM{ID: "sim1"}, Deps{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: clock, ConcatTimeout: 40 * time.Millisecond,
		Factory: func(h mobilecore.Host) Engine { engine.host = h; return engine }})
	defer s.Close()
	if err := engine.host.StoreSMS(partEvent("p1", 8, 9, 3, 1, "first ")); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	now = now.Add(time.Second) // well past the 40ms timeout
	mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		list, _ := st.ListSMS(context.Background(), "sim1", 0)
		if len(list) == 1 {
			if !strings.HasPrefix(list[0].Content, store.IncompleteMarker) || !strings.Contains(list[0].Content, "first ") {
				t.Fatalf("incomplete message %q", list[0].Content)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("sweeper never stored the incomplete message")
}

func TestStoreSMSJoinsRawPayloadAcrossParts(t *testing.T) {
	_, engine, st := newTestSession(t, config.SIM{ID: "sim1", Transport: config.Transport{Type: "at", Device: "/dev/null"}})
	// UCS-2 "Hi😀!" with the surrogate pair split between parts; the core's
	// own per-part texts lack the emoji.
	events := []string{
		`{"type":"sms","message_id":"u1","sender":"+15550100001","content":"Hi","at":"2026-01-02T03:04:00Z","concat_reference":9,"concat_total":2,"concat_sequence":1,"concat_ref_bits":8,"concat_alphabet":"ucs2","concat_payload":"00480069d83d"}`,
		`{"type":"sms","message_id":"u2","sender":"tel:+15550100001","content":"!","at":"2026-01-02T03:04:00Z","concat_reference":9,"concat_total":2,"concat_sequence":2,"concat_ref_bits":8,"concat_alphabet":"ucs2","concat_payload":"de000021"}`,
	}
	for _, e := range events {
		if err := engine.host.StoreSMS(e); err != nil {
			t.Fatal(err)
		}
	}
	list, _ := st.ListSMS(context.Background(), "sim1", 0)
	if len(list) != 1 || list[0].Content != "Hi\U0001F600!" {
		t.Fatalf("messages %+v", list)
	}
}
