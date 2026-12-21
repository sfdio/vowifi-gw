//go:build strictconcat

package gateway

// Gateway tests of the hold of the previous reassembly model, removed with
// it (multipart SMS now follow the Android model and are completed as soon
// as every part is present). Kept, adapted only where they referred to
// removed settings or fields; run with
//
//	go test -tags strictconcat ./internal/gateway/
//
// where they are expected to FAIL. See README section "已知限制".

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
)

// ---- from concat_hold_test.go ----
// A multipart SMS whose parts are further apart than the part spread is
// held; the session sweeps when the hold ends instead of waiting for the
// sweeper's next tick, and the message is stored complete.
func TestStoreSMSHeldMultipartCompletesAfterHold(t *testing.T) {
	_, engine, st := newTestSession(t, config.SIM{ID: "sim1", Transport: config.Transport{Type: "at", Device: "/dev/null"}})
	// st.SetConcatSettle(-1, time.Second) (removed with the previous model)
	event := func(id string, seq int, text, at string) string {
		return fmt.Sprintf(`{"type":"sms","message_id":%q,"sender":"+15550100001","content":%q,"at":%q,"concat_reference":77,"concat_total":2,"concat_sequence":%d,"concat_ref_bits":8}`, id, text, at, seq)
	}
	for _, e := range []string{event("h1", 1, "held ", "2026-01-02T03:04:00Z"), event("h2", 2, "message", "2026-01-02T03:05:30Z")} {
		if err := engine.host.StoreSMS(e); err != nil {
			t.Fatal(err)
		}
	}
	if list, _ := st.ListSMS(context.Background(), "sim1", 0); len(list) != 0 {
		t.Fatalf("completed before the hold: %+v", list)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		list, _ := st.ListSMS(context.Background(), "sim1", 0)
		if len(list) == 1 {
			if list[0].Content != "held message" {
				t.Fatalf("stored %q", list[0].Content)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("held message not stored after its hold")
}
