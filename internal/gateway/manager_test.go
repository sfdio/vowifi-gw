package gateway

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/sfdio/vowifi-gw/internal/proxy"
	"github.com/sfdio/vowifi-gw/internal/store"
)

func TestBuildISIMAutoOverrides(t *testing.T) {
	y := BuildISIMAutoOverrides("", "310", "280", true, "310280229159884@private.att.net", "sip:310280229159884@one.att.net")
	if !strings.Contains(y, `"310/280"`) || !strings.Contains(y, "ims_identity_source: auto") {
		t.Fatalf("unexpected ISIM auto override YAML:\n%s", y)
	}
	// Custom YAML wins
	custom := "carrier_overrides:\n  \"310/280\":\n    ims_identity_source: isim\n"
	if got := BuildISIMAutoOverrides(custom, "310", "280", true, "a@b.c", "sip:a@b.c"); got != custom {
		t.Fatalf("expected custom YAML preserved, got %q", got)
	}
	// Non-ISIM card emits nothing
	if got := BuildISIMAutoOverrides("", "234", "087", false, "", ""); got != "" {
		t.Fatalf("expected empty YAML for non-ISIM card, got %q", got)
	}
}

func TestStoreSMSIdempotencyAndCallLifecycle(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "gw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	line, err := st.CreateLine(store.Line{Name: "RP", MCC: "310", MNC: "280"})
	if err != nil {
		t.Fatal(err)
	}
	pxMgr := proxy.NewManager(st, t.TempDir(), "nonexistent", nil)
	mgr := NewManager(st, nil, pxMgr, nil)
	rt := &lineRuntime{
		mgr:    mgr,
		lineID: line.ID,
		line:   line,
		status: LineStatus{LineID: line.ID},
	}

	ev := `{"type":"sms","message_id":"abc123","sender":"+18005550199","content":"Hello","at":"2026-12-23T12:00:00Z"}`
	if err := rt.StoreSMS(ev); err != nil {
		t.Fatal(err)
	}
	if err := rt.StoreSMS(ev); err != nil {
		t.Fatal(err)
	}
	msgs, err := st.ListMessages(line.ID, 10)
	if err != nil || len(msgs) != 1 || msgs[0].Body != "Hello" {
		t.Fatalf("expected 1 deduped message, got %+v err=%v", msgs, err)
	}

	rt.OnEvent(`{"type":"status","phase":"ready","registered":true,"call":{"state":"outgoing","direction":"outgoing","peer":"+18002428478","call_id":"c1","codec":"AMR"}}`)
	rt.OnEvent(`{"type":"status","phase":"ready","registered":true,"call":{"state":"active","direction":"outgoing","peer":"+18002428478","call_id":"c1","codec":"AMR"}}`)
	rt.OnEvent(`{"type":"status","phase":"ready","registered":true,"call":{"state":"ended","direction":"outgoing","peer":"+18002428478","call_id":"c1","codec":"AMR"}}`)

	calls, err := st.ListCalls(line.ID, 10)
	if err != nil || len(calls) != 1 || calls[0].State != "ended" || calls[0].AnsweredAt == nil || calls[0].EndedAt == nil {
		t.Fatalf("unexpected CDRs: %+v err=%v", calls, err)
	}
}
