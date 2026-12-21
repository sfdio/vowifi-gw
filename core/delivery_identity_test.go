package mobilecore

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/store"
)

// An 8-bit and a 16-bit UDH can use the same numeric reference. Both
// messages start with 'A' in the same second, then end in different text.
func TestEdgeReferenceWidthSurvivesCoreAndStore(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "messages.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ts := time.Date(2026, 9, 6, 0, 0, 0, 0, time.UTC)
	host := &fakeHost{store: func(raw string) error {
		var e struct {
			ID      string `json:"message_id"`
			Sender  string `json:"sender"`
			Kind    string `json:"sender_kind"`
			Content string `json:"content"`
			At      string `json:"at"`
			Bits    int    `json:"concat_ref_bits"`
			Ref     int    `json:"concat_reference"`
			Total   int    `json:"concat_total"`
			Seq     int    `json:"concat_sequence"`
		}
		if err := json.Unmarshal([]byte(raw), &e); err != nil {
			return err
		}
		p := store.SMSPart{SIM: "sim1", MessageID: e.ID, Sender: e.Sender, SenderKind: e.Kind, Content: e.Content, At: e.At, RefBits: e.Bits, Ref: e.Ref, Total: e.Total, Seq: e.Seq}
		res, err := st.SaveSMSPart(ctx, p, ts, nil)
		t.Logf("width=%d seq=%d inserted=%v", e.Bits, e.Seq, res.Inserted)
		return err
	}}
	engine := NewEngine(host)
	for _, in := range []struct {
		bits      int
		seq, text byte
	}{{8, 1, 'A'}, {16, 1, 'A'}, {8, 2, 'X'}, {16, 2, 'Y'}} {
		tpdu := ucs2Deliver(42, 2, in.seq, []byte{0, in.text})
		if in.bits == 16 {
			tpdu = []byte{0x40, 3, 0x81, 0x88, 0xf8, 0, 8, 0x62, 0x90, 0x60, 0, 0, 0, 0, 9, 6, 8, 4, 0, 42, 2, in.seq, 0, in.text}
		}
		m, ok, err := decodeIncomingSMS(tpdu)
		if err != nil || !ok || m.ConcatReferenceBits != in.bits || m.ConcatReference != 42 || m.Content != string(in.text) {
			t.Fatalf("decode: %+v %v", m, err)
		}
		if err = engine.storeIncomingSMSMessage(ctx, cardConfig{ICCID: "local-test"}, m); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := st.ListSMS(ctx, "sim1", 10)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, m := range rows {
		got[m.Content] = true
	}
	if len(rows) != 2 || !got["AX"] || !got["AY"] {
		t.Fatalf("want AX and AY, got %v", got)
	}
}
