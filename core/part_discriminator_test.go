package mobilecore

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/store"
)

// Use the real core decoder and SMS event generator. Forward the same
// fields as gateway.StoreSMS to the SQLite store. Only the first parts
// have equal decoded text; they differ in one unambiguous attribute.
func additionalPartPair(t *testing.T, byKind bool) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "pair.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 9, 6, 0, 1, 0, 0, time.UTC)
	host := &fakeHost{store: func(raw string) error {
		var e struct {
			ID       string `json:"message_id"`
			Sender   string `json:"sender"`
			Kind     string `json:"sender_kind"`
			Content  string `json:"content"`
			At       string `json:"at"`
			Bits     int    `json:"concat_ref_bits"`
			Ref      int    `json:"concat_reference"`
			Total    int    `json:"concat_total"`
			Seq      int    `json:"concat_sequence"`
			Alphabet string `json:"concat_alphabet"`
			Payload  string `json:"concat_payload"`
		}
		if err := json.Unmarshal([]byte(raw), &e); err != nil {
			return err
		}
		payload, err := hex.DecodeString(e.Payload)
		if err != nil {
			return err
		}
		p := store.SMSPart{SIM: "sim1", MessageID: e.ID, Sender: e.Sender, SenderKind: e.Kind, Content: e.Content, At: e.At, RefBits: e.Bits, Ref: e.Ref, Total: e.Total, Seq: e.Seq, Alphabet: e.Alphabet, Payload: payload, LockingShift: -1, SingleShift: -1}
		res, err := st.SaveSMSPart(ctx, p, now, nil)
		t.Logf("senderKey=%q encoding=%s seq=%d text=%q id=%.12s inserted=%v", store.SenderKey(p.Sender, p.SenderKind), p.Alphabet, p.Seq, p.Content, e.ID, res.Inserted)
		return err
	}}
	engine := NewEngine(host)
	for _, in := range []struct {
		second    bool
		seq, text byte
	}{{false, 1, 'A'}, {true, 1, 'A'}, {false, 2, 'X'}, {true, 2, 'Y'}} {
		tpdu := ucs2Deliver(42, 2, in.seq, []byte{0, in.text})
		if byKind {
			// Short code 88 versus alphanumeric "88" in GSM-7.
			if in.second {
				tpdu = append([]byte{0x40, 4, 0xd0, 0x38, 0x1c}, tpdu[5:]...)
			} else {
				tpdu = append([]byte{0x40, 2, 0x81, 0x88}, tpdu[5:]...)
			}
		} else if in.second {
			tpdu = gsm7Deliver(42, 2, in.seq, []byte{in.text})
		}
		m, ok, err := decodeIncomingSMS(tpdu)
		if err != nil || !ok || m.Content != string(in.text) || m.ConcatReference != 42 || m.ConcatReferenceBits != 8 || !m.HasTimestamp {
			t.Fatalf("decode %+v err=%v", m, err)
		}
		if byKind && (m.Sender != "88" || (m.SenderKind == store.SenderAlphanumeric) != in.second) {
			t.Fatalf("wrong sender: %+v", m)
		}
		if !byKind && (m.ConcatAlphabet == "gsm7") != in.second {
			t.Fatalf("wrong alphabet: %+v", m)
		}
		if err := engine.storeIncomingSMSMessage(ctx, cardConfig{ICCID: "local-test"}, m); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := st.ListSMS(ctx, "sim1", 10)
	if err != nil {
		t.Fatal(err)
	}
	open, err := st.OpenSMSParts(ctx, "sim1")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, m := range rows {
		got[m.Content] = true
	}
	if len(rows) != 2 || !got["AX"] || !got["AY"] || open != 0 {
		t.Fatalf("want AX and AY, got %v, open parts=%d", got, open)
	}
}

func TestAdditionalSameDigitsDifferentSenderTypes(t *testing.T) { additionalPartPair(t, true) }
func TestAdditionalSamePrefixDifferentAlphabets(t *testing.T)   { additionalPartPair(t, false) }
