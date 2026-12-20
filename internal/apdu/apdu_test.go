package apdu

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// scripted is a fake card: each step checks the expected command and returns
// a canned response. Values are synthetic, not taken from any real card.
type scripted struct {
	t     *testing.T
	steps []step
	sent  [][]byte
	close int
}

type step struct {
	want string // expected command hex ("" = any)
	resp string // response hex
	err  error
}

func (s *scripted) Transmit(_ context.Context, command []byte) ([]byte, error) {
	s.sent = append(s.sent, append([]byte(nil), command...))
	if len(s.steps) == 0 {
		s.t.Fatalf("unexpected command %X", command)
	}
	next := s.steps[0]
	s.steps = s.steps[1:]
	if next.want != "" && !strings.EqualFold(next.want, hex.EncodeToString(command)) {
		s.t.Fatalf("command=%X, want %s", command, next.want)
	}
	if next.err != nil {
		return nil, next.err
	}
	raw, _ := hex.DecodeString(next.resp)
	return raw, nil
}

func (s *scripted) Close() error { s.close++; return nil }

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestExchangeStatusWordChaining(t *testing.T) {
	tests := []struct {
		name    string
		command string
		steps   []step
		want    string
		wantErr bool
	}{
		{name: "plain 9000", command: "00A40004023F00", steps: []step{{want: "00A40004023F00", resp: "9000"}}, want: "9000"},
		{name: "61xx GET RESPONSE", command: "00A4040410A0000000871002FFFFFFFF8903000000",
			steps: []step{{resp: "6120"}, {want: "00C0000020", resp: strings.Repeat("AB", 32) + "9000"}},
			want:  strings.Repeat("AB", 32) + "9000"},
		{name: "61xx chained twice accumulates", command: "008800812210" + strings.Repeat("11", 16) + "10" + strings.Repeat("22", 16) + "00",
			steps: []step{{resp: "61FF"}, {want: "00C00000FF", resp: strings.Repeat("01", 255) + "6105"}, {want: "00C0000005", resp: "0203040506" + "9000"}},
			want:  strings.Repeat("01", 255) + "0203040506" + "9000"},
		{name: "6Cxx corrected length", command: "00B0000000",
			steps: []step{{want: "00B0000000", resp: "6C0A"}, {want: "00B000000A", resp: "00112233445566778899" + "9000"}},
			want:  "00112233445566778899" + "9000"},
		{name: "6Cxx then 61xx", command: "00B2010400",
			steps: []step{{resp: "6C1C"}, {want: "00B201041C", resp: "6104"}, {want: "00C0000004", resp: "DEADBEEF9000"}},
			want:  "DEADBEEF9000"},
		{name: "9Fxx GSM class keeps A0", command: "A0A40000027F20",
			steps: []step{{resp: "9F16"}, {want: "A0C0000016", resp: strings.Repeat("00", 22) + "9000"}},
			want:  strings.Repeat("00", 22) + "9000"},
		{name: "logical channel kept in GET RESPONSE", command: "01A4040407A000000087100400",
			steps: []step{{resp: "6110"}, {want: "01C0000010", resp: strings.Repeat("CC", 16) + "9000"}},
			want:  strings.Repeat("CC", 16) + "9000"},
		{name: "proprietary class GET RESPONSE uses 0X", command: "80F2000000",
			steps: []step{{resp: "6102"}, {want: "00C0000002", resp: "AAAA9000"}},
			want:  "AAAA9000"},
		{name: "error status word is final", command: "00A40004026F07", steps: []step{{resp: "6A82"}}, want: "6A82"},
		{name: "transport error", command: "00A40004026F07", steps: []step{{err: errors.New("io")}}, wantErr: true},
		{name: "endless 61xx is bounded", command: "00B0000000", steps: func() []step {
			out := make([]step, maxContinuations)
			for i := range out {
				out[i] = step{resp: "6101"}
			}
			return out
		}(), wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			card := &scripted{t: t, steps: tc.steps}
			got, err := Exchange(context.Background(), card, mustHex(t, tc.command))
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v", err)
			}
			if !tc.wantErr && !strings.EqualFold(hex.EncodeToString(got), tc.want) {
				t.Fatalf("response=%X, want %s", got, tc.want)
			}
			if !tc.wantErr && len(card.steps) != 0 {
				t.Fatalf("%d scripted steps unused", len(card.steps))
			}
		})
	}
}

func TestStripCase4LeAndWithLe(t *testing.T) {
	cases := []struct{ in, strip, le string }{
		{"00B0000000", "00B0000000", "00B000000A"},                 // case 2
		{"00A40004023F00", "00A40004023F00", "00A40004023F000A"},   // case 3
		{"00A40004023F0000", "00A40004023F00", "00A40004023F000A"}, // case 4
		{"00700000", "00700000", "007000000A"},                     // case 1
	}
	for _, tc := range cases {
		in := mustHex(t, tc.in)
		if got := StripCase4Le(in); !strings.EqualFold(hex.EncodeToString(got), tc.strip) {
			t.Errorf("StripCase4Le(%s)=%X", tc.in, got)
		}
		if got := withLe(in, 0x0a); !strings.EqualFold(hex.EncodeToString(got), tc.le) {
			t.Errorf("withLe(%s)=%X", tc.in, got)
		}
	}
}

func TestBridgeBatch(t *testing.T) {
	t.Run("batch with chaining", func(t *testing.T) {
		card := &scripted{t: t, steps: []step{{want: "00A40004023F00", resp: "6118"}, {want: "00C0000018", resp: strings.Repeat("62", 24) + "9000"}, {want: "00B0000000", resp: "6C02"}, {want: "00B0000002", resp: "12349000"}}}
		bridge := NewBridge(func() (Transport, error) { return card, nil }, 3)
		out, err := bridge.ExchangeJSON(context.Background(), `{"commands":["00A40004023F00","00B0000000"],"generation":3}`)
		if err != nil {
			t.Fatal(err)
		}
		var decoded struct{ Responses []string }
		if err := json.Unmarshal([]byte(out), &decoded); err != nil {
			t.Fatal(err)
		}
		if len(decoded.Responses) != 2 || decoded.Responses[1] != "12349000" || !strings.HasSuffix(decoded.Responses[0], "9000") {
			t.Fatalf("responses=%v", decoded.Responses)
		}
	})
	t.Run("stale generation rejected", func(t *testing.T) {
		bridge := NewBridge(func() (Transport, error) { t.Fatal("must not open"); return nil, nil }, 3)
		if _, err := bridge.ExchangeJSON(context.Background(), `{"commands":["00A40004023F00"],"generation":2}`); !errors.Is(err, ErrStaleGeneration) {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("error status aborts but keeps final SW", func(t *testing.T) {
		card := &scripted{t: t, steps: []step{{resp: "9000"}, {resp: "6A82"}}}
		bridge := NewBridge(func() (Transport, error) { return card, nil }, 1)
		out, err := bridge.ExchangeJSON(context.Background(), `{"commands":["00A40004023F00","00A40004026F07","00B0000000"],"generation":1}`)
		if err != nil {
			t.Fatal(err)
		}
		if out != `{"responses":["9000","6A82","6A82"]}` {
			t.Fatalf("out=%s", out)
		}
		if len(card.sent) != 2 {
			t.Fatalf("batch continued after error: %d commands sent", len(card.sent))
		}
	})
	t.Run("transport error resets and reopens, payload not in error", func(t *testing.T) {
		opens := 0
		card := &scripted{t: t, steps: []step{{err: errors.New("reader gone")}, {resp: "9000"}}}
		bridge := NewBridge(func() (Transport, error) { opens++; return card, nil }, 1)
		_, err := bridge.ExchangeJSON(context.Background(), `{"commands":["0088008122101122334455"],"generation":1}`)
		if err == nil || strings.Contains(strings.ToUpper(err.Error()), "1122334455") {
			t.Fatalf("err=%v", err)
		}
		if card.close != 1 {
			t.Fatal("transport not closed after error")
		}
		if _, err := bridge.ExchangeJSON(context.Background(), `{"commands":["00A40004023F00"],"generation":1}`); err != nil || opens != 2 {
			t.Fatalf("reopen err=%v opens=%d", err, opens)
		}
	})
	t.Run("malformed request", func(t *testing.T) {
		bridge := NewBridge(nil, 0)
		for _, req := range []string{`nope`, `{"commands":["zz"],"generation":0}`, `{"commands":["00"],"generation":0}`} {
			if _, err := bridge.ExchangeJSON(context.Background(), req); err == nil {
				t.Errorf("accepted %q", req)
			}
		}
	})
}

func TestChannelTransport(t *testing.T) {
	if got := ChannelCLA(0x00, 2); got != 0x02 {
		t.Errorf("CLA 00 ch2=%02X", got)
	}
	if got := ChannelCLA(0x80, 1); got != 0x81 {
		t.Errorf("CLA 80 ch1=%02X", got)
	}
	if got := ChannelCLA(0x00, 5); got != 0x41 {
		t.Errorf("CLA 00 ch5=%02X", got)
	}
	if got := ChannelCLA(0xA0, 1); got != 0xA0 {
		t.Errorf("CLA A0 ch1=%02X", got)
	}
	card := &scripted{t: t, steps: []step{
		{want: "0070000001", resp: "019000"},
		{want: "01A4040407A000000087100400", resp: "6110"},
		{want: "01C0000010", resp: strings.Repeat("CC", 16) + "9000"},
		{want: "0070800100", resp: "9000"},
	}}
	ch := &ChannelTransport{Inner: card}
	if _, err := Exchange(context.Background(), ch, mustHex(t, "00A4040407A000000087100400")); err != nil {
		t.Fatal(err)
	}
	if err := ch.Close(); err != nil || card.close != 1 {
		t.Fatalf("close err=%v", err)
	}
}

func TestParseCSIM(t *testing.T) {
	cases := []struct {
		line    string
		want    string
		wantErr bool
	}{
		{`+CSIM: 4,"9000"`, "9000", false},
		{`+CSIM: 8,"12349000"`, "12349000", false},
		{`+CSIM:4,9000`, "9000", false},
		{`+CSIM: 6,"9000"`, "", true},
		{`+CSIM: 4,"ZZ00"`, "", true},
		{`+CSIM: 2,"90"`, "", true},
		{`+CPIN: READY`, "", true},
	}
	for _, tc := range cases {
		got, err := ParseCSIM(tc.line)
		if (err != nil) != tc.wantErr || (!tc.wantErr && !strings.EqualFold(hex.EncodeToString(got), tc.want)) {
			t.Errorf("ParseCSIM(%q)=%X,%v", tc.line, got, err)
		}
		if err != nil && strings.Contains(err.Error(), "ZZ00") {
			t.Errorf("error leaks payload: %v", err)
		}
	}
	if got := FormatCSIM(mustHex(t, "00A40004023F00")); got != `AT+CSIM=14,"00A40004023F00"` {
		t.Errorf("FormatCSIM=%s", got)
	}
}

func TestATTransportWithFakeModem(t *testing.T) {
	var gotCommands []string
	modem := newFakeSerial(func(cmd string) string {
		gotCommands = append(gotCommands, cmd)
		switch {
		case cmd == "ATE0":
			return "ATE0\r\r\nOK\r\n" // echo still on for this command
		case cmd == `AT+CSIM=14,"00A40004023F00"`:
			return "\r\n+CSIM: 4,\"6119\"\r\n\r\nOK\r\n"
		case cmd == `AT+CSIM=10,"00C0000019"`:
			return "\r\n+CPIN: READY\r\n\r\n+CSIM: 54,\"" + strings.Repeat("AB", 25) + "9000\"\r\n\r\nOK\r\n"
		case strings.HasPrefix(cmd, "AT+CSIM=12"):
			return "\r\n+CME ERROR: 3\r\n"
		}
		return "\r\nERROR\r\n"
	})
	at, err := NewATTransport(context.Background(), modem, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer at.Close()
	response, err := Exchange(context.Background(), at, mustHex(t, "00A40004023F00"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(response, mustHex(t, strings.Repeat("AB", 25)+"9000")) {
		t.Fatalf("response=%X", response)
	}
	if _, err := at.Transmit(context.Background(), mustHex(t, "008800812210")); err == nil || !strings.Contains(err.Error(), "CME ERROR") {
		t.Fatalf("CME error not surfaced: %v", err)
	}
	if len(gotCommands) != 4 {
		t.Fatalf("commands=%q", gotCommands)
	}
}

func TestATTransportStripLeAndTimeout(t *testing.T) {
	modem := newFakeSerial(func(cmd string) string {
		switch cmd {
		case "ATE0":
			return "\r\nOK\r\n"
		case `AT+CSIM=14,"00A40004023F00"`:
			return "\r\n+CSIM: 4,\"9000\"\r\nOK\r\n"
		}
		return "" // no answer: forces timeout
	})
	at, err := NewATTransport(context.Background(), modem, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer at.Close()
	at.StripLe = true
	if _, err := at.Transmit(context.Background(), mustHex(t, "00A40004023F0000")); err != nil {
		t.Fatalf("case-4 Le not stripped: %v", err)
	}
	at.timeout = 50e6 // 50 ms
	if _, err := at.Transmit(context.Background(), mustHex(t, "00B0000000")); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err=%v", err)
	}
}
