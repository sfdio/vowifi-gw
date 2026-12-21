package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/store"
)

type fakeSIM struct {
	mu       sync.Mutex
	actions  []string
	written  [][]byte
	downlink chan []byte
	busy     bool
	epoch    int64
}

func (f *fakeSIM) Status() json.RawMessage {
	return json.RawMessage(`{"sim":"sim1","phase":"ready","registered":true,"call_ready":true,"carrier":"example","epdg":"epdg.example.test"}`)
}
func (f *fakeSIM) Start() error { return nil }
func (f *fakeSIM) Stop() error  { return errors.New("not running") }
func (f *fakeSIM) CallAction(action, peer, digit string) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions = append(f.actions, action+":"+peer+digit)
	return f.Status(), nil
}
func (f *fakeSIM) SendSMS(_ context.Context, to, text string) (json.RawMessage, error) {
	return json.RawMessage(`{"message_id":"out-1","parts":1,"state":"accepted"}`), nil
}
func (f *fakeSIM) TestEgress(context.Context) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions = append(f.actions, "egress-test")
	return json.RawMessage(`{"proxy":"hk","state":"up","node":"hk-1","local_port":40001,"last_check":{"ok":true,"latency_ms":42}}`), nil
}
func (f *fakeSIM) AcquireAudio() (func(), bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.busy {
		return nil, false
	}
	f.busy = true
	return func() { f.mu.Lock(); f.busy = false; f.mu.Unlock() }, true
}
func (f *fakeSIM) ReadCallPCM(epoch int64) ([]byte, error) {
	f.mu.Lock()
	current := f.epoch
	f.mu.Unlock()
	if epoch != 0 && epoch != current {
		return nil, errors.New("call changed")
	}
	select {
	case frame := <-f.downlink:
		return frame, nil
	case <-time.After(20 * time.Millisecond):
		return nil, nil
	}
}
func (f *fakeSIM) WriteCallPCM(epoch int64, pcm []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if epoch != 0 && epoch != f.epoch {
		return errors.New("call changed")
	}
	f.written = append(f.written, pcm)
	return nil
}

func newServer(t *testing.T, cfg config.Web) (*httptest.Server, *fakeSIM, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "web.db"))
	if err != nil {
		t.Fatal(err)
	}
	sim := &fakeSIM{downlink: make(chan []byte, 4)}
	srv := httptest.NewServer(New(cfg, map[string]SIM{"sim1": sim}, []string{"sim1"}, st, slog.New(slog.NewTextHandler(io.Discard, nil))))
	t.Cleanup(func() { srv.Close(); _ = st.Close() })
	return srv, sim, st
}

func request(t *testing.T, method, url, body string, mutate func(*http.Request)) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	if mutate != nil {
		mutate(req)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, string(raw)
}

func TestAuth(t *testing.T) {
	srv, _, _ := newServer(t, config.Web{Token: "tok-fake", Username: "admin", Password: "pw-fake"})
	cases := []struct {
		name   string
		mutate func(*http.Request)
		url    string
		want   int
	}{
		{"no credentials", nil, "/api/status", 401},
		{"bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer tok-fake") }, "/api/status", 200},
		{"wrong bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer nope") }, "/api/status", 401},
		{"query token", nil, "/api/status?token=tok-fake", 200},
		{"basic", func(r *http.Request) { r.SetBasicAuth("admin", "pw-fake") }, "/api/status", 200},
		{"wrong basic", func(r *http.Request) { r.SetBasicAuth("admin", "x") }, "/api/status", 401},
		{"static page is public", nil, "/", 200},
	}
	for _, tc := range cases {
		resp, _ := request(t, "GET", srv.URL+tc.url, "", tc.mutate)
		if resp.StatusCode != tc.want {
			t.Errorf("%s: status=%d want %d", tc.name, resp.StatusCode, tc.want)
		}
		if tc.want == 401 && resp.Header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s: no Basic challenge", tc.name)
		}
	}
}

func TestAPI(t *testing.T) {
	srv, sim, st := newServer(t, config.Web{})
	resp, body := request(t, "GET", srv.URL+"/", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(body, "vowifid") {
		t.Fatalf("index: %d", resp.StatusCode)
	}
	resp, body = request(t, "GET", srv.URL+"/api/sims", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(body, `"call_ready":true`) {
		t.Fatalf("sims: %d %s", resp.StatusCode, body)
	}
	if resp, _ = request(t, "GET", srv.URL+"/api/status?sim=nope", "", nil); resp.StatusCode != 404 {
		t.Fatalf("unknown sim: %d", resp.StatusCode)
	}
	if resp, body = request(t, "POST", srv.URL+"/api/call", `{"action":"dial","peer":" +15550100001 "}`, nil); resp.StatusCode != 200 {
		t.Fatalf("dial: %d %s", resp.StatusCode, body)
	}
	if resp, _ = request(t, "POST", srv.URL+"/api/call", `{"action":"dial","bogus":1}`, nil); resp.StatusCode != 400 {
		t.Fatalf("unknown field accepted: %d", resp.StatusCode)
	}
	if sim.actions[0] != "dial:+15550100001" {
		t.Fatalf("actions=%v", sim.actions)
	}
	if resp, _ = request(t, "POST", srv.URL+"/api/sms", `{"to":"+15550100001","text":""}`, nil); resp.StatusCode != 400 {
		t.Fatalf("empty sms accepted: %d", resp.StatusCode)
	}
	if resp, body = request(t, "POST", srv.URL+"/api/sms", `{"to":"+15550100001","text":"hi"}`, nil); resp.StatusCode != 200 || !strings.Contains(body, "out-1") {
		t.Fatalf("sms: %d %s", resp.StatusCode, body)
	}
	if resp, _ = request(t, "POST", srv.URL+"/api/stop", "", nil); resp.StatusCode != 409 {
		t.Fatalf("stop error not surfaced: %d", resp.StatusCode)
	}
	_, _ = st.SaveSMS(context.Background(), store.SMS{SIM: "sim1", MessageID: "m1", Direction: "in", Peer: "+15550100002", Content: "<script>x</script>"})
	resp, body = request(t, "GET", srv.URL+"/api/sms?sim=sim1", "", nil)
	var list []store.SMS
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list) != 1 || list[0].Content != "<script>x</script>" {
		t.Fatalf("sms list=%s", body)
	}
	if resp, body = request(t, "GET", srv.URL+"/api/calls", "", nil); resp.StatusCode != 200 || strings.TrimSpace(body) != "[]" {
		t.Fatalf("calls=%s", body)
	}
	if resp, _ = request(t, "GET", srv.URL+"/api/egress/test", "", nil); resp.StatusCode == 200 {
		t.Fatalf("egress test must be POST: %d", resp.StatusCode)
	}
	if resp, body = request(t, "POST", srv.URL+"/api/egress/test?sim=sim1", "", nil); resp.StatusCode != 200 || !strings.Contains(body, `"local_port":40001`) {
		t.Fatalf("egress test: %d %s", resp.StatusCode, body)
	}
	if sim.actions[len(sim.actions)-1] != "egress-test" {
		t.Fatalf("egress test not dispatched: %v", sim.actions)
	}
}

func TestEgressTestNeedsAuth(t *testing.T) {
	srv, _, _ := newServer(t, config.Web{Token: "tok-fake"})
	if resp, _ := request(t, "POST", srv.URL+"/api/egress/test", "", nil); resp.StatusCode != 401 {
		t.Fatalf("unauthenticated egress test: %d", resp.StatusCode)
	}
}

func TestBoundAudioClosesOnCallChangeWithoutClientTraffic(t *testing.T) {
	srv, sim, _ := newServer(t, config.Web{})
	for _, value := range []string{"-1", "0", "bad", "1&epoch=2"} {
		resp, _ := request(t, "GET", srv.URL+"/api/audio?epoch="+value, "", nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid epoch %s accepted: %d", value, resp.StatusCode)
		}
	}
	sim.mu.Lock()
	sim.epoch = 7
	sim.mu.Unlock()
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/audio?sim=sim1&epoch=7"
	conn, _, _, err := ws.Dial(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	sim.downlink <- make([]byte, PCMFrameBytes)
	if _, _, err := wsutil.ReadServerData(conn); err != nil {
		t.Fatal(err)
	}
	sim.mu.Lock()
	sim.epoch++
	sim.mu.Unlock()
	if _, _, err := wsutil.ReadServerData(conn); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("idle client not closed on change: %v", err)
	}
}

func TestAudioWebSocket(t *testing.T) {
	srv, sim, _ := newServer(t, config.Web{Token: "tok-fake"})
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/audio?sim=sim1&token=tok-fake"
	conn, _, _, err := ws.Dial(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// A second client is refused while the first holds the bridge.
	if _, _, _, err := ws.Dial(context.Background(), url); err == nil {
		t.Fatal("second audio client accepted")
	}

	// Uplink: 1.5 frames then 0.5 frame -> exactly two 320-byte PCM frames.
	frame := make([]byte, 480)
	for i := range frame {
		frame[i] = byte(i)
	}
	if err := wsutil.WriteClientBinary(conn, frame); err != nil {
		t.Fatal(err)
	}
	if err := wsutil.WriteClientBinary(conn, make([]byte, 160)); err != nil {
		t.Fatal(err)
	}
	// Downlink: one frame from the core reaches the browser.
	down := make([]byte, 320)
	down[0], down[319] = 0x11, 0x22
	sim.downlink <- down
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	data, op, err := wsutil.ReadServerData(conn)
	if err != nil || op != ws.OpBinary || len(data) != 320 || data[0] != 0x11 || data[319] != 0x22 {
		t.Fatalf("downlink op=%v len=%d err=%v", op, len(data), err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		sim.mu.Lock()
		n := len(sim.written)
		var first []byte
		if n > 0 {
			first = sim.written[0]
		}
		sim.mu.Unlock()
		if n == 2 {
			if len(first) != 320 || first[1] != 1 || first[319] != byte(319%256) {
				t.Fatal("uplink frame corrupted")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("uplink frames=%d", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Ping is answered (control frames share the writer with the PCM pump).
	if err := wsutil.WriteClientMessage(conn, ws.OpPing, []byte("p")); err != nil {
		t.Fatal(err)
	}
}

func TestWidebandSocketRateAndFallback(t *testing.T) {
	srv, sim, _ := newServer(t, config.Web{})
	for _, rate := range []string{"", "16001", "16000&rate=8000"} {
		resp, _ := request(t, "GET", srv.URL+"/api/audio?rate="+rate, "", nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid rate %s accepted: %d", rate, resp.StatusCode)
		}
	}
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/audio?sim=sim1&rate=16000"
	conn, _, _, err := ws.Dial(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	for _, n := range []int{320, 640, 320} {
		frame := make([]byte, n)
		frame[n-1] = 73
		sim.downlink <- frame
		data, op, err := wsutil.ReadServerData(conn)
		if err != nil || op != ws.OpBinary || len(data) != 640 || data[639] != 73 {
			t.Fatalf("downlink from %d bytes: len=%d err=%v", n, len(data), err)
		}
	}
	for _, size := range []int{320, 320} {
		if err := wsutil.WriteClientBinary(conn, make([]byte, size)); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		sim.mu.Lock()
		n := len(sim.written)
		ok := n == 1 && len(sim.written[0]) == 640
		sim.mu.Unlock()
		if ok {
			break
		}
		if n > 0 || time.Now().After(deadline) {
			t.Fatalf("expected one complete 640-byte frame, got %d frames", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
