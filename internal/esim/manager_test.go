package esim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"github.com/sfdio/vowifi-gw/internal/pcsc"
)

func TestParseActivationCode(t *testing.T) {
	ac, err := ParseActivationCode("  lpa:1$rsp.example.com$MATCH-1234$1.2.3$1  ")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ac.SMDP != "rsp.example.com" || ac.MatchingID != "MATCH-1234" || ac.OID != "1.2.3" || !ac.ConfirmationCodeRequired {
		t.Fatalf("unexpected parsed fields: %+v", ac)
	}
	if ac.ActivationCode != "LPA:1$rsp.example.com$MATCH-1234$1.2.3$1" {
		t.Fatalf("unexpected normalized activation code: %s", ac.ActivationCode)
	}

	for _, bad := range []string{"", "https://example.com", "LPA:1$$MATCH", "LPA:1$-evil$MATCH", "LPA:1$a$b\nc"} {
		if _, err := ParseActivationCode(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func makeQRPNG(t *testing.T, text string) []byte {
	t.Helper()
	w := qrcode.NewQRCodeWriter()
	img, err := w.Encode(text, gozxing.BarcodeFormat_QR_CODE, 256, 256, nil)
	if err != nil {
		t.Fatalf("encode QR failed: %v", err)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png encode failed: %v", err)
	}
	return buf.Bytes()
}

func TestDecodeQRImage(t *testing.T) {
	pngBytes := makeQRPNG(t, "LPA:1$smdp.test.org$ABC-DEF-999")
	ac, err := DecodeQRImage(pngBytes)
	if err != nil {
		t.Fatalf("DecodeQRImage failed: %v", err)
	}
	if ac.SMDP != "smdp.test.org" || ac.MatchingID != "ABC-DEF-999" {
		t.Fatalf("unexpected QR activation code: %+v", ac)
	}

	badPNG := makeQRPNG(t, "https://not-an-esim.example")
	if _, err := DecodeQRImage(badPNG); err == nil || !strings.Contains(err.Error(), "not-an-esim") {
		t.Fatalf("expected descriptive error for non-LPA QR, got: %v", err)
	}
}

func TestParseLPACOutput(t *testing.T) {
	ndjson := strings.Join([]string{
		`{"type":"progress","payload":{"code":0,"message":"es9p_initiate_authentication","data":"rsp.test"}}`,
		`{"type":"lpa","payload":{"code":0,"message":"success","data":{"seqNumber":42}}}`,
	}, "\n")
	data, prog, err := parseLPACOutput([]byte(ndjson), nil, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(prog) != 1 || !strings.Contains(prog[0], "es9p_initiate_authentication") {
		t.Fatalf("unexpected progress: %v", prog)
	}
	if !strings.Contains(string(data), `"seqNumber":42`) {
		t.Fatalf("unexpected data: %s", string(data))
	}

	errJSON := `{"type":"lpa","payload":{"code":-1,"message":"euicc_init","data":null}}`
	if _, _, err := parseLPACOutput([]byte(errJSON), nil, nil); err == nil || !strings.Contains(err.Error(), "euicc_init") {
		t.Fatalf("expected euicc_init error, got %v", err)
	}
}

type fakePCSCBackend struct {
	readers []pcsc.RawReader
}

func (f *fakePCSCBackend) Available() bool { return true }
func (f *fakePCSCBackend) ListReaders(context.Context) ([]pcsc.RawReader, error) {
	return f.readers, nil
}
func (f *fakePCSCBackend) Open(context.Context, string) (pcsc.Card, error) {
	return nil, pcsc.ErrNoCard
}

type fakeProxyResolver struct{}

func (fakeProxyResolver) SOCKS5URLByID(id string) (string, string, error) {
	if id == "px-us" {
		return "socks5h://127.0.0.1:24001", "US Node", nil
	}
	return "", "direct", nil
}

type fakeLineCoord struct {
	mu      sync.Mutex
	stopped []string
	resumed []string
}

func (f *fakeLineCoord) ActiveLinesForReader(port, _ string) []string {
	if port == "1-9" {
		return []string{"line-1"}
	}
	return nil
}

func (f *fakeLineCoord) StopLinesForReader(port, _ string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if port == "1-9" {
		f.stopped = append(f.stopped, "line-1")
		return []string{"line-1"}
	}
	return nil
}

func (f *fakeLineCoord) ResumeLines(_ context.Context, ids []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resumed = append(f.resumed, ids...)
}

func TestManagerWithFakeLPAC(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "lpac.log")
	scriptPath := filepath.Join(dir, "fake-lpac.sh")
	script := `#!/bin/sh
if [ "$1" = "version" ]; then
  echo '{"type":"lpa","payload":{"code":0,"message":"success","data":"2.3.0"}}'
  exit 0
fi
if [ "$1 $2" = "driver apdu" ]; then
  echo '{"type":"lpa","payload":{"code":0,"message":"success","data":[{"env":"0","name":"Other Reader 00 00"},{"env":"1","name":"Alcor Link AK9563 00 00"}]}}'
  exit 0
fi
printf 'ARGS=%s | APDU=%s | HTTP=%s | IFID=%s | DRV=%s | ISDR=%s | PROXY=%s | ALL=%s\n' "$*" "$LPAC_APDU" "$LPAC_HTTP" "$LPAC_APDU_PCSC_DRV_IFID" "$LPAC_APDU_PCSC_DRV_NAME" "$LPAC_CUSTOM_ISD_R_AID" "$http_proxy" "$ALL_PROXY" >> "` + logFile + `"
case "$1 $2" in
  "chip info")
    echo '{"type":"lpa","payload":{"code":0,"message":"success","data":{"eidValue":"89049032000000000000000000000001","EuiccConfiguredAddresses":{"defaultDpAddress":"rsp.default","rootDsAddress":"lpa.ds.gsma.com"},"EUICCInfo2":{"profileVersion":"2.2.0","svn":"2.3.0","euiccFirmwareVer":"1.2.3","sasAcreditationNumber":"TEST","extCardResource":{"freeNonVolatileMemory":123456,"freeVolatileMemory":4096}}}}}'
    ;;
  "profile list")
    echo '{"type":"lpa","payload":{"code":0,"message":"success","data":[{"iccid":"8944110000000000001","isdpAid":"A0000005591010FFFFFFFF8900001000","profileState":"enabled","profileNickname":"Main","serviceProviderName":"TestCarrier","profileName":"Test","iconType":"none","icon":"","profileClass":"operational"}]}}'
    ;;
  "notification list")
    echo '{"type":"lpa","payload":{"code":0,"message":"success","data":[{"seqNumber":9,"profileManagementOperation":"install","notificationAddress":"rsp.test","iccid":"8944110000000000001"}]}}'
    ;;
  "profile download")
    echo '{"type":"progress","payload":{"code":0,"message":"es9p_authenticate_client","data":"rsp.test"}}'
    echo '{"type":"lpa","payload":{"code":0,"message":"success","data":{"seqNumber":12,"iccid":"8944110000000000002"}}}'
    ;;
  *)
    echo '{"type":"lpa","payload":{"code":0,"message":"success","data":null}}'
    ;;
esac
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	pcscSvc := pcsc.NewWithBackend(&fakePCSCBackend{
		readers: []pcsc.RawReader{{Name: "Alcor Link AK9563 00 00", Index: 0, USBPath: "1-9", CardPresent: true}},
	})
	coord := &fakeLineCoord{}
	mgr := NewManager(pcscSvc, fakeProxyResolver{}, coord, scriptPath, nil)

	st := mgr.Status()
	if !st.Available || st.Version != "2.3.0" {
		t.Fatalf("unexpected status: %+v", st)
	}

	// Overview
	ov, err := mgr.Overview(context.Background(), Target{ReaderPort: "1-9"})
	if err != nil {
		t.Fatalf("Overview failed: %v", err)
	}
	if ov.Chip.EID != "89049032000000000000000000000001" || ov.Chip.FreeNonVolatile != 123456 {
		t.Fatalf("unexpected chip: %+v", ov.Chip)
	}
	if len(ov.Profiles) != 1 || len(ov.Notifications) != 1 || len(ov.ActiveLines) != 1 {
		t.Fatalf("unexpected overview counts: profiles=%d notifs=%d active=%d", len(ov.Profiles), len(ov.Notifications), len(ov.ActiveLines))
	}

	// Download with proxy + auto notification
	t.Setenv("http_proxy", "http://should-be-stripped:8888")
	dlRes, err := mgr.Download(context.Background(), DownloadRequest{
		Target:                  Target{ReaderPort: "1-9"},
		ActivationCode:          "LPA:1$rsp.test$MATCH-01",
		ProxyID:                 "px-us",
		AutoProcessNotification: true,
	})
	if err != nil {
		t.Fatalf("Download failed: %v", err)
	}
	if !dlRes.OK || len(dlRes.SuspendedLines) != 1 {
		t.Fatalf("unexpected download result: %+v", dlRes)
	}
	var parsed map[string]any
	_ = json.Unmarshal(dlRes.Data, &parsed)
	if parsed["iccid"] != "8944110000000000002" {
		t.Fatalf("unexpected download data: %s", string(dlRes.Data))
	}

	// Enable/Disable/Nickname/Delete/Notify
	if _, err := mgr.EnableProfile(context.Background(), Target{ReaderPort: "1-9"}, "8944110000000000001", true); err != nil {
		t.Fatalf("Enable failed: %v", err)
	}
	if _, err := mgr.SetNickname(context.Background(), Target{ReaderPort: "1-9"}, "8944110000000000001", "MySIM"); err != nil {
		t.Fatalf("Nickname failed: %v", err)
	}
	if _, err := mgr.DeleteProfile(context.Background(), Target{ReaderPort: "1-9"}, "8944110000000000001", "", false); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	seq := uint64(9)
	if _, err := mgr.RemoveNotifications(context.Background(), Target{ReaderPort: "1-9"}, &seq, false); err != nil {
		t.Fatalf("RemoveNotifications failed: %v", err)
	}

	logBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	logs := string(logBytes)
	if !strings.Contains(logs, "PROXY=socks5h://127.0.0.1:24001") {
		t.Fatalf("expected socks5h proxy in download call, logs:\n%s", logs)
	}
	if strings.Contains(logs, "should-be-stripped") {
		t.Fatalf("inherited http_proxy was not stripped, logs:\n%s", logs)
	}
	if !strings.Contains(logs, "ARGS=notification process -r 12") {
		t.Fatalf("expected auto notification process for seq 12, logs:\n%s", logs)
	}
	if !strings.Contains(logs, "IFID=1") || !strings.Contains(logs, "DRV=Alcor Link AK9563 00 00") {
		t.Fatalf("expected both LPAC_APDU_PCSC_DRV_IFID=1 and LPAC_APDU_PCSC_DRV_NAME, logs:\n%s", logs)
	}
	if !strings.Contains(logs, "ARGS=profile enable 8944110000000000001 1") {
		t.Fatalf("expected enable call, logs:\n%s", logs)
	}
	if !strings.Contains(logs, "ARGS=profile nickname 8944110000000000001 MySIM") {
		t.Fatalf("expected nickname call, logs:\n%s", logs)
	}
	if !strings.Contains(logs, "ARGS=profile delete 8944110000000000001") {
		t.Fatalf("expected delete call, logs:\n%s", logs)
	}
}

type matcherLineCoord struct {
	mu      sync.Mutex
	stopped []string
	resumed []string
	matched []string
}

func (f *matcherLineCoord) ActiveLinesForReader(port, _ string) []string {
	if port == "1-9" {
		return []string{"line-a"}
	}
	return nil
}

func (f *matcherLineCoord) StopLinesForReader(port, _ string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if port == "1-9" {
		f.stopped = append(f.stopped, "line-a")
		return []string{"line-a"}
	}
	return nil
}

func (f *matcherLineCoord) ResumeLines(_ context.Context, ids []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resumed = append(f.resumed, ids...)
}

func (f *matcherLineCoord) ResumeMatchingLinesForReader(_ context.Context, port, _, iccid string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.matched = append(f.matched, port+":"+iccid)
	return []string{"line-b"}
}

func TestFailedOperationDoesNotLeaveLineStopped(t *testing.T) {
	// 1. Unavailable lpac must fail preflight before pausing any line.
	for _, action := range []string{"disable", "delete"} {
		t.Run("unavailable_"+action, func(t *testing.T) {
			c := &fakeLineCoord{}
			mgr := NewManager(nil, nil, c, filepath.Join(t.TempDir(), "missing-lpac"), nil)
			var err error
			if action == "disable" {
				_, err = mgr.DisableProfile(context.Background(), Target{ReaderPort: "1-9"}, "89000000000000000001", true)
			} else {
				_, err = mgr.DeleteProfile(context.Background(), Target{ReaderPort: "1-9"}, "89000000000000000001", "", false)
			}
			if err == nil {
				t.Fatal("expected unavailable lpac error")
			}
			c.mu.Lock()
			stopped := len(c.stopped)
			c.mu.Unlock()
			if stopped != 0 {
				t.Fatalf("expected 0 stopped lines on preflight failure, got %d", stopped)
			}
		})
	}

	// 2. Failing lpac execution after pause must trigger matched resume recovery.
	dir := t.TempDir()
	failScript := filepath.Join(dir, "fail-lpac.sh")
	body := `#!/bin/sh
if [ "$1" = "version" ]; then
  echo '{"type":"lpa","payload":{"code":0,"message":"success","data":"2.3.0"}}'
  exit 0
fi
if [ "$1 $2" = "driver apdu" ]; then
  echo '{"type":"lpa","payload":{"code":0,"message":"success","data":[{"env":"0","name":"Reader 00 00"}]}}'
  exit 0
fi
echo '{"type":"lpa","payload":{"code":-1,"message":"simulated_failure","data":null}}'
exit 1
`
	if err := os.WriteFile(failScript, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	pcscSvc := pcsc.NewWithBackend(&fakePCSCBackend{
		readers: []pcsc.RawReader{{Name: "Reader 00 00", Index: 0, USBPath: "1-9", CardPresent: true}},
	})
	coord := &matcherLineCoord{}
	mgr := NewManager(pcscSvc, fakeProxyResolver{}, coord, failScript, nil)
	if _, err := mgr.DisableProfile(context.Background(), Target{ReaderPort: "1-9"}, "89000000000000000001", true); err == nil {
		t.Fatal("expected disable failure")
	}
	if _, err := mgr.DeleteProfile(context.Background(), Target{ReaderPort: "1-9"}, "89000000000000000001", "", false); err == nil {
		t.Fatal("expected delete failure")
	}
	// Wait for 1.5s deferred matched resume.
	done := false
	for i := 0; i < 40; i++ {
		coord.mu.Lock()
		n := len(coord.matched)
		coord.mu.Unlock()
		if n >= 2 {
			done = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !done {
		t.Fatalf("expected ResumeMatchingLinesForReader called twice after failed disable/delete")
	}
}

func TestEnableProfileUsesCardMatcher(t *testing.T) {
	dir := t.TempDir()
	okScript := filepath.Join(dir, "ok-lpac.sh")
	body := `#!/bin/sh
if [ "$1" = "version" ]; then
  echo '{"type":"lpa","payload":{"code":0,"message":"success","data":"2.3.0"}}'
  exit 0
fi
if [ "$1 $2" = "driver apdu" ]; then
  echo '{"type":"lpa","payload":{"code":0,"message":"success","data":[{"env":"0","name":"Reader 00 00"}]}}'
  exit 0
fi
echo '{"type":"lpa","payload":{"code":0,"message":"success","data":null}}'
`
	if err := os.WriteFile(okScript, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	pcscSvc := pcsc.NewWithBackend(&fakePCSCBackend{
		readers: []pcsc.RawReader{{Name: "Reader 00 00", Index: 0, USBPath: "1-9", CardPresent: true}},
	})
	coord := &matcherLineCoord{}
	mgr := NewManager(pcscSvc, fakeProxyResolver{}, coord, okScript, nil)
	if _, err := mgr.EnableProfile(context.Background(), Target{ReaderPort: "1-9"}, "8944110000000000002", true); err != nil {
		t.Fatalf("EnableProfile failed: %v", err)
	}
	ok := false
	for i := 0; i < 40; i++ {
		coord.mu.Lock()
		mLen, rLen := len(coord.matched), len(coord.resumed)
		coord.mu.Unlock()
		if mLen > 0 {
			if rLen != 0 {
				t.Fatalf("EnableProfile must not blindly call ResumeLines, got resumed=%d", rLen)
			}
			ok = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ok {
		t.Fatal("expected EnableProfile to call ResumeMatchingLinesForReader")
	}
}

func TestOverviewProfileListStrictStatus(t *testing.T) {
	cases := []struct {
		name        string
		code        int
		data        string
		wantOK      bool
		wantEnabled int
		wantUnknown bool
	}{
		{"empty", 0, `[]`, true, 0, false},
		{"failed", -1, `null`, false, 0, false},
		{"null", 0, `null`, false, 0, false},
		{"object", 0, `{}`, false, 0, false},
		{"enabled", 0, `[{"iccid":"8901","profileState":"enabled"}]`, true, 1, false},
		{"unknown_state", 0, `[{"iccid":"8902","profileState":"weird"}]`, true, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := filepath.Join(t.TempDir(), "mock-lpac")
			script := `#!/bin/sh
case "$1 $2" in
 "version ") echo '{"type":"lpa","payload":{"code":0,"data":"2.3.0"}}' ;;
 "driver apdu") echo '{"type":"lpa","payload":{"code":0,"data":[{"name":"Mock","env":"0"}]}}' ;;
 "chip info") echo '{"type":"lpa","payload":{"code":0,"data":{"eidValue":"89049032000000000000000000000001"}}}' ;;
 "profile list") echo '{"type":"lpa","payload":{"code":` + jsonInt(tc.code) + `,"message":"fixture","data":` + tc.data + `}}' ;;
 "notification list") echo '{"type":"lpa","payload":{"code":0,"data":[]}}' ;;
 *) exit 1 ;;
esac
`
			if err := os.WriteFile(cmd, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			svc := pcsc.NewWithBackend(&fakePCSCBackend{readers: []pcsc.RawReader{{USBPath: "1-9", Name: "Mock", CardPresent: true}}})
			m := NewManager(svc, nil, nil, cmd, nil)
			ov, err := m.Overview(context.Background(), Target{ReaderPort: "1-9"})
			if err != nil {
				t.Fatalf("Overview failed: %v", err)
			}
			if ov.ProfileListOK != tc.wantOK || ov.EnabledProfileCount != tc.wantEnabled || ov.HasUnknownProfileState != tc.wantUnknown {
				t.Fatalf("unexpected overview status: ok=%v(want %v) enabled=%d(want %d) unknown=%v(want %v) err=%q",
					ov.ProfileListOK, tc.wantOK, ov.EnabledProfileCount, tc.wantEnabled, ov.HasUnknownProfileState, tc.wantUnknown, ov.ProfileListError)
			}
		})
	}
}

func jsonInt(v int) string {
	b, _ := json.Marshal(v)
	return string(b)
}

type slotOpenRecorder struct {
	opens chan string
}

func (b *slotOpenRecorder) Available() bool { return true }
func (b *slotOpenRecorder) ListReaders(context.Context) ([]pcsc.RawReader, error) {
	return []pcsc.RawReader{
		{USBPath: "1-9", Name: "Mock 00 00", CardPresent: true},
		{USBPath: "1-12", Name: "Other 00 00", CardPresent: true},
	}, nil
}
func (b *slotOpenRecorder) Open(_ context.Context, name string) (pcsc.Card, error) {
	b.opens <- name
	return nil, pcsc.ErrNoCard
}

func TestLPACSameSlotMutexBlocksSameReaderAllowsOther(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "lpac")
	script := `#!/bin/sh
case "$1 $2" in
 "version ") echo '{"type":"lpa","payload":{"code":0,"data":"2.3.0"}}' ;;
 "driver apdu") echo '{"type":"lpa","payload":{"code":0,"data":[{"name":"Mock 00 00","env":"0"}]}}' ;;
 "chip info")
     touch "$LPACTMP/entered"
     while [ ! -f "$LPACTMP/release" ]; do sleep .01; done
     echo '{"type":"lpa","payload":{"code":0,"data":{"eidValue":"89049032000000000000000000000001"}}}' ;;
 *) exit 1 ;;
esac
`
	t.Setenv("LPACTMP", dir)
	if err := os.WriteFile(f, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	b := &slotOpenRecorder{opens: make(chan string, 2)}
	svc := pcsc.NewWithBackend(b)
	m := NewManager(svc, nil, nil, f, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, _, err := m.runLPAC(ctx, Target{ReaderPort: "1-9"}, "", true, 5*time.Second, "chip", "info")
		done <- err
	}()
	for {
		if _, err := os.Stat(filepath.Join(dir, "entered")); err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("mock lpac did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	readsDone := make(chan struct{}, 2)
	for _, port := range []string{"1-12", "1-9"} {
		go func() {
			_, _ = svc.ReadICCID(ctx, pcsc.Selector{USBPath: port})
			readsDone <- struct{}{}
		}()
	}
	seen := map[string]bool{}
	timer := time.NewTimer(300 * time.Millisecond)
	defer timer.Stop()
wait:
	for len(seen) < 2 {
		select {
		case n := <-b.opens:
			seen[n] = true
		case <-timer.C:
			break wait
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "release"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		<-readsDone
	}
	if seen["Mock 00 00"] || !seen["Other 00 00"] {
		t.Fatalf("expected only other slot to enter Open during lpac; seen=%v", seen)
	}
}

func TestResolveLPACReaderIFIDRejectsAmbiguousOrMissing(t *testing.T) {
	for _, tc := range []struct {
		name string
		list string
	}{
		{"missing", `[]`},
		{"duplicate", `[{"name":"Mock 00 00","env":"0"},{"name":"Mock 00 00","env":"1"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "lpac")
			script := `#!/bin/sh
case "$1 $2" in
 "version ") echo '{"type":"lpa","payload":{"code":0,"data":"2.3.0"}}' ;;
 "driver apdu") echo '{"type":"lpa","payload":{"code":0,"data":` + tc.list + `}}' ;;
 *) exit 1 ;;
esac
`
			if err := os.WriteFile(f, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			svc := pcsc.NewWithBackend(&fakePCSCBackend{readers: []pcsc.RawReader{{USBPath: "1-9", Name: "Mock 00 00", CardPresent: true}}})
			m := NewManager(svc, nil, nil, f, nil)
			if _, err := m.resolveLPACReaderIFID(context.Background(), pcsc.ReaderInfo{Name: "Mock 00 00", Index: 0}); err == nil {
				t.Fatalf("expected explicit error for %s driver apdu list", tc.name)
			}
		})
	}
}

type identityMovingBackend struct {
	opens     chan string
	pathReady chan struct{}
	reverse   bool
}

func (b *identityMovingBackend) Available() bool { return true }
func (b *identityMovingBackend) ListReaders(context.Context) ([]pcsc.RawReader, error) {
	ready := false
	select {
	case <-b.pathReady:
		ready = true
	default:
	}
	usb := ""
	if (!b.reverse && ready) || (b.reverse && !ready) {
		usb = "1-9"
	}
	return []pcsc.RawReader{
		{USBPath: usb, SerialNo: "StableSerial", Name: "Mock 00 00", CardPresent: true},
		{USBPath: "1-12", Name: "Other 00 00", CardPresent: true},
	}, nil
}
func (b *identityMovingBackend) Open(_ context.Context, name string) (pcsc.Card, error) {
	b.opens <- name
	return nil, pcsc.ErrNoCard
}

func TestLPACSerialToUSBIdentityUpgradeKeepsSameSlotMutualExclusion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reverse bool
		readSel pcsc.Selector
	}{
		{"serial_to_usb", false, pcsc.Selector{USBPath: "1-9"}},
		{"usb_to_serial", true, pcsc.Selector{SerialNo: "StableSerial"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			f := filepath.Join(dir, "lpac")
			script := `#!/bin/sh
case "$1 $2" in
 "version ") echo '{"type":"lpa","payload":{"code":0,"data":"2.3.0"}}' ;;
 "driver apdu") echo '{"type":"lpa","payload":{"code":0,"data":[{"name":"Mock 00 00","env":"0"}]}}' ;;
 "chip info")
     touch "$UPGTMP/entered"
     while [ ! -f "$UPGTMP/release" ]; do sleep .01; done
     echo '{"type":"lpa","payload":{"code":0,"data":{"eidValue":"89049032000000000000000000000001"}}}' ;;
 *) exit 1 ;;
esac
`
			t.Setenv("UPGTMP", dir)
			if err := os.WriteFile(f, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			b := &identityMovingBackend{opens: make(chan string, 2), pathReady: make(chan struct{}), reverse: tc.reverse}
			svc := pcsc.NewWithBackend(b)
			m := NewManager(svc, nil, nil, f, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, _, _, err := m.runLPAC(ctx, Target{ReaderName: "Mock 00 00"}, "", true, 5*time.Second, "chip", "info")
				done <- err
			}()
			for {
				if _, err := os.Stat(filepath.Join(dir, "entered")); err == nil {
					break
				}
				if ctx.Err() != nil {
					t.Fatal("mock lpac failed to start")
				}
				time.Sleep(5 * time.Millisecond)
			}
			close(b.pathReady)
			readsDone := make(chan struct{}, 2)
			for _, sel := range []pcsc.Selector{{USBPath: "1-12"}, tc.readSel} {
				go func() {
					_, _ = svc.ReadICCID(ctx, sel)
					readsDone <- struct{}{}
				}()
			}
			seen := map[string]bool{}
			timer := time.NewTimer(300 * time.Millisecond)
			defer timer.Stop()
		wait:
			for len(seen) < 2 {
				select {
				case n := <-b.opens:
					seen[n] = true
				case <-timer.C:
					break wait
				}
			}
			if err := os.WriteFile(filepath.Join(dir, "release"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				<-readsDone
			}
			if seen["Mock 00 00"] || !seen["Other 00 00"] {
				t.Fatalf("expected only Other 00 00 to enter Open during lpac; seen=%v", seen)
			}
		})
	}
}

type nameUpgradeBackend struct {
	opens     chan string
	pathReady atomic.Bool
}

func (b *nameUpgradeBackend) Available() bool { return true }
func (b *nameUpgradeBackend) ListReaders(context.Context) ([]pcsc.RawReader, error) {
	usb := ""
	if b.pathReady.Load() {
		usb = "1-9"
	}
	return []pcsc.RawReader{
		{USBPath: usb, Name: "Mock 00 00", CardPresent: true},
		{USBPath: "1-12", Name: "Other 00 00", CardPresent: true},
	}, nil
}
func (b *nameUpgradeBackend) Open(_ context.Context, name string) (pcsc.Card, error) {
	b.opens <- name
	return nil, pcsc.ErrNoCard
}

func TestLPACNameOnlyToUSBUpgradeKeepsSameSlotMutualExclusion(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "lpac")
	script := `#!/bin/sh
case "$1 $2" in
 "version ") echo '{"type":"lpa","payload":{"code":0,"data":"2.3.0"}}' ;;
 "driver apdu") echo '{"type":"lpa","payload":{"code":0,"data":[{"name":"Mock 00 00","env":"0"}]}}' ;;
 "chip info")
     touch "$NAMEUPGTMP/entered"
     while [ ! -f "$NAMEUPGTMP/release" ]; do sleep .01; done
     echo '{"type":"lpa","payload":{"code":0,"data":{"eidValue":"89049032000000000000000000000001"}}}' ;;
 *) exit 1 ;;
esac
`
	t.Setenv("NAMEUPGTMP", dir)
	if err := os.WriteFile(f, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	b := &nameUpgradeBackend{opens: make(chan string, 2)}
	svc := pcsc.NewWithBackend(b)
	m := NewManager(svc, nil, nil, f, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, _, err := m.runLPAC(ctx, Target{ReaderName: "Mock 00 00"}, "", true, 5*time.Second, "chip", "info")
		done <- err
	}()
	for {
		if _, err := os.Stat(filepath.Join(dir, "entered")); err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("mock lpac failed to start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	b.pathReady.Store(true)
	readsDone := make(chan struct{}, 2)
	for _, port := range []string{"1-12", "1-9"} {
		go func() {
			_, _ = svc.ReadICCID(ctx, pcsc.Selector{USBPath: port})
			readsDone <- struct{}{}
		}()
	}
	seen := map[string]bool{}
	timer := time.NewTimer(400 * time.Millisecond)
	defer timer.Stop()
wait:
	for len(seen) < 2 {
		select {
		case n := <-b.opens:
			seen[n] = true
		case <-timer.C:
			break wait
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "release"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		<-readsDone
	}
	if seen["Mock 00 00"] || !seen["Other 00 00"] {
		t.Fatalf("expected only Other 00 00 to enter Open while name-only lpac is active; seen=%v", seen)
	}
}

type splitSerialUSBBackend struct {
	opens     chan string
	pathReady atomic.Bool
}

func (b *splitSerialUSBBackend) Available() bool { return true }
func (b *splitSerialUSBBackend) ListReaders(context.Context) ([]pcsc.RawReader, error) {
	usb, sn := "", "StableSerial"
	if b.pathReady.Load() {
		usb, sn = "1-9", ""
	}
	return []pcsc.RawReader{
		{USBPath: usb, SerialNo: sn, Name: "Mock 00 00", CardPresent: true},
		{USBPath: "1-12", Name: "Other 00 00", CardPresent: true},
	}, nil
}
func (b *splitSerialUSBBackend) Open(_ context.Context, name string) (pcsc.Card, error) {
	b.opens <- name
	return nil, pcsc.ErrNoCard
}

func TestLPACSerialToUSBDisjointSplitKeepsSameSlotMutualExclusion(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "lpac")
	script := `#!/bin/sh
case "$1 $2" in
 "version ") echo '{"type":"lpa","payload":{"code":0,"data":"2.3.0"}}' ;;
 "driver apdu") echo '{"type":"lpa","payload":{"code":0,"data":[{"name":"Mock 00 00","env":"0"}]}}' ;;
 "chip info")
     touch "$SPLITTMP/entered"
     while [ ! -f "$SPLITTMP/release" ]; do sleep .01; done
     echo '{"type":"lpa","payload":{"code":0,"data":{"eidValue":"89049032000000000000000000000001"}}}' ;;
 *) exit 1 ;;
esac
`
	t.Setenv("SPLITTMP", dir)
	if err := os.WriteFile(f, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	b := &splitSerialUSBBackend{opens: make(chan string, 2)}
	svc := pcsc.NewWithBackend(b)
	m := NewManager(svc, nil, nil, f, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, _, err := m.runLPAC(ctx, Target{ReaderName: "Mock 00 00"}, "", true, 5*time.Second, "chip", "info")
		done <- err
	}()
	for {
		if _, err := os.Stat(filepath.Join(dir, "entered")); err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("mock lpac failed to start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	b.pathReady.Store(true)
	svc.InvalidateCache()
	readsDone := make(chan struct{}, 2)
	for _, port := range []string{"1-12", "1-9"} {
		go func() {
			_, _ = svc.ReadICCID(ctx, pcsc.Selector{USBPath: port})
			readsDone <- struct{}{}
		}()
	}
	seen := map[string]bool{}
	timer := time.NewTimer(400 * time.Millisecond)
	defer timer.Stop()
wait:
	for len(seen) < 2 {
		select {
		case n := <-b.opens:
			seen[n] = true
		case <-timer.C:
			break wait
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "release"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		<-readsDone
	}
	if seen["Mock 00 00"] || !seen["Other 00 00"] {
		t.Fatalf("expected only Other 00 00 to enter Open during serial->USB split; seen=%v", seen)
	}
}

type repeatedSerialReenumBackend struct {
	n atomic.Int32
}

func (b *repeatedSerialReenumBackend) Available() bool { return true }
func (b *repeatedSerialReenumBackend) ListReaders(context.Context) ([]pcsc.RawReader, error) {
	zero := pcsc.RawReader{Name: "Twin 00 00", SerialNo: "00000000", CardPresent: true, SlotKnown: true}
	one := pcsc.RawReader{Name: "Twin 01 00", SerialNo: "00000000", Index: 1, CardPresent: true, SlotKnown: true}
	if b.n.Add(1) == 1 {
		zero.USBPath = "1-9"
		one.USBPath = "1-12"
	} else {
		one.USBPath = "1-9"
	}
	return []pcsc.RawReader{zero, one}, nil
}
func (b *repeatedSerialReenumBackend) Open(context.Context, string) (pcsc.Card, error) {
	return nil, errors.New("unexpected PC/SC Open")
}

func TestLPACRepeatedSerialNameReassignmentRefusesWrongChip(t *testing.T) {
	runCase := func(t *testing.T, port string) {
		t.Helper()
		dir := t.TempDir()
		f := filepath.Join(dir, "lpac")
		marker := filepath.Join(dir, "selected")
		t.Setenv("LPAC_REENUM_OUT", marker)
		script := `#!/bin/sh
case "$1 $2" in
  "version ") echo '{"type":"lpa","payload":{"code":0,"data":"2.3.0"}}' ;;
  "driver apdu") echo '{"type":"lpa","payload":{"code":0,"data":[{"name":"Twin 00 00","env":"0"},{"name":"Twin 01 00","env":"1"}]}}' ;;
  "chip info")
    case "$LPAC_APDU_PCSC_DRV_IFID/$LPAC_APDU_PCSC_DRV_NAME" in
      "0/Twin 00 00") echo B > "$LPAC_REENUM_OUT" ;;
      "1/Twin 01 00") echo A > "$LPAC_REENUM_OUT" ;;
      *) exit 2 ;;
    esac
    echo '{"type":"lpa","payload":{"code":0,"data":{"eidValue":"89049032000000000000000000000001"}}}' ;;
  *) exit 1 ;;
esac
`
		if err := os.WriteFile(f, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		m := NewManager(pcsc.NewWithBackend(&repeatedSerialReenumBackend{}), nil, nil, f, nil)
		_, _, _, err := m.runLPAC(context.Background(), Target{ReaderName: "Twin 00 00", ReaderPort: port}, "", true, 3*time.Second, "chip", "info")
		raw, rErr := os.ReadFile(marker)
		who := strings.TrimSpace(string(raw))
		if errors.Is(rErr, os.ErrNotExist) {
			who = "none"
		} else if rErr != nil {
			t.Fatal(rErr)
		}
		if port != "" {
			if err != nil || who != "A" {
				t.Fatalf("expected explicit USB port to target chip A, got who=%s err=%v", who, err)
			}
			return
		}
		if who != "none" || !errors.Is(err, pcsc.ErrAmbiguousReader) {
			t.Fatalf("expected ErrAmbiguousReader without targeting chip B, got who=%s err=%v", who, err)
		}
	}
	t.Run("by_name_refused", func(t *testing.T) { runCase(t, "") })
	t.Run("by_port_targets_A", func(t *testing.T) { runCase(t, "1-9") })
}
