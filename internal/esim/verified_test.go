package esim

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/pcsc"
)

func TestVerifiedOperationsCheckEIDProfileAndBlankEUICC(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "calls.log")
	scriptPath := filepath.Join(dir, "lpac")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$VLOG"
case "$1 $2" in
  "version ") echo '{"type":"lpa","payload":{"code":0,"data":"2.3.0"}}' ;;
  "driver apdu") echo '{"type":"lpa","payload":{"code":0,"data":[{"name":"Reader 00 00","env":"0"}]}}' ;;
  "chip info") echo '{"type":"lpa","payload":{"code":0,"data":{"eidValue":"89049032000000000000000000000001"}}}' ;;
  "profile list")
    if [ "$PROFILE_MODE" = "blank" ]; then
      echo '{"type":"lpa","payload":{"code":0,"data":[]}}'
    else
      echo '{"type":"lpa","payload":{"code":0,"data":[{"iccid":"8944110000000000001","isdpAid":"A0000005591010FFFFFFFF8900001000","profileState":"enabled"}]}}'
    fi ;;
  "notification list") echo '{"type":"lpa","payload":{"code":0,"data":[]}}' ;;
  "profile delete")
    if [ "$DELETE_UNCERTAIN" = "1" ]; then
      echo "aborted without JSON" >&2
      exit 2
    fi
    echo '{"type":"lpa","payload":{"code":0,"data":null}}' ;;
  "profile enable") echo '{"type":"lpa","payload":{"code":0,"data":null}}' ;;
  *) echo '{"type":"lpa","payload":{"code":0,"data":null}}' ;;
esac
`
	t.Setenv("VLOG", logFile)
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	svc := pcsc.NewWithBackend(&fakePCSCBackend{
		readers: []pcsc.RawReader{{Name: "Reader 00 00", USBPath: "1-9", CardPresent: true}},
	})
	m := NewManager(svc, nil, nil, scriptPath, nil)
	ctx := context.Background()

	// 1. Blank eUICC confirmed only when 0 enabled profiles and profile list succeeded.
	t.Setenv("PROFILE_MODE", "blank")
	ovBlank, err := m.VerifiedOverview(ctx, pcsc.Selector{USBPath: "1-9"}, "")
	if err != nil || !ovBlank.BlankConfirmed {
		t.Fatalf("expected BlankConfirmed=true, got %+v err=%v", ovBlank, err)
	}

	// 2. Enabled profile present -> BlankConfirmed=false.
	t.Setenv("PROFILE_MODE", "enabled")
	ovEn, err := m.VerifiedOverview(ctx, pcsc.Selector{USBPath: "1-9"}, "")
	if err != nil || ovEn.BlankConfirmed || ovEn.EnabledProfileCount != 1 {
		t.Fatalf("expected BlankConfirmed=false with 1 enabled profile, got %+v err=%v", ovEn, err)
	}

	// 3. EID mismatch refused before any mutating command runs.
	_ = os.WriteFile(logFile, nil, 0o600)
	if _, err := m.VerifiedEnableProfile(ctx, VerifiedTarget{
		Selector:    pcsc.Selector{USBPath: "1-9"},
		ExpectedEID: "89049032000000000000000000000099",
	}, "8944110000000000001", true); !errors.Is(err, ErrEIDMismatch) {
		t.Fatalf("expected ErrEIDMismatch, got %v", err)
	}
	if b, _ := os.ReadFile(logFile); strings.Contains(string(b), "profile enable") {
		t.Fatalf("mutating enable ran despite EID mismatch:\n%s", string(b))
	}

	// 4. Missing profile refused before delete runs.
	_ = os.WriteFile(logFile, nil, 0o600)
	if _, err := m.VerifiedDeleteProfile(ctx, VerifiedTarget{
		Selector:    pcsc.Selector{USBPath: "1-9"},
		ExpectedEID: "89049032000000000000000000000001",
	}, "8944110000000000099", "", false); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("expected ErrProfileNotFound, got %v", err)
	}
	if b, _ := os.ReadFile(logFile); strings.Contains(string(b), "profile delete") {
		t.Fatalf("mutating delete ran despite missing profile:\n%s", string(b))
	}

	// 5. Uncertain delete outcome wraps ErrUncertainOutcome and does NOT auto-retry.
	_ = os.WriteFile(logFile, nil, 0o600)
	t.Setenv("DELETE_UNCERTAIN", "1")
	res, err := m.VerifiedDeleteProfile(ctx, VerifiedTarget{
		Selector:    pcsc.Selector{USBPath: "1-9"},
		ExpectedEID: "89049032000000000000000000000001",
	}, "8944110000000000001", "", false)
	if !errors.Is(err, ErrUncertainOutcome) || !res.UncertainOutcome {
		t.Fatalf("expected ErrUncertainOutcome, got res=%+v err=%v", res, err)
	}
	if b, _ := os.ReadFile(logFile); strings.Count(string(b), "profile delete") != 1 {
		t.Fatalf("expected single delete attempt (no auto-retry), logs:\n%s", string(b))
	}
}

type cancelBarrierBackend struct {
	opens atomic.Int32
}

func (b *cancelBarrierBackend) Available() bool { return true }
func (b *cancelBarrierBackend) ListReaders(context.Context) ([]pcsc.RawReader, error) {
	return []pcsc.RawReader{{Name: "Reader 00 00", USBPath: "1-9", CardPresent: true}}, nil
}
func (b *cancelBarrierBackend) Open(context.Context, string) (pcsc.Card, error) {
	b.opens.Add(1)
	return nil, pcsc.ErrNoCard
}

func TestVerifiedOperationCancelWaitsForLPACBeforeReleasingLock(t *testing.T) {
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "lpac")
	script := `#!/bin/sh
case "$1 $2" in
  "version ") echo '{"type":"lpa","payload":{"code":0,"data":"2.3.0"}}' ;;
  "driver apdu") echo '{"type":"lpa","payload":{"code":0,"data":[{"name":"Reader 00 00","env":"0"}]}}' ;;
  "chip info") echo '{"type":"lpa","payload":{"code":0,"data":{"eidValue":"89049032000000000000000000000001"}}}' ;;
  "profile list") echo '{"type":"lpa","payload":{"code":0,"data":[{"iccid":"8944110000000000001","profileState":"enabled"}]}}' ;;
  "profile enable")
    trap '' TERM
    touch "$CTMP/entered"
    sleep 0.25
    echo "late" > "$CTMP/exited"
    echo '{"type":"lpa","payload":{"code":0,"data":null}}' ;;
esac
`
	t.Setenv("CTMP", dir)
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	b := &cancelBarrierBackend{}
	svc := pcsc.NewWithBackend(b)
	m := NewManager(svc, nil, nil, scriptPath, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct {
		res ActionResult
		err error
	}, 1)
	go func() {
		res, err := m.VerifiedEnableProfile(ctx, VerifiedTarget{
			Selector:    pcsc.Selector{USBPath: "1-9"},
			ExpectedEID: "89049032000000000000000000000001",
		}, "8944110000000000001", false)
		done <- struct {
			res ActionResult
			err error
		}{res, err}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(dir, "entered")); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	got := <-done
	if !errors.Is(got.err, ErrUncertainOutcome) || !got.res.UncertainOutcome {
		t.Fatalf("expected ErrUncertainOutcome on cancel during mutation, got res=%+v err=%v", got.res, got.err)
	}
}

type swapAwarePCSCBackend struct {
	marker string
}

func (b *swapAwarePCSCBackend) Available() bool { return true }
func (b *swapAwarePCSCBackend) ListReaders(context.Context) ([]pcsc.RawReader, error) {
	var counter uint16 = 1
	if _, err := os.Stat(b.marker); err == nil {
		counter = 3
	}
	return []pcsc.RawReader{{Name: "Reader 00 00", USBPath: "1-9", CardPresent: true, EventCounter: counter}}, nil
}
func (b *swapAwarePCSCBackend) Open(context.Context, string) (pcsc.Card, error) {
	return nil, pcsc.ErrNoCard
}

func TestStage2LPACMissingNullExitCancelUncertain(t *testing.T) {
	for _, mode := range []string{"missing", "null", "exit", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "lpac")
			t.Setenv("S2R_MODE", mode)
			t.Setenv("S2R_DIR", dir)
			prog := `#!/bin/sh
case "$1 $2" in
  "version ") echo '{"type":"lpa","payload":{"code":0,"data":"2.3.0"}}' ;;
  "driver apdu") echo '{"type":"lpa","payload":{"code":0,"data":[{"name":"Reader 00 00","env":"0"}]}}' ;;
  "chip info") echo '{"type":"lpa","payload":{"code":0,"data":{"eidValue":"89049032000000000000000000000001"}}}' ;;
  "profile list") echo '{"type":"lpa","payload":{"code":0,"data":[{"iccid":"8944110000000000001","profileState":"disabled"}]}}' ;;
  "profile delete")
    echo del >> "$S2R_DIR/log"
    case "$S2R_MODE" in
      "missing") echo '{"type":"lpa"}' ;;
      "null") echo '{"type":"lpa","payload":{"code":null}}' ;;
      "exit") echo '{"type":"lpa","payload":{"code":0}}'; exit 2 ;;
      "cancel") echo '{"type":"lpa","payload":{"code":0}}'; touch "$S2R_DIR/printed"; exec sleep 4 ;;
    esac ;;
esac
`
			if err := os.WriteFile(bin, []byte(prog), 0o700); err != nil {
				t.Fatal(err)
			}
			m := NewManager(pcsc.NewWithBackend(&fakePCSCBackend{
				readers: []pcsc.RawReader{{Name: "Reader 00 00", USBPath: "1-9", CardPresent: true}},
			}), nil, nil, bin, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			type out struct {
				res ActionResult
				err error
			}
			ch := make(chan out, 1)
			go func() {
				vt := VerifiedTarget{Selector: pcsc.Selector{USBPath: "1-9"}, ExpectedEID: "89049032000000000000000000000001", ExpectedProfileID: "8944110000000000001"}
				r, e := m.VerifiedDeleteProfile(ctx, vt, vt.ExpectedProfileID, "", false)
				ch <- out{r, e}
			}()
			if mode == "cancel" {
				for {
					if _, err := os.Stat(filepath.Join(dir, "printed")); err == nil {
						cancel()
						break
					}
					select {
					case <-ch:
						t.Fatal("returned before cancel marker")
					case <-ctx.Done():
						t.Fatal("timeout waiting for cancel marker")
					case <-time.After(4 * time.Millisecond):
					}
				}
			}
			got := <-ch
			raw, _ := os.ReadFile(filepath.Join(dir, "log"))
			if strings.Count(string(raw), "del") != 1 || got.res.OK || !got.res.UncertainOutcome || !errors.Is(got.err, ErrUncertainOutcome) {
				t.Fatalf("mode=%s expected uncertain failure without retry, count=%d res=%+v err=%v", mode, strings.Count(string(raw), "del"), got.res, got.err)
			}
		})
	}
}

func TestStage2ESIMChipSwapPreWriteAndPostNotifBlocked(t *testing.T) {
	const aid = "A0000005591010FFFFFFFF8900001000"
	for _, phase := range []string{"before_delete", "before_notif"} {
		t.Run(phase, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, "swapped")
			logPath := filepath.Join(dir, "trace.log")
			bin := filepath.Join(dir, "lpac")
			t.Setenv("SW_DIR", dir)
			t.Setenv("SW_PHASE", phase)
			prog := `#!/bin/sh
chip=A
if [ -f "$SW_DIR/swapped" ]; then chip=B; fi
echo "$chip $*" >> "$SW_DIR/trace.log"
case "$1 $2" in
  "version ") echo '{"type":"lpa","payload":{"code":0,"data":"2.3.0"}}' ;;
  "driver apdu") echo '{"type":"lpa","payload":{"code":0,"data":[{"name":"Reader 00 00","env":"0"}]}}' ;;
  "chip info")
    if [ "$chip" = A ]; then
      echo '{"type":"lpa","payload":{"code":0,"data":{"eidValue":"89049032000000000000000000000001"}}}'
    else
      echo '{"type":"lpa","payload":{"code":0,"data":{"eidValue":"89049032000000000000000000000002"}}}'
    fi ;;
  "profile list")
    echo '{"type":"lpa","payload":{"code":0,"data":[{"iccid":"8944110000000000001","isdpAid":"` + aid + `","profileState":"disabled"}]}}'
    if [ "$SW_PHASE" = "before_delete" ]; then touch "$SW_DIR/swapped"; fi ;;
  "profile delete")
    if [ "$SW_PHASE" = "before_notif" ]; then touch "$SW_DIR/swapped"; fi
    echo '{"type":"lpa","payload":{"code":0,"data":null}}' ;;
  *) echo '{"type":"lpa","payload":{"code":0,"data":[]}}' ;;
esac
`
			if err := os.WriteFile(bin, []byte(prog), 0o700); err != nil {
				t.Fatal(err)
			}
			m := NewManager(pcsc.NewWithBackend(&swapAwarePCSCBackend{marker: marker}), nil, nil, bin, nil)
			vt := VerifiedTarget{Selector: pcsc.Selector{USBPath: "1-9"}, ExpectedEID: "89049032000000000000000000000001", ExpectedProfileID: aid}
			res, err := m.VerifiedDeleteProfile(context.Background(), vt, aid, "", phase == "before_notif")
			b, _ := os.ReadFile(logPath)
			trace := string(b)
			if phase == "before_delete" {
				if err == nil || res.OK || strings.Contains(trace, "B profile delete") {
					t.Fatalf("expected pre-write block without B delete, res=%+v err=%v trace=%s", res, err, trace)
				}
			} else {
				if err != nil || !res.OK || strings.Count(trace, "A profile delete") != 1 || strings.Contains(trace, "B notification process") || res.NotificationWarning == "" {
					t.Fatalf("expected post-delete notif skipped with warning, res=%+v err=%v trace=%s", res, err, trace)
				}
			}
		})
	}
}

type stage2cRemapBackend struct {
	marker string
	mode   string
}

func (b *stage2cRemapBackend) Available() bool { return true }

func (b *stage2cRemapBackend) ListReaders(context.Context) ([]pcsc.RawReader, error) {
	a := pcsc.RawReader{Name: "AK 00 00", Index: 0, USBPath: "1-9", SerialNo: "X1", CardPresent: true, EventCounter: 1, ATR: []byte{0x3b, 0x11}}
	d := pcsc.RawReader{Name: "AK 01 00", Index: 1, USBPath: "1-12", SerialNo: "X2", CardPresent: true, EventCounter: 1, ATR: []byte{0x3b, 0x12}}
	if _, err := os.Stat(b.marker); err == nil {
		if b.mode == "overview" {
			a.EventCounter = 3
			a.ATR = d.ATR
		} else {
			a.Name, d.Name = d.Name, a.Name
			a.Index, d.Index = d.Index, a.Index
			return []pcsc.RawReader{d, a}, nil
		}
	}
	if b.mode == "overview" {
		return []pcsc.RawReader{a}, nil
	}
	return []pcsc.RawReader{a, d}, nil
}

func (b *stage2cRemapBackend) Open(context.Context, string) (pcsc.Card, error) {
	return nil, pcsc.ErrNoCard
}

func TestStage2CRemapIFIDAfterChipReadRefusesWrite(t *testing.T) {
	const aid = "A0000005591010FFFFFFFF8900001000"
	dir := t.TempDir()
	marker := filepath.Join(dir, "moved")
	traceFile := filepath.Join(dir, "trace.log")
	bin := filepath.Join(dir, "lpac")
	t.Setenv("STAGE2C_DIR", dir)
	script := `#!/bin/sh
cd "$STAGE2C_DIR" || exit 1
id="$LPAC_APDU_PCSC_DRV_IFID"
dev=A
if [ "$id" = 1 ]; then dev=B; fi
if [ -f moved ]; then
  if [ "$id" = 1 ]; then dev=A; else dev=B; fi
fi
echo "$dev $1 $2 ifid=$id name=$LPAC_APDU_PCSC_DRV_NAME" >> trace.log
case "$1 $2" in
  "version ") data='"2.3.0"' ;;
  "driver apdu") data='[{"name":"AK 00 00","env":"0"},{"name":"AK 01 00","env":"1"}]' ;;
  "chip info")
    if [ "$dev" = A ]; then data='{"eidValue":"89049032000000000000000000000001"}'; else data='{"eidValue":"89049032000000000000000000000002"}'; fi
    if [ -f listed ]; then touch moved; fi ;;
  "profile list")
    if [ "$dev" = A ]; then data='[{"iccid":"89012804332291776571","profileState":"enabled"},{"iccid":"89012804332291776581","isdpAid":"` + aid + `","profileState":"disabled"}]'; else data='[{"iccid":"89012804332291776572","profileState":"enabled"}]'; fi
    touch listed ;;
  *) data='[]' ;;
esac
printf '{"type":"lpa","payload":{"code":0,"data":%s}}\n' "$data"
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	m := NewManager(pcsc.NewWithBackend(&stage2cRemapBackend{marker: marker, mode: "remap"}), nil, nil, bin, nil)
	vt := VerifiedTarget{
		Selector:          pcsc.Selector{USBPath: "1-9"},
		ExpectedEID:       "89049032000000000000000000000001",
		ExpectedProfileID: aid,
	}
	res, err := m.VerifiedDeleteProfile(context.Background(), vt, aid, "", false)
	trace, _ := os.ReadFile(traceFile)
	if !errors.Is(err, pcsc.ErrReaderChanged) || res.OK || strings.Contains(string(trace), "profile delete") {
		t.Fatalf("expected ErrReaderChanged with no delete after remap, res=%+v err=%v trace=%s", res, err, string(trace))
	}
}

func TestStage2CMixedOverviewRejectedBeforeReturn(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "moved")
	bin := filepath.Join(dir, "lpac")
	t.Setenv("STAGE2C_DIR", dir)
	script := `#!/bin/sh
cd "$STAGE2C_DIR" || exit 1
dev=A
if [ -f moved ]; then dev=B; fi
case "$1 $2" in
  "version ") data='"2.3.0"' ;;
  "driver apdu") data='[{"name":"AK 00 00","env":"0"}]' ;;
  "chip info")
    if [ "$dev" = A ]; then data='{"eidValue":"89049032000000000000000000000001"}'; else data='{"eidValue":"89049032000000000000000000000002"}'; fi
    touch moved ;;
  "profile list")
    data='[{"iccid":"89012804332291776572","profileState":"enabled"}]' ;;
  *) data='[]' ;;
esac
printf '{"type":"lpa","payload":{"code":0,"data":%s}}\n' "$data"
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	m := NewManager(pcsc.NewWithBackend(&stage2cRemapBackend{marker: marker, mode: "overview"}), nil, nil, bin, nil)
	ov, err := m.VerifiedOverview(context.Background(), pcsc.Selector{USBPath: "1-9"}, "")
	if err == nil || ov.Chip.EID != "" || len(ov.Profiles) != 0 {
		t.Fatalf("expected mixed overview rejected with empty result, ov=%+v err=%v", ov, err)
	}
}

func TestStage2DMutationRequiresExpectedEID(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "lpac.log")
	bin := filepath.Join(dir, "lpac")
	t.Setenv("STAGE2D_LOG", logPath)
	script := `#!/bin/sh
echo "$*" >> "$STAGE2D_LOG"
case "$1 $2" in
  "version ") echo '{"type":"lpa","payload":{"code":0,"data":"2.3.0"}}' ;;
  "driver apdu") echo '{"type":"lpa","payload":{"code":0,"data":[{"name":"Reader 00 00","env":"0"}]}}' ;;
  "chip info") echo '{"type":"lpa","payload":{"code":0,"data":{"eidValue":"89049032000000000000000000000001"}}}' ;;
  "profile list") echo '{"type":"lpa","payload":{"code":0,"data":[{"iccid":"8944110000000000001","profileState":"disabled"}]}}' ;;
  *) echo '{"type":"lpa","payload":{"code":0,"data":null}}' ;;
esac
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	m := NewManager(pcsc.NewWithBackend(&fakePCSCBackend{
		readers: []pcsc.RawReader{{Name: "Reader 00 00", USBPath: "1-9", CardPresent: true}},
	}), nil, nil, bin, nil)
	res, err := m.VerifiedDeleteProfile(context.Background(), VerifiedTarget{
		Selector:          pcsc.Selector{USBPath: "1-9"},
		ExpectedProfileID: "8944110000000000001",
	}, "8944110000000000001", "", false)
	raw, _ := os.ReadFile(logPath)
	if !errors.Is(err, ErrEIDMismatch) || res.OK || strings.Contains(string(raw), "chip info") || strings.Contains(string(raw), "profile delete") {
		t.Fatalf("expected ErrEIDMismatch before chip/delete calls, res=%+v err=%v log=%s", res, err, string(raw))
	}
}

type stage2eChipBackend struct {
	dir string
}

func (b *stage2eChipBackend) Available() bool { return true }
func (b *stage2eChipBackend) Open(context.Context, string) (pcsc.Card, error) {
	return nil, errors.New("no APDU in fixture")
}
func (b *stage2eChipBackend) ListReaders(context.Context) ([]pcsc.RawReader, error) {
	r := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1, ATR: []byte{0x3b, 0x01}}
	if _, err := os.Stat(filepath.Join(b.dir, "swapped")); err == nil {
		r.EventCounter = 3
	}
	return []pcsc.RawReader{r}, nil
}

type stage2eProxyResolver struct {
	dir  string
	mode string
}

func (p *stage2eProxyResolver) SOCKS5URLByID(string) (string, string, error) {
	if p.mode == "proxy_swap" {
		if err := os.WriteFile(filepath.Join(p.dir, "swapped"), nil, 0o600); err != nil {
			return "", "", err
		}
	}
	if p.mode == "empty" {
		return "", "", nil
	}
	return "socks5h://127.0.0.1:19000", "mock", nil
}

func stage2eRunChip(t *testing.T, mode string) {
	t.Helper()
	const (
		eidA = "89049032000000000000000000000001"
		aid  = "A0000005591010FFFFFFFF8900001000"
	)
	dir := t.TempDir()
	t.Setenv("STAGE2E_DIR", dir)
	t.Setenv("STAGE2E_MODE", mode)
	bin := filepath.Join(dir, "lpac")
	script := `#!/bin/sh
cd "$STAGE2E_DIR" || exit 1
chip=A
if test -f swapped; then chip=B; fi
echo "$chip $1 $2 $3 proxy=$https_proxy" >> trace.log
case "$1 $2" in
  "version ") data='"2.3.0"' ;;
  "driver apdu")
    if test "$STAGE2E_MODE" = "driver_swap" && test -f second; then touch swapped; fi
    data='[{"name":"AK 00 00","env":"0"}]' ;;
  "chip info")
    if test -f first; then touch second; else touch first; fi
    if test "$chip" = A; then data='{"eidValue":"89049032000000000000000000000001"}'; else data='{"eidValue":"89049032000000000000000000000002"}'; fi ;;
  "profile list")
    if test "$chip" = A; then data='[{"iccid":"89012804332291776581","isdpAid":"A0000005591010FFFFFFFF8900001000","profileState":"disabled"}]'; else data='[{"iccid":"89012804332291776582","isdpAid":"A0000005591010FFFFFFFF8900001000","profileState":"disabled"}]'; fi ;;
  *) data='[]' ;;
esac
printf '{"type":"lpa","payload":{"code":0,"data":%s}}\n' "$data"
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	var resolver ProxyResolver = &stage2eProxyResolver{dir: dir, mode: mode}
	if mode == "nil" {
		resolver = nil
	}
	m := NewManager(pcsc.NewWithBackend(&stage2eChipBackend{dir: dir}), resolver, nil, bin, nil)
	vt := VerifiedTarget{Selector: pcsc.Selector{USBPath: "1-9"}, ExpectedEID: eidA, ExpectedProfileID: aid}
	var res ActionResult
	var err error
	if mode == "proxy_swap" || mode == "nil" || mode == "empty" || mode == "resolved" || mode == "direct" {
		id := "chosen"
		if mode == "direct" {
			id = "direct"
		}
		vt.ExpectedProfileID = ""
		res, err = m.VerifiedDownload(context.Background(), vt, DownloadRequest{ProxyID: id, SMDP: "smdp.example.test"})
	} else {
		res, err = m.VerifiedDeleteProfile(context.Background(), vt, aid, "", false)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "trace.log"))
	log := string(raw)
	writesA := strings.Count(log, "A profile delete") + strings.Count(log, "A profile download")
	writesB := strings.Count(log, "B profile delete") + strings.Count(log, "B profile download")
	viaProxy := strings.Contains(log, "download -s proxy=socks5h://127.0.0.1:19000")
	switch mode {
	case "stable", "resolved", "direct":
		if err != nil || !res.OK || writesA != 1 || writesB != 0 || viaProxy != (mode == "resolved") {
			t.Fatalf("mode=%s valid write failed: res=%+v err=%v log=%s", mode, res, err, log)
		}
	default:
		if err == nil || res.OK || writesA+writesB > 0 {
			t.Fatalf("mode=%s expected refused with zero writes: res=%+v err=%v log=%s", mode, res, err, log)
		}
	}
}

func TestStage2ELastDriverAndProxyLookupSwapBlocked(t *testing.T) {
	for _, mode := range []string{"stable", "driver_swap", "proxy_swap"} {
		t.Run(mode, func(t *testing.T) { stage2eRunChip(t, mode) })
	}
}

func TestStage2EExplicitProxyMissingOrEmptyRefused(t *testing.T) {
	for _, mode := range []string{"nil", "empty", "resolved", "direct"} {
		t.Run(mode, func(t *testing.T) { stage2eRunChip(t, mode) })
	}
}
