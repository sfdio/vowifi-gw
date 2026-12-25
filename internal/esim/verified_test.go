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
