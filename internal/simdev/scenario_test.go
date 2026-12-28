package simdev

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/store"
	"github.com/sfdio/vowifi-gw/internal/v2runtime"
)

func TestStage3AValidateScenario(t *testing.T) {
	if _, err := ValidateScenario(""); err == nil {
		t.Fatal("empty scenario must fail")
	}
	if _, err := ValidateScenario("unknown"); err == nil {
		t.Fatal("unknown scenario must fail")
	}
	if got, err := ValidateScenario("default"); err != nil || got != "default" {
		t.Fatalf("expected default, got %q err=%v", got, err)
	}
	if got, err := ValidateScenario("DEMO"); err != nil || got != "default" {
		t.Fatalf("expected demo->default, got %q err=%v", got, err)
	}
}

func TestStage3AScenarioTransitions(t *testing.T) {
	st, err := store.OpenV2(filepath.Join(t.TempDir(), "sim.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	h := NewHarness(st)
	if err := h.SeedDemoStore(); err != nil {
		t.Fatal(err)
	}
	mgr := gateway.NewReaderManager(st, h.PCSC, gateway.ReaderManagerOptions{
		EngineFactory: h.EngineFactory(),
		ESIM:          h.ESIM,
		Proxies:       h.Proxies,
	})
	defer mgr.Close()
	h.BindManager(mgr, nil)
	obs := v2runtime.NewObserver(h.PCSC, mgr, v2runtime.ObserverOptions{})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- obs.Run(ctx) }()

	h.waitSettled(ctx, 0)
	check := func(scene int, fn func(byKey map[string]gateway.ReaderSnapshot) bool, desc string) {
		t.Helper()
		if err := h.ApplyScenario(ctx, scene); err != nil {
			t.Fatal(err)
		}
		byKey := make(map[string]gateway.ReaderSnapshot)
		for _, s := range mgr.Snapshots() {
			byKey[s.ReaderKey] = s
		}
		if !fn(byKey) {
			t.Fatalf("scene %d (%s) mismatch: %+v", scene, desc, byKey)
		}
	}

	check(1, func(m map[string]gateway.ReaderSnapshot) bool {
		return m["usb:1-9#0"].ICCID == CardBICCID && m["usb:1-9#0"].State == gateway.StateStandby
	}, "swap to B")
	check(2, func(m map[string]gateway.ReaderSnapshot) bool {
		return m["usb:1-9#0"].State == gateway.StateEmpty && !m["usb:1-9#0"].CardPresent
	}, "remove 01")
	check(3, func(m map[string]gateway.ReaderSnapshot) bool {
		return m["usb:1-9#0"].State == gateway.StateDisconnected
	}, "disconnect 01")
	check(4, func(m map[string]gateway.ReaderSnapshot) bool {
		return m["usb:1-10#0"].ICCID == CardAICCID && m["usb:1-10#0"].State == gateway.StateReady
	}, "move A to 02")

	// Card A must still exist exactly once in the DB!
	cards, err := st.ListSimCards()
	if err != nil {
		t.Fatal(err)
	}
	countA := 0
	for _, c := range cards {
		if c.ICCID == CardAICCID {
			countA++
		}
	}
	if countA != 1 {
		t.Fatalf("expected exactly 1 Card A row after moving slots, got %d", countA)
	}

	check(5, func(m map[string]gateway.ReaderSnapshot) bool {
		return m["usb:1-9#0"].ICCID == CardAICCID && m["usb:1-10#0"].State == gateway.StateEUICCNoProfile
	}, "reinsert A in 01")

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("observer did not exit on cancel")
	}
}
