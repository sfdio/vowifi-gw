package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/store"
)

func mapEnv(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestStage3AParseStartupConfig(t *testing.T) {
	// Invalid architecture must fail.
	if _, err := parseStartupConfig(mapEnv(map[string]string{"VOWIFI_ARCH": "v3"})); err == nil {
		t.Fatal("expected error for invalid VOWIFI_ARCH")
	}
	// Default stays v1 with v1 db path.
	v1, err := parseStartupConfig(mapEnv(map[string]string{"VOWIFI_DATA_DIR": "/tmp/d"}))
	if err != nil {
		t.Fatal(err)
	}
	if v1.Arch != "v1" || filepath.Base(v1.DBPath) != "vowifi-gw.db" {
		t.Fatalf("unexpected v1 defaults: %+v", v1)
	}
	// V2 defaults to distinct db filename.
	v2, err := parseStartupConfig(mapEnv(map[string]string{"VOWIFI_ARCH": "v2", "VOWIFI_DATA_DIR": "/tmp/d"}))
	if err != nil {
		t.Fatal(err)
	}
	if v2.Arch != "v2" || filepath.Base(v2.DBPath) != "vowifi-gw-v2.db" {
		t.Fatalf("unexpected v2 defaults: %+v", v2)
	}
	// Empty or invalid sim scenario must fail fast and never fall back to real hardware.
	if _, err := parseStartupConfig(mapEnv(map[string]string{"VOWIFI_ARCH": "v2", "VOWIFI_V2_SIM_SCENARIO": ""})); err == nil {
		t.Fatal("expected error for empty VOWIFI_V2_SIM_SCENARIO")
	}
	if _, err := parseStartupConfig(mapEnv(map[string]string{"VOWIFI_ARCH": "v2", "VOWIFI_V2_SIM_SCENARIO": "real"})); err == nil {
		t.Fatal("expected error for unknown VOWIFI_V2_SIM_SCENARIO")
	}
	// Sim scenario under v1 must fail.
	if _, err := parseStartupConfig(mapEnv(map[string]string{"VOWIFI_ARCH": "v1", "VOWIFI_V2_SIM_SCENARIO": "default"})); err == nil {
		t.Fatal("expected error for sim scenario under v1")
	}
}

func TestStage3AValidateV2Database(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	// Missing DB refused by default.
	missing := filepath.Join(dir, "missing.db")
	if _, err := validateV2Database(ctx, missing, false); err == nil {
		t.Fatal("missing DB must fail without allowInitDB")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("validateV2Database must not create missing file")
	}
	// Allowed with explicit allowInitDB.
	if isNew, err := validateV2Database(ctx, missing, true); err != nil || !isNew {
		t.Fatalf("expected isNew=true err=nil, got isNew=%v err=%v", isNew, err)
	}

	// Empty 0-byte file refused by default.
	empty := filepath.Join(dir, "empty.db")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := validateV2Database(ctx, empty, false); err == nil {
		t.Fatal("empty DB must fail without allowInitDB")
	}
	if isNew, err := validateV2Database(ctx, empty, true); err != nil || !isNew {
		t.Fatalf("expected empty allowed when allowInitDB=true, got %v %v", isNew, err)
	}

	// Directory refused even when allowInitDB=true.
	if _, err := validateV2Database(ctx, dir, true); err == nil {
		t.Fatal("directory path must fail")
	}

	// V1 DB refused by V2 without altering it.
	v1Path := filepath.Join(dir, "v1.db")
	v1st, err := store.Open(v1Path)
	if err != nil {
		t.Fatal(err)
	}
	_ = v1st.Close()
	beforeStat, _ := os.Stat(v1Path)
	if _, err := validateV2Database(ctx, v1Path, true); err == nil {
		t.Fatal("V2 must reject V1 DB even with allowInitDB=true")
	}
	afterStat, _ := os.Stat(v1Path)
	if beforeStat.Size() != afterStat.Size() {
		t.Fatal("rejected V1 DB size changed")
	}

	// Valid V2 DB passes validateV2Database and is rejected by V1 store.Open.
	v2Path := filepath.Join(dir, "v2.db")
	v2st, err := store.OpenV2(v2Path)
	if err != nil {
		t.Fatal(err)
	}
	_ = v2st.Close()
	if isNew, err := validateV2Database(ctx, v2Path, false); err != nil || isNew {
		t.Fatalf("expected existing v2 db valid with isNew=false, got %v %v", isNew, err)
	}
	if _, err := store.Open(v2Path); err == nil {
		t.Fatal("V1 store.Open must reject V2 DB")
	}
}

func TestStage3AStartV2AuthAndGracefulShutdown(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Empty password without insecure flag must fail before touching DB.
	cfgNoPwd, err := parseStartupConfig(mapEnv(map[string]string{
		"VOWIFI_ARCH":            "v2",
		"VOWIFI_V2_SIM_SCENARIO": "default",
		"VOWIFI_LISTEN_ADDR":     "127.0.0.1:0",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := startV2Runtime(cfgNoPwd, logger); err == nil {
		t.Fatal("V2 empty password without insecure flag must fail")
	}

	// Empty password with insecure flag on non-loopback must fail.
	cfgWildcard, err := parseStartupConfig(mapEnv(map[string]string{
		"VOWIFI_ARCH":                    "v2",
		"VOWIFI_V2_SIM_SCENARIO":         "default",
		"VOWIFI_V2_ALLOW_INSECURE_LOCAL": "true",
		"VOWIFI_LISTEN_ADDR":             ":0",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := startV2Runtime(cfgWildcard, logger); err == nil {
		t.Fatal("V2 insecure local mode on wildcard bind must fail")
	}

	// Valid sim mode with password starts, serves minimal health, blocks unauth v2, shuts down cleanly.
	cfg, err := parseStartupConfig(mapEnv(map[string]string{
		"VOWIFI_ARCH":            "v2",
		"VOWIFI_V2_SIM_SCENARIO": "default",
		"VOWIFI_LISTEN_ADDR":     "127.0.0.1:0",
		"VOWIFI_ADMIN_PASSWORD":  "test-pass-3a",
	}))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := startV2Runtime(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	baseURL := "http://" + rt.listenAddr
	client := &http.Client{Timeout: 3 * time.Second}

	resp, err := client.Get(baseURL + "/api/health")
	if err != nil {
		rt.Close()
		t.Fatal(err)
	}
	var pub map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&pub)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(pub) != 3 || pub["arch"] != "v2" {
		rt.Close()
		t.Fatalf("unexpected public health: status=%d body=%v", resp.StatusCode, pub)
	}

	resp2, err := client.Get(baseURL + "/api/v2/readers")
	if err != nil {
		rt.Close()
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		rt.Close()
		t.Fatalf("expected 401 unauthenticated, got %d", resp2.StatusCode)
	}

	done := make(chan struct{})
	go func() {
		rt.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(6 * time.Second):
		t.Fatal("v2Runtime.Close did not finish cleanly within 6s")
	}
}

func TestStage3AControlledRestartReprobe(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dbPath := filepath.Join(t.TempDir(), "restart-v2.db")
	cfg, err := parseStartupConfig(mapEnv(map[string]string{
		"VOWIFI_ARCH":             "v2",
		"VOWIFI_DB_PATH":          dbPath,
		"VOWIFI_V2_ALLOW_INIT_DB": "true",
		"VOWIFI_V2_SIM_SCENARIO":  "default",
		"VOWIFI_LISTEN_ADDR":      "127.0.0.1:0",
		"VOWIFI_ADMIN_PASSWORD":   "restart-pass",
	}))
	if err != nil {
		t.Fatal(err)
	}
	// First boot initializes DB, seeds demo data, and settles scenario 0.
	rt1, err := startV2Runtime(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c := rt1.sim.Counters(); c.OpenCount > 0 && c.OverviewCount > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := rt1.sim.ApplyScenario(context.Background(), 4); err != nil {
		rt1.Close()
		t.Fatal(err)
	}
	rt1.Close()

	// Second boot reuses the EXISTING V2 DB (allowInitDB=false!) and runs controlled re-probe.
	cfg2 := cfg
	cfg2.AllowInitDB = false
	rt2, err := startV2Runtime(cfg2, logger)
	if err != nil {
		t.Fatalf("second boot on existing v2 db failed: %v", err)
	}
	defer rt2.Close()

	// Wait for controlled initial re-probe on boot 2.
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c := rt2.sim.Counters(); c.OpenCount > 0 && c.OverviewCount > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if c := rt2.sim.Counters(); c.OpenCount == 0 || c.OverviewCount == 0 {
		t.Fatalf("expected controlled re-probe on restart, got counters=%+v", c)
	}
	// Verify Card A remains strictly 1 row across restart.
	cards, err := rt2.store.ListSimCards()
	if err != nil {
		t.Fatal(err)
	}
	countA := 0
	for _, c := range cards {
		if c.ICCID == "8901410427960534102" {
			countA++
		}
	}
	if countA != 1 {
		t.Fatalf("expected exactly 1 Card A across restart, got %d", countA)
	}
}
