package web

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// Keep Node optional for Go-only builds and run the panel regressions on
// developer machines and CI runners with the built-in Node test runner.
func TestEmbeddedPanel(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("panel tests require Node.js 18 or newer")
	}
	version, err := exec.Command(node, "-p", "process.versions.node.split('.')[0]").Output()
	if err != nil {
		t.Fatal(err)
	}
	if major, err := strconv.Atoi(strings.TrimSpace(string(version))); err != nil || major < 18 {
		t.Skip("panel tests require Node.js 18 or newer")
	}
	if out, err := exec.Command(node, "--test", "panel_test.mjs").CombinedOutput(); err != nil {
		t.Fatalf("panel tests: %v\n%s", err, out)
	}
}
