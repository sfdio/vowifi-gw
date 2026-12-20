package web

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureSelfSigned(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	cert, key, fp, err := EnsureSelfSigned(dir, "192.0.2.5:7575")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	for _, h := range []string{"localhost", "127.0.0.1", "::1", "192.0.2.5"} {
		if err := leaf.VerifyHostname(h); err != nil {
			t.Errorf("%s not covered: %v", h, err)
		}
	}
	if st, _ := os.Stat(key); st.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v", st.Mode().Perm())
	}
	// Reused when still valid for the same hosts.
	_, _, fp2, err := EnsureSelfSigned(dir, "192.0.2.5:7575")
	if err != nil || fp2 != fp {
		t.Fatalf("not reused: %v %s %s", err, fp, fp2)
	}
	// Reissued when the listen host changes.
	_, _, fp3, err := EnsureSelfSigned(dir, "198.51.100.9:7575")
	if err != nil || fp3 == fp {
		t.Fatalf("not reissued: %v", err)
	}
	// Reissued when the files are corrupt.
	os.WriteFile(cert, []byte("junk"), 0o644)
	if _, _, fp4, err := EnsureSelfSigned(dir, "198.51.100.9:7575"); err != nil || fp4 == fp3 {
		t.Fatalf("corrupt cert not replaced: %v", err)
	}
}
