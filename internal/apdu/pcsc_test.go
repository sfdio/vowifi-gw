//go:build pcsc

package apdu

import "testing"

// Without pcscd or a reader, OpenPCSC must fail cleanly (no panic, no hang).
func TestOpenPCSCWithoutReader(t *testing.T) {
	transport, err := OpenPCSC("no-such-reader-in-ci")
	if err == nil {
		_ = transport.Close()
		t.Skip("a matching PC/SC reader exists on this host")
	}
}
