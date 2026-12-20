//go:build !pcsc

package apdu

import "errors"

// PCSCAvailable reports whether this binary was built with the pcsc tag.
const PCSCAvailable = false

// OpenPCSC is unavailable without the pcsc build tag (cgo + libpcsclite).
func OpenPCSC(string) (Transport, error) {
	return nil, errors.New("apdu: built without PC/SC support; rebuild with -tags pcsc")
}
