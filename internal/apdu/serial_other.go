//go:build !linux

package apdu

import (
	"errors"
	"io"
)

// OpenSerial is implemented for Linux only.
func OpenSerial(string, int) (io.ReadWriteCloser, error) {
	return nil, errors.New("apdu: serial AT transport requires Linux")
}
