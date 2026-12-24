//go:build ((!ios && (!darwin || !arm64 || !amrcodec)) || (ios && !arm64)) && !(linux && cgo && !noamrcodec)

package imscore

import "fmt"

type amrNBCodec struct{}

func AMRNBAvailable() bool { return false }

func newAMRNBCodec() (*amrNBCodec, error) {
	return nil, fmt.Errorf("imscore: AMR-NB is not built into this binary (Linux needs CGO_ENABLED=1; macOS needs -tags amrcodec)")
}

func (c *amrNBCodec) encode([]byte) ([]byte, error) {
	return nil, fmt.Errorf("imscore: AMR-NB encoder is unavailable")
}

func (c *amrNBCodec) encodeMode([]byte, int) ([]byte, error) {
	return nil, fmt.Errorf("imscore: AMR-NB encoder is unavailable")
}

func (c *amrNBCodec) decode([]byte) ([]byte, error) {
	return nil, fmt.Errorf("imscore: AMR-NB decoder is unavailable")
}

func (c *amrNBCodec) close() {}
