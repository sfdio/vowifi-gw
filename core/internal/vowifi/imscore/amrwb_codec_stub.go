//go:build !(linux && cgo && amrwb)

package imscore

import "fmt"

type amrWBCodec struct{}

func AMRWBAvailable() bool { return false }

func newAMRWBCodec() (*amrWBCodec, error) {
	return nil, fmt.Errorf("imscore: AMR-WB is not built into this binary (Linux needs CGO_ENABLED=1 and -tags amrwb)")
}

func (c *amrWBCodec) encodeMode([]byte, int) ([]byte, error) {
	return nil, fmt.Errorf("imscore: AMR-WB encoder is unavailable")
}

func (c *amrWBCodec) decode([]byte) ([]byte, error) {
	return nil, fmt.Errorf("imscore: AMR-WB decoder is unavailable")
}

func (c *amrWBCodec) close() {}
