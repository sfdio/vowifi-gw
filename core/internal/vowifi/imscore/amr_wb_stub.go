//go:build !linux || !cgo || noamrcodec

package imscore

type amrWBCodec struct{}

func AMRWBAvailable() bool { return false }

func newAMRWBCodec() (*amrWBCodec, error) { return nil, errWBUnavailable }

func (*amrWBCodec) encode([]byte, int, bool) ([]byte, error) { return nil, errWBUnavailable }

func (*amrWBCodec) decode([]byte, bool) ([]byte, error) { return nil, errWBUnavailable }

func (*amrWBCodec) close() {}
