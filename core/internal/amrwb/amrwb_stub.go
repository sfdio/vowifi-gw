//go:build !(linux && cgo && amrwb)

package amrwb

import "errors"

var errUnavailable = errors.New("amrwb: AMR-WB codec not built (needs linux, CGO_ENABLED=1, and -tags amrwb)")

// Available reports that the codec is not compiled into this binary.
func Available() bool { return false }

type Encoder struct{}

func NewEncoder() (*Encoder, error)                         { return nil, errUnavailable }
func (*Encoder) Encode(Mode, []int16, bool) ([]byte, error) { return nil, errUnavailable }
func (*Encoder) Close()                                     {}

type Decoder struct{}

func NewDecoder() (*Decoder, error)                   { return nil, errUnavailable }
func (*Decoder) Decode([]byte, bool) ([]int16, error) { return nil, errUnavailable }
func (*Decoder) Close()                               {}
