//go:build !linux || !cgo || noamrcodec

package amrnb

import "errors"

var errUnavailable = errors.New("amrnb: AMR-NB codec not built (needs linux, CGO_ENABLED=1, no noamrcodec tag)")

// Available reports that the codec is not compiled into this binary.
func Available() bool { return false }

type Encoder struct{}

func NewEncoder(bool) (*Encoder, error)               { return nil, errUnavailable }
func (*Encoder) Encode(Mode, []int16) ([]byte, error) { return nil, errUnavailable }
func (*Encoder) Close()                               {}

type Decoder struct{}

func NewDecoder() (*Decoder, error)                   { return nil, errUnavailable }
func (*Decoder) Decode([]byte, bool) ([]int16, error) { return nil, errUnavailable }
func (*Decoder) Close()                               {}
