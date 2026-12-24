//go:build linux && cgo && amrwb

package amrwb

/*
#cgo LDFLAGS: -lvo-amrwbenc -lopencore-amrwb -lm
#include <stdlib.h>
#include <vo-amrwbenc/enc_if.h>
#include <opencore-amrwb/dec_if.h>
*/
import "C"

import (
	"errors"
	"unsafe"
)

// Available reports that the AMR-WB codec is compiled into this binary.
func Available() bool { return true }

// Encoder is one AMR-WB encoder state. It is not safe for concurrent use.
type Encoder struct{ state unsafe.Pointer }

// NewEncoder allocates a VisualOn AMR-WB encoder state.
func NewEncoder() (*Encoder, error) {
	state := C.E_IF_init()
	if state == nil {
		return nil, errors.New("amrwb: encoder init failed")
	}
	return &Encoder{state: state}, nil
}

// Encode compresses one 320-sample (20 ms @ 16 kHz) PCM frame into one
// IF1/MIME storage-format frame (ToC byte followed by speech bits, matching
// RFC 4867 octet-aligned RTP).
func (e *Encoder) Encode(mode Mode, samples []int16, dtx bool) ([]byte, error) {
	if e == nil || e.state == nil {
		return nil, errors.New("amrwb: encoder is closed")
	}
	if len(samples) != FrameSamples {
		return nil, errors.New("amrwb: encoder needs exactly 320 samples")
	}
	if mode < WB660 || mode > WB2385 {
		return nil, errors.New("amrwb: invalid mode")
	}
	var speech [FrameSamples]C.short
	for i, v := range samples {
		speech[i] = C.short(v)
	}
	var out [128]C.uchar
	dtxFlag := C.int(0)
	if dtx {
		dtxFlag = 1
	}
	n := int(C.E_IF_encode(e.state, C.int(mode), &speech[0], &out[0], dtxFlag))
	if n < 1 || n > len(out) {
		return nil, errors.New("amrwb: encoder returned no frame")
	}
	return C.GoBytes(unsafe.Pointer(&out[0]), C.int(n)), nil
}

// Close releases the native encoder state. It is idempotent.
func (e *Encoder) Close() {
	if e != nil && e.state != nil {
		C.E_IF_exit(e.state)
		e.state = nil
	}
}

// Decoder is one AMR-WB decoder state. It is not safe for concurrent use.
type Decoder struct{ state unsafe.Pointer }

// NewDecoder allocates an OpenCORE AMR-WB decoder state.
func NewDecoder() (*Decoder, error) {
	state := C.D_IF_init()
	if state == nil {
		return nil, errors.New("amrwb: decoder init failed")
	}
	return &Decoder{state: state}, nil
}

// Decode expands one IF1/MIME storage-format frame into 320 samples (20 ms @ 16 kHz).
func (d *Decoder) Decode(frame []byte, bfi bool) ([]int16, error) {
	if d == nil || d.state == nil {
		return nil, errors.New("amrwb: decoder is closed")
	}
	if len(frame) < 1 {
		return nil, errors.New("amrwb: empty frame")
	}
	ft := int((frame[0] >> 3) & 0x0f)
	need, ok := FrameBytes(ft)
	if !ok || len(frame) < need {
		return nil, errors.New("amrwb: truncated or unsupported frame")
	}
	in := C.CBytes(frame[:need])
	defer C.free(in)
	flag := C.int(0)
	if bfi {
		flag = 1
	}
	out := make([]int16, FrameSamples)
	C.D_IF_decode(d.state, (*C.uchar)(in), (*C.short)(unsafe.Pointer(&out[0])), flag)
	return out, nil
}

// Close releases the native decoder state. It is idempotent.
func (d *Decoder) Close() {
	if d != nil && d.state != nil {
		C.D_IF_exit(d.state)
		d.state = nil
	}
}
