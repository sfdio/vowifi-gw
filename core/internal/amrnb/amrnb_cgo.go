//go:build linux && cgo && !noamrcodec

package amrnb

/*
#cgo CFLAGS: -I${SRCDIR}/../../third_party/opencore-amr/amrnb
#cgo CXXFLAGS: -w -O2 -fno-exceptions -fno-rtti
#cgo CXXFLAGS: -I${SRCDIR}/../../third_party/opencore-amr/oscl
#cgo CXXFLAGS: -I${SRCDIR}/../../third_party/opencore-amr/amrnb
#cgo CXXFLAGS: -I${SRCDIR}/../../third_party/opencore-amr/opencore/codecs_v2/audio/gsm_amr/amr_nb/common/include
#cgo CXXFLAGS: -I${SRCDIR}/../../third_party/opencore-amr/opencore/codecs_v2/audio/gsm_amr/amr_nb/dec/include
#cgo CXXFLAGS: -I${SRCDIR}/../../third_party/opencore-amr/opencore/codecs_v2/audio/gsm_amr/amr_nb/dec/src
#cgo CXXFLAGS: -I${SRCDIR}/../../third_party/opencore-amr/opencore/codecs_v2/audio/gsm_amr/amr_nb/enc/src
#cgo CXXFLAGS: -I${SRCDIR}/../../third_party/opencore-amr/opencore/codecs_v2/audio/gsm_amr/common/dec/include
#cgo LDFLAGS: -lm
#include <stdlib.h>
#include <interf_enc.h>
#include <interf_dec.h>
*/
import "C"

import (
	"errors"
	"unsafe"
)

// Available reports that the codec is compiled into this binary.
func Available() bool { return true }

// Encoder is one AMR-NB encoder state. It is not safe for concurrent use.
type Encoder struct{ state unsafe.Pointer }

// NewEncoder allocates an encoder; dtx enables discontinuous transmission.
func NewEncoder(dtx bool) (*Encoder, error) {
	flag := C.int(0)
	if dtx {
		flag = 1
	}
	state := C.Encoder_Interface_init(flag)
	if state == nil {
		return nil, errors.New("amrnb: encoder init failed")
	}
	return &Encoder{state: state}, nil
}

// Encode compresses one 160-sample frame into one storage-format frame
// (ToC/header byte followed by the speech bits, RFC 4867 octet-aligned).
func (e *Encoder) Encode(mode Mode, samples []int16) ([]byte, error) {
	if e == nil || e.state == nil {
		return nil, errors.New("amrnb: encoder is closed")
	}
	if len(samples) != FrameSamples {
		return nil, errors.New("amrnb: encoder needs exactly 160 samples")
	}
	if mode < 0 || mode > MR122 {
		return nil, errors.New("amrnb: invalid mode")
	}
	// opencore pre-processes the speech buffer in place: never hand it the
	// caller's slice.
	var speech [FrameSamples]C.short
	for i, v := range samples {
		speech[i] = C.short(v)
	}
	var out [64]C.uchar
	n := int(C.Encoder_Interface_Encode(e.state, C.enum_Mode(mode), &speech[0], &out[0], 0))
	if n < 1 || n > len(out) {
		return nil, errors.New("amrnb: encoder returned no frame")
	}
	return C.GoBytes(unsafe.Pointer(&out[0]), C.int(n)), nil
}

// Close releases the native state. It is idempotent.
func (e *Encoder) Close() {
	if e != nil && e.state != nil {
		C.Encoder_Interface_exit(e.state)
		e.state = nil
	}
}

// Decoder is one AMR-NB decoder state. It is not safe for concurrent use.
type Decoder struct{ state unsafe.Pointer }

// NewDecoder allocates a decoder.
func NewDecoder() (*Decoder, error) {
	state := C.Decoder_Interface_init()
	if state == nil {
		return nil, errors.New("amrnb: decoder init failed")
	}
	return &Decoder{state: state}, nil
}

// frameBytes is the storage-format size (header included) per frame type.
var frameBytes = [16]int{13, 14, 16, 18, 20, 21, 27, 32, 6, 0, 0, 0, 0, 0, 0, 1}

// Decode expands one storage-format frame into 160 samples. A bad or
// lost frame (bfi) produces concealment output.
func (d *Decoder) Decode(frame []byte, bfi bool) ([]int16, error) {
	if d == nil || d.state == nil {
		return nil, errors.New("amrnb: decoder is closed")
	}
	if len(frame) < 1 {
		return nil, errors.New("amrnb: empty frame")
	}
	need := frameBytes[(frame[0]>>3)&0x0f]
	if need == 0 || len(frame) < need {
		return nil, errors.New("amrnb: truncated or unsupported frame")
	}
	// Copy into C memory: the decoder may read the whole frame buffer.
	in := C.CBytes(frame[:need])
	defer C.free(in)
	flag := C.int(0)
	if bfi {
		flag = 1
	}
	out := make([]int16, FrameSamples)
	C.Decoder_Interface_Decode(d.state, (*C.uchar)(in), (*C.short)(unsafe.Pointer(&out[0])), flag)
	return out, nil
}

// Close releases the native state. It is idempotent.
func (d *Decoder) Close() {
	if d != nil && d.state != nil {
		C.Decoder_Interface_exit(d.state)
		d.state = nil
	}
}
