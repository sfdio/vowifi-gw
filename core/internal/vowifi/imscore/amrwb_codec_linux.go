//go:build linux && cgo && amrwb

package imscore

import (
	"encoding/binary"
	"fmt"
	"sync"

	"github.com/sfdio/vowifi-gw/core/internal/amrwb"
)

// amrWBCodec owns independent AMR-WB encoder and decoder states backed by
// libvo-amrwbenc and libopencore-amrwb.
type amrWBCodec struct {
	mu      sync.Mutex
	encoder *amrwb.Encoder
	decoder *amrwb.Decoder
}

// AMRWBAvailable reports whether AMR-WB is compiled into this Linux cgo build.
func AMRWBAvailable() bool { return amrwb.Available() }

func newAMRWBCodec() (*amrWBCodec, error) {
	enc, err := amrwb.NewEncoder()
	if err != nil {
		return nil, fmt.Errorf("imscore: initialize AMR-WB codec: %w", err)
	}
	dec, err := amrwb.NewDecoder()
	if err != nil {
		enc.Close()
		return nil, fmt.Errorf("imscore: initialize AMR-WB codec: %w", err)
	}
	return &amrWBCodec{encoder: enc, decoder: dec}, nil
}

// encodeMode converts one 20 ms, 16 kHz, mono PCM frame (640 bytes) into one
// RFC 4867 octet-aligned AMR-WB RTP payload in mode 0..8.
func (c *amrWBCodec) encodeMode(pcm []byte, mode int) ([]byte, error) {
	if len(pcm) != 640 {
		return nil, fmt.Errorf("imscore: AMR-WB requires 320 PCM samples (640 bytes), got %d bytes", len(pcm))
	}
	if mode < 0 || mode > 8 {
		mode = 8
	}
	samples := make([]int16, amrwb.FrameSamples)
	for i := range samples {
		samples[i] = int16(binary.LittleEndian.Uint16(pcm[i*2:]))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.encoder == nil {
		return nil, fmt.Errorf("imscore: AMR-WB encoder is closed")
	}
	frame, err := c.encoder.Encode(amrwb.Mode(mode), samples, false)
	if err != nil {
		return nil, fmt.Errorf("imscore: AMR-WB encode: %w", err)
	}
	if len(frame) <= 1 {
		return nil, fmt.Errorf("imscore: AMR-WB encoder returned %d bytes", len(frame))
	}
	payload := make([]byte, len(frame)+1)
	payload[0] = 0xf0 // CMR=15 (no mode request)
	copy(payload[1:], frame)
	return payload, nil
}

// decode decodes one or more octet-aligned RFC 4867 AMR-WB frames into 16 kHz
// s16le mono PCM (640 bytes per 20 ms frame).
func (c *amrWBCodec) decode(payload []byte) ([]byte, error) {
	if len(payload) < 2 {
		return nil, fmt.Errorf("imscore: truncated AMR-WB RTP payload")
	}
	tocs := make([]byte, 0, 4)
	offset := 1
	for {
		if offset >= len(payload) {
			return nil, fmt.Errorf("imscore: truncated AMR-WB ToC list")
		}
		toc := payload[offset]
		tocs = append(tocs, toc)
		offset++
		if toc&0x80 == 0 {
			break
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.decoder == nil {
		return nil, fmt.Errorf("imscore: AMR-WB decoder is closed")
	}
	pcm := make([]byte, 0, len(tocs)*640)
	var frameBuf [64]byte
	for _, toc := range tocs {
		ft := int((toc >> 3) & 0x0f)
		frameLen, ok := amrwb.FrameBytes(ft)
		if !ok {
			return nil, fmt.Errorf("imscore: unsupported AMR-WB frame type %d", ft)
		}
		speechLen := frameLen - 1
		if offset+speechLen > len(payload) {
			return nil, fmt.Errorf("imscore: truncated AMR-WB frame type %d", ft)
		}
		qualityOk := (toc & 0x04) != 0
		if ft == 14 || ft == 15 || !qualityOk {
			offset += speechLen
			pcm = append(pcm, make([]byte, 640)...)
			continue
		}
		frameBuf[0] = toc & 0x7f
		copy(frameBuf[1:1+speechLen], payload[offset:offset+speechLen])
		offset += speechLen
		samples, err := c.decoder.Decode(frameBuf[:frameLen], false)
		if err != nil {
			return nil, fmt.Errorf("imscore: AMR-WB decode: %w", err)
		}
		outOff := len(pcm)
		pcm = pcm[:outOff+640]
		for i, s := range samples {
			binary.LittleEndian.PutUint16(pcm[outOff+i*2:], uint16(s))
		}
	}
	return pcm, nil
}

func (c *amrWBCodec) close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.encoder.Close()
	c.decoder.Close()
	c.encoder, c.decoder = nil, nil
}
