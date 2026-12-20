//go:build linux && cgo && !noamrcodec

package imscore

import (
	"encoding/binary"
	"fmt"
	"sync"

	"github.com/sfdio/vowifi-gw/core/internal/amrnb"
)

// amrNBCodec owns independent AMR-NB encoder and decoder states built from
// the vendored opencore-amr sources (internal/amrnb). Calls are serialized so
// shutdown cannot release native state while an RTP worker is using it.
type amrNBCodec struct {
	mu      sync.Mutex
	encoder *amrnb.Encoder
	decoder *amrnb.Decoder
}

// AMRNBAvailable reports a codec compiled into this Linux cgo build.
func AMRNBAvailable() bool { return amrnb.Available() }

func newAMRNBCodec() (*amrNBCodec, error) {
	encoder, err := amrnb.NewEncoder(false)
	if err != nil {
		return nil, fmt.Errorf("imscore: initialize AMR-NB codec: %w", err)
	}
	decoder, err := amrnb.NewDecoder()
	if err != nil {
		encoder.Close()
		return nil, fmt.Errorf("imscore: initialize AMR-NB codec: %w", err)
	}
	return &amrNBCodec{encoder: encoder, decoder: decoder}, nil
}

// encode converts one 20 ms, 8 kHz, mono PCM frame into one RFC 4867
// octet-aligned AMR-NB RTP payload (mode 7, 12.2 kbit/s).
func (c *amrNBCodec) encode(pcm []byte) ([]byte, error) {
	if len(pcm) != 320 {
		return nil, fmt.Errorf("imscore: AMR-NB requires 160 PCM samples, got %d bytes", len(pcm))
	}
	samples := make([]int16, amrnb.FrameSamples)
	for index := range samples {
		samples[index] = int16(binary.LittleEndian.Uint16(pcm[index*2:]))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.encoder == nil {
		return nil, fmt.Errorf("imscore: AMR-NB encoder is closed")
	}
	frame, err := c.encoder.Encode(amrnb.MR122, samples)
	if err != nil {
		return nil, fmt.Errorf("imscore: AMR-NB encode: %w", err)
	}
	if len(frame) <= 1 {
		return nil, fmt.Errorf("imscore: AMR-NB encoder returned %d bytes", len(frame))
	}
	// CMR=15 means no mode request. The storage-format frame header is also
	// the single-frame octet-aligned RTP ToC byte.
	payload := make([]byte, len(frame)+1)
	payload[0] = 0xf0
	copy(payload[1:], frame)
	return payload, nil
}

func (c *amrNBCodec) decode(payload []byte) ([]byte, error) {
	if len(payload) < 3 {
		return nil, fmt.Errorf("imscore: truncated AMR-NB RTP payload")
	}
	// Octet-aligned payload: one-byte CMR, then one ToC entry. Only one
	// mode-7 speech frame is accepted, matching ptime=20/mode-set=7.
	toc := payload[1]
	if toc&0x80 != 0 {
		return nil, fmt.Errorf("imscore: multi-frame AMR-NB RTP is not supported")
	}
	if frameType := (toc >> 3) & 0x0f; frameType != 7 {
		return nil, fmt.Errorf("imscore: unsupported AMR-NB frame type %d", frameType)
	}
	if toc&0x04 == 0 {
		return nil, fmt.Errorf("imscore: damaged AMR-NB frame")
	}
	if len(payload) < 33 { // CMR + ToC + 31 speech bytes for MR122.
		return nil, fmt.Errorf("imscore: truncated AMR-NB mode-7 frame")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.decoder == nil {
		return nil, fmt.Errorf("imscore: AMR-NB decoder is closed")
	}
	samples, err := c.decoder.Decode(payload[1:33], false)
	if err != nil {
		return nil, fmt.Errorf("imscore: AMR-NB decode: %w", err)
	}
	pcm := make([]byte, 320)
	for index, sample := range samples {
		binary.LittleEndian.PutUint16(pcm[index*2:], uint16(sample))
	}
	return pcm, nil
}

func (c *amrNBCodec) close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.encoder.Close()
	c.decoder.Close()
	c.encoder, c.decoder = nil, nil
}
