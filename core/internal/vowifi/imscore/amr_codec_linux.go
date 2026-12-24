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
	return c.encodeMode(pcm, 7)
}

func amrNBFrameBytes(frameType int) (int, bool) {
	switch frameType {
	case 0:
		return 13, true
	case 1:
		return 14, true
	case 2:
		return 16, true
	case 3:
		return 18, true
	case 4:
		return 20, true
	case 5:
		return 21, true
	case 6:
		return 27, true
	case 7:
		return 32, true
	case 8:
		return 6, true
	case 15:
		return 1, true
	default:
		return 0, false
	}
}

// encodeMode converts one 20 ms, 8 kHz, mono PCM frame into one RFC 4867
// octet-aligned AMR-NB RTP payload in the requested AMR mode (0..7).
func (c *amrNBCodec) encodeMode(pcm []byte, mode int) ([]byte, error) {
	if len(pcm) != 320 {
		return nil, fmt.Errorf("imscore: AMR-NB requires 160 PCM samples, got %d bytes", len(pcm))
	}
	if mode < 0 || mode > 7 {
		mode = 7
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
	frame, err := c.encoder.Encode(amrnb.Mode(mode), samples)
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
	if len(payload) < 2 {
		return nil, fmt.Errorf("imscore: truncated AMR-NB RTP payload")
	}
	// Octet-aligned RFC 4867 payload: one CMR byte followed by one or more ToC
	// entries and their consecutive speech/SID/NO_DATA frames.
	tocs := make([]byte, 0, 4)
	offset := 1
	for {
		if offset >= len(payload) {
			return nil, fmt.Errorf("imscore: truncated AMR-NB ToC list")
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
		return nil, fmt.Errorf("imscore: AMR-NB decoder is closed")
	}
	pcm := make([]byte, 0, len(tocs)*320)
	var frameBuf [32]byte
	for _, toc := range tocs {
		frameType := int((toc >> 3) & 0x0f)
		frameLen, ok := amrNBFrameBytes(frameType)
		if !ok {
			return nil, fmt.Errorf("imscore: unsupported AMR-NB frame type %d", frameType)
		}
		speechLen := frameLen - 1
		if offset+speechLen > len(payload) {
			return nil, fmt.Errorf("imscore: truncated AMR-NB frame type %d", frameType)
		}
		qualityOk := (toc & 0x04) != 0
		if frameType == 15 || !qualityOk {
			offset += speechLen
			pcm = append(pcm, make([]byte, 320)...)
			continue
		}
		frameBuf[0] = toc & 0x7f
		copy(frameBuf[1:1+speechLen], payload[offset:offset+speechLen])
		offset += speechLen
		samples, err := c.decoder.Decode(frameBuf[:frameLen], false)
		if err != nil {
			return nil, fmt.Errorf("imscore: AMR-NB decode: %w", err)
		}
		outOffset := len(pcm)
		pcm = pcm[:outOffset+320]
		for index, sample := range samples {
			binary.LittleEndian.PutUint16(pcm[outOffset+index*2:], uint16(sample))
		}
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
