package sipbridge

import (
	"crypto/rand"
	"encoding/binary"
	"errors"

	"github.com/gotranspile/g722"
)

const (
	PayloadPCMU        byte = 0
	PayloadPCMA        byte = 8
	PayloadG722        byte = 9
	DefaultDTMFPT      byte = 101
	SamplesPerFrame         = 160
	PCMBytesPerFrame        = SamplesPerFrame * 2 // 320 bytes (20 ms @ 8kHz s16le mono)
	SamplesPerFrameWB       = 320
	PCMBytesPerFrameWB      = SamplesPerFrameWB * 2 // 640 bytes (20 ms @ 16kHz s16le mono)
	RTPHeaderLen            = 12
)

// G722Encoder wraps a stateful ITU-T G.722 64 kbit/s 16 kHz encoder.
type G722Encoder struct {
	enc *g722.Encoder
}

func NewG722Encoder() *G722Encoder {
	return &G722Encoder{enc: g722.NewEncoder(g722.Rate64000, 0)}
}

// Encode converts 16 kHz s16le mono PCM (640 bytes = 320 samples) into G.722 (160 bytes).
func (e *G722Encoder) Encode(pcm []byte) []byte {
	nSamples := len(pcm) / 2
	samples := make([]int16, nSamples)
	for i := 0; i < nSamples; i++ {
		samples[i] = int16(binary.LittleEndian.Uint16(pcm[i*2:]))
	}
	dst := make([]byte, nSamples/2)
	n := e.enc.Encode(dst, samples)
	return dst[:n]
}

// G722Decoder wraps a stateful ITU-T G.722 64 kbit/s 16 kHz decoder.
type G722Decoder struct {
	dec *g722.Decoder
}

func NewG722Decoder() *G722Decoder {
	return &G722Decoder{dec: g722.NewDecoder(g722.Rate64000, 0)}
}

// Decode converts G.722 (160 bytes per 20 ms) into 16 kHz s16le mono PCM (640 bytes).
func (d *G722Decoder) Decode(payload []byte) []byte {
	dst := make([]int16, len(payload)*2)
	n := d.dec.Decode(dst, payload)
	out := make([]byte, n*2)
	for i := 0; i < n; i++ {
		binary.LittleEndian.PutUint16(out[i*2:], uint16(dst[i]))
	}
	return out
}

func clampPCM16(v float64) int16 {
	if v > 32767 {
		return 32767
	}
	if v < -32768 {
		return -32768
	}
	if v >= 0 {
		return int16(v + 0.5)
	}
	return int16(v - 0.5)
}

// resampler8to16 upsamples 20 ms 8 kHz s16le mono PCM (320 bytes) to 16 kHz (640 bytes).
type resampler8to16 struct {
	hist [5]int16
}

func (r *resampler8to16) process(pcm8k []byte) []byte {
	var s [5 + SamplesPerFrame]float64
	for i := 0; i < 5; i++ {
		s[i] = float64(r.hist[i])
	}
	for i := 0; i < SamplesPerFrame; i++ {
		s[5+i] = float64(int16(binary.LittleEndian.Uint16(pcm8k[i*2:])))
	}
	out := make([]byte, PCMBytesPerFrameWB)
	for i := 0; i < SamplesPerFrame; i++ {
		c := i + 2
		even := s[c]
		odd := 0.625*(s[c]+s[c+1]) - 0.15625*(s[c-1]+s[c+2]) + 0.03125*(s[c-2]+s[c+3])
		binary.LittleEndian.PutUint16(out[i*4:], uint16(clampPCM16(even)))
		binary.LittleEndian.PutUint16(out[i*4+2:], uint16(clampPCM16(odd)))
	}
	for i := 0; i < 5; i++ {
		r.hist[i] = int16(binary.LittleEndian.Uint16(pcm8k[(SamplesPerFrame-5+i)*2:]))
	}
	return out
}

// resampler16to8 downsamples 20 ms 16 kHz s16le mono PCM (640 bytes) to 8 kHz (320 bytes).
type resampler16to8 struct {
	hist [10]int16
}

func (r *resampler16to8) process(pcm16k []byte) []byte {
	var s [10 + SamplesPerFrameWB]float64
	for i := 0; i < 10; i++ {
		s[i] = float64(r.hist[i])
	}
	for i := 0; i < SamplesPerFrameWB; i++ {
		s[10+i] = float64(int16(binary.LittleEndian.Uint16(pcm16k[i*2:])))
	}
	out := make([]byte, PCMBytesPerFrame)
	for i := 0; i < SamplesPerFrame; i++ {
		c := 5 + 2*i
		v := 0.5*s[c] + 0.3125*(s[c-1]+s[c+1]) - 0.078125*(s[c-3]+s[c+3]) + 0.015625*(s[c-5]+s[c+5])
		binary.LittleEndian.PutUint16(out[i*2:], uint16(clampPCM16(v)))
	}
	for i := 0; i < 10; i++ {
		r.hist[i] = int16(binary.LittleEndian.Uint16(pcm16k[(SamplesPerFrameWB-10+i)*2:]))
	}
	return out
}

// LinearToMuLaw encodes a signed 16-bit PCM sample into ITU-T G.711 mu-law.
func LinearToMuLaw(sample int16) byte {
	const bias = 0x84
	const clip = 32635
	pcm := int(sample)
	sign := 0
	if pcm < 0 {
		sign = 0x80
		pcm = -pcm
	}
	if pcm > clip {
		pcm = clip
	}
	pcm += bias
	exp := 7
	for mask := 0x4000; (pcm&mask) == 0 && exp > 0; exp-- {
		mask >>= 1
	}
	mantissa := (pcm >> (exp + 3)) & 0x0F
	return ^byte(sign | (exp << 4) | mantissa)
}

// MuLawToLinear decodes an ITU-T G.711 mu-law byte into signed 16-bit PCM.
func MuLawToLinear(u byte) int16 {
	u = ^u
	sign := u & 0x80
	exp := (u >> 4) & 0x07
	mant := u & 0x0F
	sample := ((int(mant) << 3) + 0x84) << exp
	sample -= 0x84
	if sign != 0 {
		return int16(-sample)
	}
	return int16(sample)
}

// LinearToALaw encodes a signed 16-bit PCM sample into ITU-T G.711 A-law.
func LinearToALaw(sample int16) byte {
	const clip = 32635
	pcm := int(sample)
	sign := 0x00
	if pcm >= 0 {
		sign = 0x80
	} else {
		pcm = -pcm - 1
		if pcm < 0 {
			pcm = 0
		}
	}
	if pcm > clip {
		pcm = clip
	}
	var exp, mant int
	if pcm >= 256 {
		exp = 7
		for mask := 0x4000; (pcm&mask) == 0 && exp > 1; exp-- {
			mask >>= 1
		}
		mant = (pcm >> (exp + 3)) & 0x0F
	} else {
		exp = 0
		mant = pcm >> 4
	}
	return byte(sign|(exp<<4)|mant) ^ 0x55
}

// ALawToLinear decodes an ITU-T G.711 A-law byte into signed 16-bit PCM.
func ALawToLinear(a byte) int16 {
	a ^= 0x55
	t := int(a&0x0F) << 4
	seg := (a & 0x70) >> 4
	switch seg {
	case 0:
		t += 8
	case 1:
		t += 0x108
	default:
		t += 0x108
		t <<= seg - 1
	}
	if a&0x80 != 0 {
		return int16(t)
	}
	return int16(-t)
}

func EncodePCMFrame(pcm []byte, pt byte) []byte {
	out := make([]byte, len(pcm)/2)
	for i := 0; i < len(out); i++ {
		s := int16(binary.LittleEndian.Uint16(pcm[i*2:]))
		if pt == PayloadPCMA {
			out[i] = LinearToALaw(s)
		} else {
			out[i] = LinearToMuLaw(s)
		}
	}
	return out
}

func DecodePCMFrame(payload []byte, pt byte) []byte {
	out := make([]byte, len(payload)*2)
	for i, b := range payload {
		var s int16
		if pt == PayloadPCMA {
			s = ALawToLinear(b)
		} else {
			s = MuLawToLinear(b)
		}
		binary.LittleEndian.PutUint16(out[i*2:], uint16(s))
	}
	return out
}

type RTPPacket struct {
	Marker      bool
	PayloadType byte
	Sequence    uint16
	Timestamp   uint32
	SSRC        uint32
	Payload     []byte
}

func RandomSSRC() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

func EncodeRTP(p RTPPacket) []byte {
	buf := make([]byte, RTPHeaderLen+len(p.Payload))
	buf[0] = 0x80 // Version 2
	b1 := p.PayloadType & 0x7F
	if p.Marker {
		b1 |= 0x80
	}
	buf[1] = b1
	binary.BigEndian.PutUint16(buf[2:4], p.Sequence)
	binary.BigEndian.PutUint32(buf[4:8], p.Timestamp)
	binary.BigEndian.PutUint32(buf[8:12], p.SSRC)
	copy(buf[RTPHeaderLen:], p.Payload)
	return buf
}

func DecodeRTP(raw []byte) (RTPPacket, error) {
	if len(raw) < RTPHeaderLen {
		return RTPPacket{}, errors.New("rtp: packet too short")
	}
	if (raw[0] >> 6) != 2 {
		return RTPPacket{}, errors.New("rtp: unsupported version")
	}
	csrcCount := int(raw[0] & 0x0F)
	off := RTPHeaderLen + csrcCount*4
	if off > len(raw) {
		return RTPPacket{}, errors.New("rtp: truncated CSRC list")
	}
	hasExt := (raw[0] & 0x10) != 0
	if hasExt {
		if off+4 > len(raw) {
			return RTPPacket{}, errors.New("rtp: truncated extension header")
		}
		extWords := int(binary.BigEndian.Uint16(raw[off+2 : off+4]))
		off += 4 + extWords*4
		if off > len(raw) {
			return RTPPacket{}, errors.New("rtp: truncated extension payload")
		}
	}
	end := len(raw)
	if (raw[0] & 0x20) != 0 {
		if end <= off {
			return RTPPacket{}, errors.New("rtp: invalid padding")
		}
		padLen := int(raw[end-1])
		if padLen > end-off {
			return RTPPacket{}, errors.New("rtp: padding exceeds payload")
		}
		end -= padLen
	}
	return RTPPacket{
		Marker:      (raw[1] & 0x80) != 0,
		PayloadType: raw[1] & 0x7F,
		Sequence:    binary.BigEndian.Uint16(raw[2:4]),
		Timestamp:   binary.BigEndian.Uint32(raw[4:8]),
		SSRC:        binary.BigEndian.Uint32(raw[8:12]),
		Payload:     append([]byte(nil), raw[off:end]...),
	}, nil
}

// DecodeRFC4733 decodes an RFC 4733 telephone-event payload.
func DecodeRFC4733(payload []byte) (digit string, end bool, duration uint16, ok bool) {
	if len(payload) < 4 {
		return "", false, 0, false
	}
	event := payload[0]
	end = (payload[1] & 0x80) != 0
	duration = binary.BigEndian.Uint16(payload[2:4])
	switch {
	case event <= 9:
		return string(rune('0' + event)), end, duration, true
	case event == 10:
		return "*", end, duration, true
	case event == 11:
		return "#", end, duration, true
	case event >= 12 && event <= 15:
		return string(rune('A' + (event - 12))), end, duration, true
	default:
		return "", end, duration, false
	}
}
