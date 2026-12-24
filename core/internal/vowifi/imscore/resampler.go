package imscore

import "encoding/binary"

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

// resampler8to16 upsamples 20 ms 8 kHz s16le mono PCM (320 bytes / 160 samples)
// to 16 kHz s16le mono PCM (640 bytes / 320 samples) using a stateful 11-tap
// half-band FIR filter with exact dyadic coefficients.
type resampler8to16 struct {
	hist [5]int16
}

func (r *resampler8to16) process(pcm8k []byte) []byte {
	var s [5 + 160]float64
	for i := 0; i < 5; i++ {
		s[i] = float64(r.hist[i])
	}
	for i := 0; i < 160; i++ {
		s[5+i] = float64(int16(binary.LittleEndian.Uint16(pcm8k[i*2:])))
	}
	out := make([]byte, 640)
	for i := 0; i < 160; i++ {
		c := i + 2
		even := s[c]
		odd := 0.625*(s[c]+s[c+1]) - 0.15625*(s[c-1]+s[c+2]) + 0.03125*(s[c-2]+s[c+3])
		binary.LittleEndian.PutUint16(out[i*4:], uint16(clampPCM16(even)))
		binary.LittleEndian.PutUint16(out[i*4+2:], uint16(clampPCM16(odd)))
	}
	for i := 0; i < 5; i++ {
		r.hist[i] = int16(binary.LittleEndian.Uint16(pcm8k[(155+i)*2:]))
	}
	return out
}

// resampler16to8 downsamples 20 ms 16 kHz s16le mono PCM (640 bytes / 320 samples)
// to 8 kHz s16le mono PCM (320 bytes / 160 samples) using a stateful 11-tap
// half-band FIR anti-aliasing filter with exact dyadic coefficients.
type resampler16to8 struct {
	hist [10]int16
}

func (r *resampler16to8) process(pcm16k []byte) []byte {
	var s [10 + 320]float64
	for i := 0; i < 10; i++ {
		s[i] = float64(r.hist[i])
	}
	for i := 0; i < 320; i++ {
		s[10+i] = float64(int16(binary.LittleEndian.Uint16(pcm16k[i*2:])))
	}
	out := make([]byte, 320)
	for i := 0; i < 160; i++ {
		c := 5 + 2*i
		v := 0.5*s[c] + 0.3125*(s[c-1]+s[c+1]) - 0.078125*(s[c-3]+s[c+3]) + 0.015625*(s[c-5]+s[c+5])
		binary.LittleEndian.PutUint16(out[i*2:], uint16(clampPCM16(v)))
	}
	for i := 0; i < 10; i++ {
		r.hist[i] = int16(binary.LittleEndian.Uint16(pcm16k[(310+i)*2:]))
	}
	return out
}
