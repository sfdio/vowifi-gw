package pcm16

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestConvertFrames(t *testing.T) {
	for _, size := range []int{Narrow, Wide} {
		frame := bytes.Repeat([]byte{0xab, 0x8a}, size/2)
		if &Convert(frame, size)[0] != &frame[0] {
			t.Fatal("matching rate should pass through")
		}
		if !bytes.Equal(Convert(Convert(frame, Narrow+Wide-size), size), frame) {
			t.Fatal("DC level changed across conversion")
		}
		if Convert(frame[1:], size) != nil || Convert(frame, 480) != nil {
			t.Fatal("accepted invalid length")
		}
	}
	// Alternating samples at the Nyquist frequency must not alias to DC.
	tone := bytes.Repeat([]byte{0, 64, 0, 192}, Wide/4)
	narrow := Convert(tone, Narrow)
	for i := 6; i < len(narrow)-6; i += 2 {
		if binary.LittleEndian.Uint16(narrow[i:]) != 0 {
			t.Fatal("high-frequency tone aliased into narrowband")
		}
	}
}
