// Package pcm16 bridges 20 ms mono s16le frames at 8 or 16 kHz.
package pcm16

import "encoding/binary"

const (
	Narrow = 320
	Wide   = 640
)

// Convert returns nil for incomplete frames. Matching rates pass through
// unchanged, so a wideband browser and a wideband carrier keep all samples.
func Convert(src []byte, size int) []byte {
	if (len(src) != Narrow && len(src) != Wide) || (size != Narrow && size != Wide) {
		return nil
	}
	if len(src) == size {
		return src
	}
	dst := make([]byte, size)
	get := func(i int) int {
		i = min(max(i, 0), len(src)/2-1)
		return int(int16(binary.LittleEndian.Uint16(src[2*i:])))
	}
	put := func(i, v int) {
		binary.LittleEndian.PutUint16(dst[2*i:], uint16(min(max(v, -32768), 32767)))
	}
	if size == Wide {
		for i := 0; i < Narrow/2; i++ {
			put(2*i, get(i))
			put(2*i+1, (get(i)+get(i+1))/2)
		}
	} else {
		// Symmetric half-band low-pass before decimation. Clamp at the
		// two frame boundaries rather than retaining audio across calls.
		for i := 0; i < Narrow/2; i++ {
			j := 2 * i
			sum := 128*get(j) + 78*(get(j-1)+get(j+1)) - 18*(get(j-3)+get(j+3)) + 4*(get(j-5)+get(j+5))
			put(i, sum/256)
		}
	}
	return dst
}
