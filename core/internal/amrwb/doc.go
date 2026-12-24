// Package amrwb wraps the system libvo-amrwbenc (encoder) and
// libopencore-amrwb (decoder) libraries with cgo for 16 kHz AMR-WB speech.
//
// It is compiled on Linux with CGO_ENABLED=1 and the amrwb build tag; otherwise
// Available reports false and callers fall back to AMR-NB / G.711.
package amrwb

// FrameSamples is one 20 ms frame of 16 kHz mono PCM.
const FrameSamples = 320

// Mode is an AMR-WB codec mode (0 = 6.60 kbit/s ... 8 = 23.85 kbit/s).
type Mode int

const (
	WB660  Mode = 0
	WB885  Mode = 1
	WB1265 Mode = 2
	WB1425 Mode = 3
	WB1585 Mode = 4
	WB1825 Mode = 5
	WB1985 Mode = 6
	WB2305 Mode = 7
	WB2385 Mode = 8
)

// frameBytes is the IF1/MIME storage-format size (1 ToC byte + speech bytes)
// per RFC 4867 / 3GPP TS 26.201 frame type index.
var frameBytes = [16]int{
	0:  18, // 6.60 kbit/s (132 bits -> 17 bytes + ToC)
	1:  24, // 8.85 kbit/s (177 bits -> 23 bytes + ToC)
	2:  33, // 12.65 kbit/s (253 bits -> 32 bytes + ToC)
	3:  37, // 14.25 kbit/s (285 bits -> 36 bytes + ToC)
	4:  41, // 15.85 kbit/s (317 bits -> 40 bytes + ToC)
	5:  47, // 18.25 kbit/s (365 bits -> 46 bytes + ToC)
	6:  51, // 19.85 kbit/s (397 bits -> 50 bytes + ToC)
	7:  59, // 23.05 kbit/s (461 bits -> 58 bytes + ToC)
	8:  61, // 23.85 kbit/s (477 bits -> 60 bytes + ToC)
	9:  6,  // SID (40 bits -> 5 bytes + ToC)
	14: 1,  // SPEECH_LOST
	15: 1,  // NO_DATA
}

// FrameBytes returns the storage-format frame size (including ToC byte) for an
// AMR-WB frame type index.
func FrameBytes(ft int) (int, bool) {
	if ft < 0 || ft >= len(frameBytes) {
		return 0, false
	}
	n := frameBytes[ft]
	if n == 0 {
		return 0, false
	}
	return n, true
}
