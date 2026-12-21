package imscore

import (
	"errors"
	"strings"
)

var errWBUnavailable = errors.New("imscore: AMR-WB encoder or decoder unavailable")

// RFC 4867 speech modes 0-8 and SID (9), excluding ToC and padding.
var wbSpeechBits = [...]int{132, 177, 253, 285, 317, 365, 397, 461, 477, 40}

type wbFormat struct {
	mode    int
	modeSet string
	allowed uint16
	target  int
	wait    bool
}

func (c *callRuntime) widebandEnabled() bool {
	return c.service != nil && c.service.cfg.EnableAMRWB && !c.service.cfg.DisableAMR && AMRWBAvailable()
}

// Parse one AMR-WB payload type independently. Never advertise a packet
// layout we cannot decode. Preserve the peer's mode-set in the answer.
func parseWBFormat(params string) (wbFormat, bool, bool) {
	var f wbFormat
	aligned := false
	seen := make(map[string]bool)
	for _, part := range strings.Split(params, ";") {
		key, value, hasValue := strings.Cut(strings.TrimSpace(part), "=")
		key, value = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(value)
		if key == "" {
			continue
		}
		if !hasValue || seen[key] {
			return wbFormat{}, false, false
		}
		seen[key] = true
		switch key {
		case "octet-align":
			if value != "0" && value != "1" {
				return wbFormat{}, false, false
			}
			aligned = value == "1"
		case "crc", "robust-sorting":
			if value != "0" {
				return wbFormat{}, false, false
			}
		case "interleaving":
			return wbFormat{}, false, false
		case "mode-set":
			var modes []string
			for _, raw := range strings.Split(value, ",") {
				m := strings.TrimSpace(raw)
				if len(m) != 1 || m[0] < '0' || m[0] > '8' {
					return wbFormat{}, false, false
				}
				mode := int(m[0] - '0')
				if f.allowed&(1<<mode) != 0 {
					return wbFormat{}, false, false
				}
				f.allowed |= 1 << mode
				f.mode = max(f.mode, mode)
				modes = append(modes, m)
			}
			f.modeSet = strings.Join(modes, ",")
		}
	}
	if f.modeSet == "" {
		f.mode, f.allowed = 8, 0x1ff
	}
	f.target = f.mode
	return f, aligned, true
}

// Honor valid codec mode requests within the offered subset. Step only
// to an adjacent allowed mode and leave a frame between changes.
func (f *wbFormat) request(mode int) {
	if mode >= 0 && mode <= 8 && f.allowed&(1<<mode) != 0 {
		f.target = mode
	}
}

func (f *wbFormat) nextMode() int {
	if f.wait || f.mode == f.target {
		f.wait = false
		return f.mode
	}
	step := 1
	if f.target < f.mode {
		step = -1
	}
	for f.mode != f.target {
		f.mode += step
		if f.allowed&(1<<f.mode) != 0 {
			break
		}
	}
	f.wait = true
	return f.mode
}

func (f wbFormat) parameters(aligned bool) string {
	v := "octet-align=0"
	if aligned {
		v = "octet-align=1"
	}
	if f.modeSet != "" {
		v += ";mode-set=" + f.modeSet
	}
	return v + ";max-red=0"
}

// One 20 ms frame per packet. The native storage header corresponds to
// a single octet-aligned ToC. Bandwidth-efficient speech starts at bit 10.
func packWB(frame []byte, aligned bool) []byte {
	if aligned {
		return append([]byte{0xf0}, frame...)
	}
	bits := wbSpeechBits[frame[0]>>3]
	out := make([]byte, (10+bits+7)/8)
	writeBits(out, 0, 15, 4)
	writeBits(out, 4, uint64(frame[0]>>2), 6)
	for i := 0; i < bits; i++ {
		writeBits(out, 10+i, uint64(readBit(frame[1:], i)), 1)
	}
	return out
}

func unpackWB(payload []byte, aligned bool) ([]byte, error) {
	if len(payload) < 2 {
		return nil, errors.New("imscore: short AMR-WB packet")
	}
	toc := payload[1]
	if !aligned {
		toc = byte(readBits(payload, 4, 6)) << 2
	}
	ft := int(toc>>3) & 15
	if toc&0x80 != 0 || toc&4 == 0 || ft >= len(wbSpeechBits) {
		return nil, errors.New("imscore: unsupported or damaged AMR-WB frame")
	}
	bits := wbSpeechBits[ft]
	frame := make([]byte, 1+(bits+7)/8)
	frame[0] = toc & 0x7c
	if aligned {
		if len(payload) != len(frame)+1 {
			return nil, errors.New("imscore: invalid octet-aligned AMR-WB length")
		}
		copy(frame[1:], payload[2:])
	} else {
		if len(payload) != (10+bits+7)/8 {
			return nil, errors.New("imscore: invalid bandwidth-efficient AMR-WB length")
		}
		for i := 0; i < bits; i++ {
			writeBits(frame[1:], i, uint64(readBit(payload, 10+i)), 1)
		}
	}
	return frame, nil
}
