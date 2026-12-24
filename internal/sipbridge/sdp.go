package sipbridge

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

type SDPInfo struct {
	IP            string
	Port          int
	PayloadType   byte
	Codec         string // G722 | PCMU | PCMA
	OfferedCodecs []byte
	Direction     string // sendrecv | sendonly | recvonly | inactive
	DTMFPT        byte
	HasDTMF       bool
}

// ParseSDP extracts audio connection IP, port, direction, preferred codec (G722 > PCMA > PCMU), and DTMF PT.
func ParseSDP(raw []byte) (SDPInfo, error) {
	var info SDPInfo
	info.DTMFPT = DefaultDTMFPT
	info.Direction = "sendrecv"
	var globalIP, mediaIP string
	var globalDir, mediaDir string
	var inAudio bool
	var offered []byte
	rtpmap := make(map[byte]string)

	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if len(line) < 2 || line[1] != '=' {
			continue
		}
		key, val := line[0], strings.TrimSpace(line[2:])
		switch key {
		case 'c':
			fields := strings.Fields(val)
			if len(fields) >= 3 && (fields[1] == "IP4" || fields[1] == "IP6") {
				ip := strings.Split(fields[2], "/")[0]
				if inAudio {
					mediaIP = ip
				} else {
					globalIP = ip
				}
			}
		case 'm':
			fields := strings.Fields(val)
			if len(fields) >= 4 && fields[0] == "audio" {
				inAudio = true
				p, err := strconv.Atoi(fields[1])
				if err == nil {
					info.Port = p
				}
				for _, ptStr := range fields[3:] {
					if pt, err := strconv.Atoi(ptStr); err == nil && pt >= 0 && pt <= 127 {
						offered = append(offered, byte(pt))
					}
				}
			} else {
				inAudio = false
			}
		case 'a':
			lowerVal := strings.ToLower(val)
			switch lowerVal {
			case "sendrecv", "sendonly", "recvonly", "inactive":
				if inAudio {
					mediaDir = lowerVal
				} else {
					globalDir = lowerVal
				}
				continue
			}
			if !inAudio || !strings.HasPrefix(val, "rtpmap:") {
				continue
			}
			rest := strings.TrimPrefix(val, "rtpmap:")
			parts := strings.Fields(rest)
			if len(parts) < 2 {
				continue
			}
			pt, err := strconv.Atoi(parts[0])
			if err != nil {
				continue
			}
			enc := strings.ToLower(parts[1])
			rtpmap[byte(pt)] = enc
			if strings.HasPrefix(enc, "telephone-event/8000") {
				info.DTMFPT = byte(pt)
				info.HasDTMF = true
			}
		}
	}

	info.IP = mediaIP
	if info.IP == "" {
		info.IP = globalIP
	}
	if mediaDir != "" {
		info.Direction = mediaDir
	} else if globalDir != "" {
		info.Direction = globalDir
	}
	if info.IP == "" || info.Port <= 0 {
		return info, fmt.Errorf("sdp: missing audio IP or port")
	}
	// Prefer G.722 (16 kHz wideband HD Voice), then PCMA, then PCMU.
	hasG722, hasPCMA, hasPCMU := false, false, false
	for _, pt := range offered {
		enc := rtpmap[pt]
		switch {
		case pt == PayloadG722 && (enc == "" || strings.HasPrefix(enc, "g722/8000")):
			if !hasG722 {
				hasG722 = true
				info.OfferedCodecs = append(info.OfferedCodecs, PayloadG722)
			}
		case pt == PayloadPCMA:
			if !hasPCMA {
				hasPCMA = true
				info.OfferedCodecs = append(info.OfferedCodecs, PayloadPCMA)
			}
		case pt == PayloadPCMU:
			if !hasPCMU {
				hasPCMU = true
				info.OfferedCodecs = append(info.OfferedCodecs, PayloadPCMU)
			}
		}
	}
	switch {
	case hasG722:
		info.PayloadType = PayloadG722
		info.Codec = "G722"
	case hasPCMA:
		info.PayloadType = PayloadPCMA
		info.Codec = "PCMA"
	case hasPCMU:
		info.PayloadType = PayloadPCMU
		info.Codec = "PCMU"
	default:
		return info, fmt.Errorf("sdp: remote did not offer G722, PCMA, or PCMU")
	}
	return info, nil
}

// BuildSDPOffer builds an SDP offering G.722 (16 kHz), PCMA, PCMU, and RFC 4733 telephone-event.
// Per RFC 3551, G.722 uses static payload type 9 and RTP clock rate 8000 in SDP.
func BuildSDPOffer(ip string, port int, sessionID uint32) []byte {
	family := "IP4"
	if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil {
		family = "IP6"
	}
	s := fmt.Sprintf(
		"v=0\r\no=vowifi-gw %d %d IN %s %s\r\ns=vowifi-gw\r\nc=IN %s %s\r\nt=0 0\r\n"+
			"m=audio %d RTP/AVP 9 8 0 101\r\n"+
			"a=rtpmap:9 G722/8000\r\n"+
			"a=rtpmap:8 PCMA/8000\r\n"+
			"a=rtpmap:0 PCMU/8000\r\n"+
			"a=rtpmap:101 telephone-event/8000\r\n"+
			"a=fmtp:101 0-15\r\n"+
			"a=ptime:20\r\na=sendrecv\r\n",
		sessionID, sessionID, family, ip, family, ip, port,
	)
	return []byte(s)
}

// BuildSDPAnswer builds a sendrecv SDP answer with the chosen codec.
func BuildSDPAnswer(ip string, port int, sessionID uint32, codecPT byte, dtmfPT byte, includeDTMF bool) []byte {
	return BuildSDPAnswerWithDir(ip, port, sessionID, sessionID, codecPT, dtmfPT, includeDTMF, "sendrecv")
}

// BuildSDPAnswerWithDir builds an SDP answer with explicit origin version and media direction.
func BuildSDPAnswerWithDir(ip string, port int, sessionID, version uint32, codecPT, dtmfPT byte, includeDTMF bool, direction string) []byte {
	family := "IP4"
	if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil {
		family = "IP6"
	}
	switch strings.ToLower(strings.TrimSpace(direction)) {
	case "sendonly", "recvonly", "inactive":
		direction = strings.ToLower(strings.TrimSpace(direction))
	default:
		direction = "sendrecv"
	}
	codecName := "PCMA/8000"
	switch codecPT {
	case PayloadG722:
		codecName = "G722/8000"
	case PayloadPCMU:
		codecName = "PCMU/8000"
	}
	payloads := strconv.Itoa(int(codecPT))
	attrs := fmt.Sprintf("a=rtpmap:%d %s\r\n", codecPT, codecName)
	if includeDTMF {
		payloads += " " + strconv.Itoa(int(dtmfPT))
		attrs += fmt.Sprintf("a=rtpmap:%d telephone-event/8000\r\na=fmtp:%d 0-15\r\n", dtmfPT, dtmfPT)
	}
	s := fmt.Sprintf(
		"v=0\r\no=vowifi-gw %d %d IN %s %s\r\ns=vowifi-gw\r\nc=IN %s %s\r\nt=0 0\r\n"+
			"m=audio %d RTP/AVP %s\r\n%sa=ptime:20\r\na=%s\r\n",
		sessionID, version, family, ip, family, ip, port, payloads, attrs, direction,
	)
	return []byte(s)
}
