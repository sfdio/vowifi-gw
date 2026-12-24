package pcsc

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

const (
	USIMAIDPrefix = "A0000000871002"
	ISIMAIDPrefix = "A0000000871004"
)

var (
	ErrUnavailable     = errors.New("pcsc: service unavailable")
	ErrReaderNotFound  = errors.New("pcsc: reader not found")
	ErrNoCard          = errors.New("pcsc: no card in reader")
	ErrCardChanged     = errors.New("pcsc: card ICCID mismatch")
	ErrICCIDUnreadable = errors.New("pcsc: failed to read card ICCID")
)

type ReaderInfo struct {
	Name        string `json:"name"`
	Index       int    `json:"index"`
	USBPath     string `json:"usb_path"`
	CardPresent bool   `json:"card_present"`
	ICCID       string `json:"iccid,omitempty"`
	IMSI        string `json:"imsi,omitempty"`
	MCC         string `json:"mcc,omitempty"`
	MNC         string `json:"mnc,omitempty"`
	MSISDN      string `json:"msisdn,omitempty"`
	SMSC        string `json:"smsc,omitempty"`
	SPN         string `json:"spn,omitempty"`
	GID1        string `json:"gid1,omitempty"`
	GID2        string `json:"gid2,omitempty"`
	HasISIM     bool   `json:"has_isim"`
	ISIMDomain  string `json:"isim_domain,omitempty"`
	ISIMIMPI    string `json:"isim_impi,omitempty"`
	ISIMIMPU    string `json:"isim_impu,omitempty"`
	PINEnabled  *bool  `json:"pin_enabled,omitempty"`
	PINTries    *int   `json:"pin_tries,omitempty"`
	Error       string `json:"error,omitempty"`
}

type Selector struct {
	USBPath string
	Name    string
	Index   *int
}

type Card interface {
	BeginTransaction() error
	EndTransaction() error
	Transmit(cmd []byte) ([]byte, error)
	Close() error
}

type RawReader struct {
	Name        string
	Index       int
	USBPath     string
	CardPresent bool
}

type Backend interface {
	Available() bool
	ListReaders(ctx context.Context) ([]RawReader, error)
	Open(ctx context.Context, name string) (Card, error)
}

type Service struct {
	backend Backend
	mu      sync.Mutex
}

func New() *Service {
	return &Service{backend: newNativeBackend()}
}

func NewWithBackend(backend Backend) *Service {
	return &Service{backend: backend}
}

func (s *Service) Available() bool {
	return s != nil && s.backend != nil && s.backend.Available()
}

// WithLock executes fn while holding the PC/SC serialization mutex so external
// exclusive tools (such as lpac) never race with in-process APDU exchanges.
func (s *Service) WithLock(fn func() error) error {
	if s == nil {
		return fn()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn()
}

// ResolveUSBPort scans sysfs USB devices strictly read-only to map (bus, dev)
// to a stable physical port path like "1-9". Never writes to sysfs.
func ResolveUSBPort(sysRoot string, bus, dev int) string {
	if bus <= 0 || dev <= 0 {
		return ""
	}
	pattern := filepath.Join(filepath.Clean(sysRoot), "bus", "usb", "devices", "*")
	entries, err := filepath.Glob(pattern)
	if err != nil {
		return ""
	}
	for _, dir := range entries {
		bRaw, err := os.ReadFile(filepath.Join(dir, "busnum"))
		if err != nil {
			continue
		}
		dRaw, err := os.ReadFile(filepath.Join(dir, "devnum"))
		if err != nil {
			continue
		}
		b, err1 := strconv.Atoi(strings.TrimSpace(string(bRaw)))
		d, err2 := strconv.Atoi(strings.TrimSpace(string(dRaw)))
		if err1 == nil && err2 == nil && b == bus && d == dev {
			return filepath.Base(dir)
		}
	}
	return ""
}

func MatchReader(readers []RawReader, sel Selector) (RawReader, bool) {
	if port := strings.TrimSpace(sel.USBPath); port != "" {
		for _, r := range readers {
			if strings.EqualFold(strings.TrimSpace(r.USBPath), port) {
				return r, true
			}
		}
		return RawReader{}, false
	}
	if name := strings.TrimSpace(sel.Name); name != "" {
		for _, r := range readers {
			if strings.TrimSpace(r.Name) == name {
				return r, true
			}
		}
		return RawReader{}, false
	}
	if sel.Index != nil {
		for _, r := range readers {
			if r.Index == *sel.Index {
				return r, true
			}
		}
	}
	return RawReader{}, false
}

func (s *Service) ListReaders(ctx context.Context) ([]ReaderInfo, error) {
	if s == nil || s.backend == nil {
		return nil, ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := s.backend.ListReaders(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ReaderInfo, 0, len(raw))
	for _, r := range raw {
		out = append(out, ReaderInfo{
			Name:        r.Name,
			Index:       r.Index,
			USBPath:     r.USBPath,
			CardPresent: r.CardPresent,
		})
	}
	return out, nil
}

// ProbeReader performs a non-destructive read of USIM + ISIM identity files on
// the selected reader and restores ADF.USIM selection before releasing the lock.
func (s *Service) ProbeReader(ctx context.Context, sel Selector, pin string) (ReaderInfo, error) {
	return s.ProbeBoundReader(ctx, sel, "", pin)
}

// ProbeBoundReader verifies EF.ICCID read-only before sending any PIN or
// reading USIM/ISIM files when expectedICCID is non-empty.
func (s *Service) ProbeBoundReader(ctx context.Context, sel Selector, expectedICCID, pin string) (ReaderInfo, error) {
	if s == nil || s.backend == nil {
		return ReaderInfo{}, ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := s.backend.ListReaders(ctx)
	if err != nil {
		return ReaderInfo{}, err
	}
	target, ok := MatchReader(raw, sel)
	if !ok {
		return ReaderInfo{}, ErrReaderNotFound
	}
	info := ReaderInfo{
		Name:        target.Name,
		Index:       target.Index,
		USBPath:     target.USBPath,
		CardPresent: target.CardPresent,
	}
	if !target.CardPresent {
		return info, ErrNoCard
	}
	card, err := s.backend.Open(ctx, target.Name)
	if err != nil {
		info.Error = err.Error()
		return info, err
	}
	defer func() { _ = card.Close() }()
	if err := card.BeginTransaction(); err != nil {
		info.Error = err.Error()
		return info, fmt.Errorf("pcsc: begin transaction: %w", err)
	}
	defer func() { _ = card.EndTransaction() }()
	info.ICCID = readICCID(card)
	if expected := strings.TrimSpace(expectedICCID); expected != "" {
		if info.ICCID == "" {
			info.Error = ErrICCIDUnreadable.Error()
			return info, fmt.Errorf("%w: expected %s", ErrICCIDUnreadable, expected)
		}
		if !strings.EqualFold(info.ICCID, expected) {
			info.Error = fmt.Sprintf("%s: got %s expected %s", ErrCardChanged.Error(), info.ICCID, expected)
			return info, fmt.Errorf("%w: got %s expected %s", ErrCardChanged, info.ICCID, expected)
		}
	}
	probeCardIdentity(card, pin, &info, false)
	return info, nil
}

// ReadICCID reads EF.ICCID read-only from the selected reader without sending PIN.
func (s *Service) ReadICCID(ctx context.Context, sel Selector) (string, error) {
	if s == nil || s.backend == nil {
		return "", ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := s.backend.ListReaders(ctx)
	if err != nil {
		return "", err
	}
	target, ok := MatchReader(raw, sel)
	if !ok {
		return "", ErrReaderNotFound
	}
	if !target.CardPresent {
		return "", ErrNoCard
	}
	card, err := s.backend.Open(ctx, target.Name)
	if err != nil {
		return "", err
	}
	defer func() { _ = card.Close() }()
	if err := card.BeginTransaction(); err != nil {
		return "", fmt.Errorf("pcsc: begin transaction: %w", err)
	}
	defer func() { _ = card.EndTransaction() }()
	actual := readICCID(card)
	if actual == "" {
		return "", ErrICCIDUnreadable
	}
	return actual, nil
}

// BatchExchange executes core.Host.ExchangeAPDUs JSON requests atomically inside
// a single PC/SC transaction, optionally verifying the bound ICCID first.
func (s *Service) BatchExchange(ctx context.Context, sel Selector, expectedICCID, requestJSON string) (string, error) {
	if s == nil || s.backend == nil {
		return "", ErrUnavailable
	}
	var req struct {
		Commands   []string `json:"commands"`
		Generation int64    `json:"generation"`
	}
	if err := json.Unmarshal([]byte(requestJSON), &req); err != nil {
		return "", fmt.Errorf("pcsc: invalid APDU request: %w", err)
	}
	cmds := make([][]byte, len(req.Commands))
	for i, c := range req.Commands {
		b, err := hex.DecodeString(strings.TrimSpace(c))
		if err != nil || len(b) < 4 {
			return "", fmt.Errorf("pcsc: invalid APDU hex at index %d", i)
		}
		cmds[i] = b
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := s.backend.ListReaders(ctx)
	if err != nil {
		return "", err
	}
	target, ok := MatchReader(raw, sel)
	if !ok {
		return "", ErrReaderNotFound
	}
	if !target.CardPresent {
		return "", ErrNoCard
	}
	card, err := s.backend.Open(ctx, target.Name)
	if err != nil {
		return "", err
	}
	defer func() { _ = card.Close() }()
	if err := card.BeginTransaction(); err != nil {
		return "", fmt.Errorf("pcsc: begin transaction: %w", err)
	}
	defer func() { _ = card.EndTransaction() }()

	if expected := strings.TrimSpace(expectedICCID); expected != "" {
		actual := readICCID(card)
		if actual == "" {
			return "", fmt.Errorf("%w: expected %s", ErrICCIDUnreadable, expected)
		}
		if !strings.EqualFold(actual, expected) {
			return "", fmt.Errorf("%w: got %s expected %s", ErrCardChanged, actual, expected)
		}
	}

	responses := make([]string, len(cmds))
	for i, cmd := range cmds {
		data, sw1, sw2, err := TransmitNormalized(card, cmd)
		if err != nil {
			return "", err
		}
		full := make([]byte, len(data)+2)
		copy(full, data)
		full[len(data)] = sw1
		full[len(data)+1] = sw2
		responses[i] = strings.ToUpper(hex.EncodeToString(full))
	}
	out, _ := json.Marshal(struct {
		Responses []string `json:"responses"`
	}{Responses: responses})
	return string(out), nil
}

// TransmitNormalized transmits one APDU and handles T=0 61xx/9Fxx GET RESPONSE
// and 6Cxx wrong-Le retries, preserving Case 3/4 Lc + data.
func TransmitNormalized(card Card, apdu []byte) ([]byte, byte, byte, error) {
	if len(apdu) < 4 {
		return nil, 0, 0, errors.New("pcsc: APDU shorter than 4 bytes")
	}
	cur := append([]byte(nil), apdu...)
	resp, err := card.Transmit(cur)
	if err != nil {
		return nil, 0, 0, err
	}
	if len(resp) < 2 {
		return nil, 0, 0, errors.New("pcsc: truncated R-APDU")
	}
	data := append([]byte(nil), resp[:len(resp)-2]...)
	sw1, sw2 := resp[len(resp)-2], resp[len(resp)-1]
	accepted := false
	cla := apdu[0] & 0x03 // preserve logical channel bits

	for round := 0; round < 8; round++ {
		if sw1 == 0x61 || sw1 == 0x9F {
			accepted = true
			getResp := []byte{cla, 0xC0, 0x00, 0x00, sw2}
			more, err := card.Transmit(getResp)
			if err != nil {
				return data, 0x90, 0x00, nil
			}
			if len(more) < 2 {
				return data, 0x90, 0x00, nil
			}
			data = append(data, more[:len(more)-2]...)
			sw1, sw2 = more[len(more)-2], more[len(more)-1]
			continue
		}
		if sw1 == 0x6C && sw2 != 0 && !accepted {
			retry := apduWithLe(cur, sw2)
			next, err := card.Transmit(retry)
			if err != nil || len(next) < 2 {
				return nil, 0, 0, err
			}
			data = append([]byte(nil), next[:len(next)-2]...)
			sw1, sw2 = next[len(next)-2], next[len(next)-1]
			continue
		}
		break
	}
	if accepted && sw1 != 0x90 {
		return data, 0x90, 0x00, nil
	}
	return data, sw1, sw2, nil
}

func apduWithLe(apdu []byte, le byte) []byte {
	head := []byte{apdu[0], apdu[1], apdu[2], apdu[3]}
	if len(apdu) <= 5 {
		return append(head, le)
	}
	lc := int(apdu[4])
	if 5+lc > len(apdu) {
		return append(head, le)
	}
	out := make([]byte, 0, 6+lc)
	out = append(out, head...)
	out = append(out, apdu[4])
	out = append(out, apdu[5:5+lc]...)
	out = append(out, le)
	return out
}

func probeCardIdentity(card Card, pin string, info *ReaderInfo, readICCIDFirst bool) {
	if readICCIDFirst {
		info.ICCID = readICCID(card)
	}
	usimAID, isimAID := findAIDsInDir(card)
	if usimAID == "" {
		info.Error = "no USIM application in EF.DIR"
		return
	}
	defer func() {
		_, _, _, _ = TransmitNormalized(card, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00, 0x00})
		_ = selectAID(card, usimAID)
	}()

	if !selectAID(card, usimAID) {
		info.Error = "failed to select ADF.USIM"
		return
	}

	// Check CHV1 status without burning a retry.
	_, sw1, sw2, err := TransmitNormalized(card, []byte{0x00, 0x20, 0x00, 0x01, 0x00})
	if err == nil {
		if sw1 == 0x63 && (sw2&0xF0) == 0xC0 {
			enabled := true
			tries := int(sw2 & 0x0F)
			info.PINEnabled = &enabled
			info.PINTries = &tries
			if tries >= 2 && isValidPIN(pin) {
				body := make([]byte, 8)
				for i := range body {
					body[i] = 0xFF
				}
				copy(body, []byte(pin))
				cmd := append([]byte{0x00, 0x20, 0x00, 0x01, 0x08}, body...)
				_, v1, v2, _ := TransmitNormalized(card, cmd)
				if v1 == 0x90 && v2 == 0x00 {
					enabled = false
					info.PINEnabled = &enabled
				}
			}
		} else if sw1 == 0x90 && sw2 == 0x00 {
			enabled := false
			info.PINEnabled = &enabled
		}
	}

	if imsiRaw := readTransparentEF(card, 0x6F07); len(imsiRaw) >= 2 {
		info.IMSI = decodeIMSI(imsiRaw)
	}
	if adRaw := readTransparentEF(card, 0x6FAD); len(adRaw) >= 4 && len(info.IMSI) >= 6 {
		mncLen := int(adRaw[3] & 0x0F)
		if (mncLen == 2 || mncLen == 3) && len(info.IMSI) >= 3+mncLen {
			info.MCC = info.IMSI[:3]
			info.MNC = info.IMSI[3 : 3+mncLen]
		}
	}
	if spnRaw := readTransparentEF(card, 0x6F46); len(spnRaw) > 1 {
		info.SPN = strings.Trim(string(trimPad(spnRaw[1:])), " \x00")
	}
	if gid1 := readTransparentEF(card, 0x6F3E); len(gid1) > 0 {
		info.GID1 = strings.ToUpper(hex.EncodeToString(gid1))
	}
	if gid2 := readTransparentEF(card, 0x6F3F); len(gid2) > 0 {
		info.GID2 = strings.ToUpper(hex.EncodeToString(gid2))
	}
	if msisdnRec := readRecordEF(card, 0x6F40, 1); len(msisdnRec) >= 14 {
		info.MSISDN = decodeAddress(msisdnRec[len(msisdnRec)-14:])
	}
	if smspRec := readRecordEF(card, 0x6F42, 1); len(smspRec) >= 28 {
		tail := smspRec[len(smspRec)-28:]
		if tail[0]&0x02 == 0 {
			info.SMSC = decodeAddress(tail[13:25])
		}
	}

	if isimAID != "" && selectAID(card, isimAID) {
		info.HasISIM = true
		info.ISIMIMPI = firstTextTLV(readTransparentEF(card, 0x6F02))
		info.ISIMDomain = firstTextTLV(readTransparentEF(card, 0x6F03))
		for rec := byte(1); rec <= 6; rec++ {
			data := readRecordEF(card, 0x6F04, rec)
			if len(data) == 0 {
				break
			}
			t := firstTextTLV(data)
			lower := strings.ToLower(t)
			if strings.HasPrefix(lower, "sip:") || strings.HasPrefix(lower, "sips:") {
				info.ISIMIMPU = t
				break
			}
		}
	}
}

func isValidPIN(pin string) bool {
	if len(pin) < 4 || len(pin) > 8 {
		return false
	}
	for _, c := range pin {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func readICCID(card Card) string {
	_, _, _, _ = TransmitNormalized(card, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00, 0x00})
	_, sw1, _, err := TransmitNormalized(card, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x2F, 0xE2, 0x00})
	if err != nil || sw1 != 0x90 {
		return ""
	}
	data, sw1, _, err := TransmitNormalized(card, []byte{0x00, 0xB0, 0x00, 0x00, 0x0A})
	if err != nil || sw1 != 0x90 || len(data) != 10 {
		return ""
	}
	s := bcdDigits(data)
	if len(s) < 15 {
		return ""
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return s
}

func selectAID(card Card, aidHex string) bool {
	aid, err := hex.DecodeString(aidHex)
	if err != nil || len(aid) < 5 || len(aid) > 16 {
		return false
	}
	cmd := make([]byte, 0, 6+len(aid))
	cmd = append(cmd, 0x00, 0xA4, 0x04, 0x04, byte(len(aid)))
	cmd = append(cmd, aid...)
	cmd = append(cmd, 0x00)
	_, sw1, _, err := TransmitNormalized(card, cmd)
	return err == nil && sw1 == 0x90
}

func findAIDsInDir(card Card) (usimAID, isimAID string) {
	_, _, _, _ = TransmitNormalized(card, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00, 0x00})
	fcp, sw1, _, err := TransmitNormalized(card, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x2F, 0x00, 0x00})
	if err != nil || sw1 != 0x90 {
		return "", ""
	}
	recLen, _ := parseFCPRecord(fcp)
	le := byte(0)
	if recLen > 0 && recLen <= 255 {
		le = byte(recLen)
	}
	for rec := byte(1); rec <= 15; rec++ {
		data, sw1, _, err := TransmitNormalized(card, []byte{0x00, 0xB2, rec, 0x04, le})
		if err != nil || sw1 != 0x90 {
			break
		}
		allFF := len(data) > 0
		for _, b := range data {
			if b != 0xFF {
				allFF = false
				break
			}
		}
		if allFF {
			continue
		}
		for _, tpl := range tlvValues(data, 0x61) {
			for _, aid := range tlvValues(tpl, 0x4F) {
				h := strings.ToUpper(hex.EncodeToString(aid))
				if usimAID == "" && strings.HasPrefix(h, USIMAIDPrefix) {
					usimAID = h
				} else if isimAID == "" && strings.HasPrefix(h, ISIMAIDPrefix) {
					isimAID = h
				}
			}
		}
		if usimAID != "" && isimAID != "" {
			break
		}
	}
	return usimAID, isimAID
}

func readTransparentEF(card Card, fid uint16) []byte {
	fcp, sw1, _, err := TransmitNormalized(card, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, byte(fid >> 8), byte(fid), 0x00})
	if err != nil || sw1 != 0x90 {
		return nil
	}
	size := parseFCPSize(fcp)
	le := byte(0)
	if size > 0 && size <= 255 {
		le = byte(size)
	}
	data, sw1, _, err := TransmitNormalized(card, []byte{0x00, 0xB0, 0x00, 0x00, le})
	if err != nil || sw1 != 0x90 {
		return nil
	}
	return data
}

func readRecordEF(card Card, fid uint16, rec byte) []byte {
	fcp, sw1, _, err := TransmitNormalized(card, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, byte(fid >> 8), byte(fid), 0x00})
	if err != nil || sw1 != 0x90 {
		return nil
	}
	recLen, recCnt := parseFCPRecord(fcp)
	if recCnt > 0 && int(rec) > recCnt {
		return nil
	}
	le := byte(0)
	if recLen > 0 && recLen <= 255 {
		le = byte(recLen)
	}
	data, sw1, _, err := TransmitNormalized(card, []byte{0x00, 0xB2, rec, 0x04, le})
	if err != nil || sw1 != 0x90 {
		return nil
	}
	return data
}

func parseFCPSize(fcp []byte) int {
	body := fcp
	if len(fcp) >= 2 && fcp[0] == 0x62 {
		if inner := tlvValues(fcp, 0x62); len(inner) > 0 {
			body = inner[0]
		}
	}
	for _, tag := range []byte{0x80, 0x81} {
		if vals := tlvValues(body, tag); len(vals) > 0 && len(vals[0]) > 0 {
			v := vals[0]
			if len(v) > 2 {
				v = v[len(v)-2:]
			}
			n := 0
			for _, b := range v {
				n = (n << 8) | int(b)
			}
			return n
		}
	}
	return 0
}

func parseFCPRecord(fcp []byte) (recLen, recCnt int) {
	body := fcp
	if len(fcp) >= 2 && fcp[0] == 0x62 {
		if inner := tlvValues(fcp, 0x62); len(inner) > 0 {
			body = inner[0]
		}
	}
	if vals := tlvValues(body, 0x82); len(vals) > 0 && len(vals[0]) >= 4 {
		v := vals[0]
		recLen = (int(v[2]) << 8) | int(v[3])
		if len(v) >= 5 {
			recCnt = int(v[4])
		}
	}
	if recLen == 0 && len(fcp) >= 8 {
		recLen = int(fcp[7])
	}
	return recLen, recCnt
}

func tlvValues(data []byte, wanted byte) [][]byte {
	var out [][]byte
	for i := 0; i+2 <= len(data); {
		tag := data[i]
		if tag == 0x00 || tag == 0xFF {
			break
		}
		i++
		length := int(data[i])
		i++
		if length&0x80 != 0 {
			cnt := length & 0x7F
			if cnt < 1 || cnt > 2 || i+cnt > len(data) {
				break
			}
			length = 0
			for k := 0; k < cnt; k++ {
				length = (length << 8) | int(data[i])
				i++
			}
		}
		if i+length > len(data) {
			break
		}
		val := data[i : i+length]
		i += length
		if tag == wanted {
			out = append(out, val)
		}
	}
	return out
}

func firstTextTLV(data []byte) string {
	vals := tlvValues(data, 0x80)
	if len(vals) == 0 {
		return ""
	}
	return strings.TrimSpace(string(trimPad(vals[0])))
}

func trimPad(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == 0xFF || b[len(b)-1] == 0x00) {
		b = b[:len(b)-1]
	}
	return b
}

func bcdDigits(data []byte) string {
	var sb strings.Builder
	for _, b := range data {
		for _, d := range []byte{b & 0x0F, b >> 4} {
			if d == 0x0F {
				continue
			}
			if d <= 9 {
				sb.WriteByte('0' + d)
			} else {
				sb.WriteByte('a' + d - 10)
			}
		}
	}
	return sb.String()
}

func decodeIMSI(ef []byte) string {
	if len(ef) < 2 || ef[0] < 1 || int(ef[0])+1 > len(ef) {
		return ""
	}
	raw := bcdDigits(ef[1 : 1+int(ef[0])])
	if len(raw) < 6 {
		return ""
	}
	imsi := raw[1:]
	for _, c := range imsi {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return imsi
}

func decodeAddress(data []byte) string {
	if len(data) < 3 {
		return ""
	}
	sz := int(data[0])
	if sz < 2 || sz > 11 || sz >= len(data) {
		return ""
	}
	digits := bcdDigits(data[2 : sz+1])
	if digits == "" || strings.ContainsAny(digits, "abcdef") {
		return ""
	}
	if data[1]&0x70 == 0x10 {
		return "+" + digits
	}
	return digits
}
