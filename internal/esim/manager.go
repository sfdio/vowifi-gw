package esim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sfdio/vowifi-gw/internal/pcsc"
)

type LineCoordinator interface {
	ActiveLinesForReader(usbPath, readerName string) []string
	StopLinesForReader(usbPath, readerName string) []string
	ResumeLines(ctx context.Context, lineIDs []string)
}

// ReaderCardMatcher is optionally implemented by LineCoordinator so profile
// switches only resume enabled lines whose bound ICCID matches the active card.
type ReaderCardMatcher interface {
	ResumeMatchingLinesForReader(ctx context.Context, usbPath, readerName, activeICCID string) []string
}

type ProxyResolver interface {
	SOCKS5URLByID(proxyID string) (socksURL string, proxyName string, err error)
}

type Status struct {
	Available  bool   `json:"available"`
	Version    string `json:"version"`
	BinaryPath string `json:"binary_path"`
}

type Target struct {
	ReaderPort string `json:"reader_port"`
	ReaderName string `json:"reader_name"`
	ISDRAID    string `json:"isdr_aid,omitempty"`
}

type ChipInfo struct {
	EID              string          `json:"eid"`
	DefaultSMDP      string          `json:"default_smdp"`
	RootSMDS         string          `json:"root_smds"`
	FreeNonVolatile  int64           `json:"free_non_volatile"`
	FreeVolatile     int64           `json:"free_volatile"`
	FirmwareVersion  string          `json:"firmware_version"`
	SVN              string          `json:"svn"`
	ProfileVersion   string          `json:"profile_version"`
	SASAccreditation string          `json:"sas_accreditation"`
	Raw              json.RawMessage `json:"raw,omitempty"`
}

type Profile struct {
	ICCID           string `json:"iccid"`
	ISDPAID         string `json:"isdpAid"`
	State           string `json:"profileState"`
	Nickname        string `json:"profileNickname"`
	ServiceProvider string `json:"serviceProviderName"`
	ProfileName     string `json:"profileName"`
	IconType        string `json:"iconType"`
	Icon            string `json:"icon"`
	ProfileClass    string `json:"profileClass"`
}

type Notification struct {
	SeqNumber uint64 `json:"seqNumber"`
	Operation string `json:"profileManagementOperation"`
	Address   string `json:"notificationAddress"`
	ICCID     string `json:"iccid"`
}

type Overview struct {
	Reader                 pcsc.ReaderInfo `json:"reader"`
	ActiveLines            []string        `json:"active_lines"`
	Chip                   ChipInfo        `json:"chip"`
	Profiles               []Profile       `json:"profiles"`
	ProfileListOK          bool            `json:"profile_list_ok"`
	ProfileListError       string          `json:"profile_list_error,omitempty"`
	EnabledProfileCount    int             `json:"enabled_profile_count"`
	HasUnknownProfileState bool            `json:"has_unknown_profile_state,omitempty"`
	BlankConfirmed         bool            `json:"blank_confirmed"`
	Notifications          []Notification  `json:"notifications"`
}

type DownloadRequest struct {
	Target
	ActivationCode          string `json:"activation_code"`
	SMDP                    string `json:"smdp"`
	MatchingID              string `json:"matching_id"`
	ConfirmationCode        string `json:"confirmation_code"`
	IMEI                    string `json:"imei"`
	ProxyID                 string `json:"proxy_id"`
	AutoProcessNotification bool   `json:"auto_process_notification"`
}

type ActionResult struct {
	OK                  bool            `json:"ok"`
	Message             string          `json:"message"`
	Progress            []string        `json:"progress,omitempty"`
	Data                json.RawMessage `json:"data,omitempty"`
	EID                 string          `json:"eid,omitempty"`
	UncertainOutcome    bool            `json:"uncertain_outcome,omitempty"`
	SuspendedLines      []string        `json:"suspended_lines,omitempty"`
	ResumedLines        []string        `json:"resumed_lines,omitempty"`
	NotificationWarning string          `json:"notification_warning,omitempty"`
}

type Manager struct {
	pcsc      *pcsc.Service
	proxies   ProxyResolver
	lines     LineCoordinator
	binPath   string
	version   string
	available bool
	logger    *slog.Logger

	mu          sync.Mutex
	readerLocks map[string]*sync.Mutex
}

func NewManager(pcscSvc *pcsc.Service, proxies ProxyResolver, lines LineCoordinator, binOverride string, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	binPath := strings.TrimSpace(binOverride)
	if binPath == "" {
		if p, err := exec.LookPath("lpac"); err == nil {
			binPath = p
		} else {
			binPath = "lpac"
		}
	}
	ver, avail := detectLPAC(binPath)
	return &Manager{
		pcsc:        pcscSvc,
		proxies:     proxies,
		lines:       lines,
		binPath:     binPath,
		version:     ver,
		available:   avail,
		logger:      logger,
		readerLocks: make(map[string]*sync.Mutex),
	}
}

func detectLPAC(binPath string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, "version")
	cmd.Env = cleanEnv(os.Environ(), map[string]string{
		"LPAC_APDU": "stdio",
		"LPAC_HTTP": "stdio",
	})
	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	data, _, pErr := parseLPACOutput(out, nil, nil)
	if pErr != nil {
		return strings.TrimSpace(string(out)), true
	}
	var ver string
	if err := json.Unmarshal(data, &ver); err == nil && ver != "" {
		if strings.Contains(ver, "0.0.0-unknown") {
			return "ready", true
		}
		return ver, true
	}
	return strings.TrimSpace(string(data)), true
}

func (m *Manager) Status() Status {
	return Status{
		Available:  m.available,
		Version:    m.version,
		BinaryPath: m.binPath,
	}
}

func (m *Manager) readerLock(key string) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.readerLocks[key]; ok {
		return l
	}
	l := &sync.Mutex{}
	m.readerLocks[key] = l
	return l
}

type lpacEnvelope struct {
	Type    string `json:"type"`
	Payload struct {
		Code    *int            `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	} `json:"payload"`
}

func parseLPACOutput(stdout, stderr []byte, execErr error) (json.RawMessage, []string, error) {
	data, progress, _, _, err := parseLPACOutputDetailed(stdout, stderr, execErr)
	return data, progress, err
}

func parseLPACOutputDetailed(stdout, stderr []byte, execErr error) (json.RawMessage, []string, bool, int, error) {
	var progress []string
	var lastLPA *lpacEnvelope

	for _, rawLine := range strings.Split(string(stdout), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || line[0] != '{' {
			continue
		}
		var env lpacEnvelope
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			continue
		}
		switch env.Type {
		case "progress":
			msg := env.Payload.Message
			var d string
			if len(env.Payload.Data) > 0 && string(env.Payload.Data) != "null" {
				if err := json.Unmarshal(env.Payload.Data, &d); err == nil && d != "" {
					msg += ": " + d
				} else {
					raw := strings.TrimSpace(string(env.Payload.Data))
					if raw != "" {
						msg += ": " + raw
					}
				}
			}
			if msg != "" {
				progress = append(progress, msg)
			}
		case "lpa":
			cp := env
			lastLPA = &cp
		}
	}

	if lastLPA == nil {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		if msg == "" && execErr != nil {
			msg = execErr.Error()
		}
		if msg == "" {
			msg = "lpac produced no JSON result"
		}
		return nil, progress, false, 0, errors.New(msg)
	}

	if lastLPA.Payload.Code == nil {
		return nil, progress, false, 0, errors.New("lpac output missing payload.code")
	}

	code := *lastLPA.Payload.Code
	if code != 0 {
		detail := strings.TrimSpace(string(lastLPA.Payload.Data))
		if detail == "" || detail == "null" {
			detail = strings.TrimSpace(string(stderr))
		}
		errMsg := lastLPA.Payload.Message
		if detail != "" && detail != "null" {
			var s string
			if json.Unmarshal([]byte(detail), &s) == nil && s != "" {
				detail = s
			}
			errMsg = fmt.Sprintf("%s (%s)", errMsg, detail)
		}
		if lastLPA.Payload.Message == "euicc_init" {
			errMsg += " — 该卡片可能不是可写 eUICC 白卡，或读卡器正被其他进程占用"
		}
		return nil, progress, true, code, fmt.Errorf("lpac error: %s", errMsg)
	}

	return lastLPA.Payload.Data, progress, true, 0, nil
}

func cleanEnv(base []string, extra map[string]string) []string {
	strip := map[string]bool{
		"LPAC_APDU":               true,
		"LPAC_HTTP":               true,
		"LPAC_APDU_PCSC_DRV_IFID": true,
		"LPAC_APDU_PCSC_DRV_NAME": true,
		"LPAC_CUSTOM_ISD_R_AID":   true,
		"http_proxy":              true,
		"https_proxy":             true,
		"HTTP_PROXY":              true,
		"HTTPS_PROXY":             true,
		"ALL_PROXY":               true,
		"all_proxy":               true,
		"NO_PROXY":                true,
		"no_proxy":                true,
	}
	out := make([]string, 0, len(base)+len(extra))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || strip[k] {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range extra {
		out = append(out, k+"="+v)
	}
	return out
}

func (m *Manager) resolveReader(ctx context.Context, target Target) (pcsc.ReaderInfo, error) {
	if m.pcsc == nil {
		return pcsc.ReaderInfo{}, pcsc.ErrUnavailable
	}
	list, err := m.pcsc.ListReaders(ctx)
	if err != nil {
		return pcsc.ReaderInfo{}, err
	}
	raw := make([]pcsc.RawReader, len(list))
	for i, r := range list {
		slotKnown := r.SlotNo > 0
		if !slotKnown {
			_, slotKnown = pcsc.ParseReaderSlotStrict(r.Name)
		}
		raw[i] = pcsc.RawReader{
			Name:              r.Name,
			Index:             r.Index,
			USBPath:           r.USBPath,
			SerialNo:          r.SerialNo,
			SlotNo:            r.SlotNo,
			SlotKnown:         slotKnown,
			ReaderKey:         r.ReaderKey,
			IdentityAmbiguous: r.IdentityAmbiguous,
			CardPresent:       r.CardPresent,
			EventCounter:      r.EventCounter,
		}
	}
	matched, err := pcsc.MatchReaderStrict(raw, pcsc.Selector{
		USBPath: target.ReaderPort,
		Name:    target.ReaderName,
	})
	if err != nil {
		return pcsc.ReaderInfo{}, err
	}
	if matched.IdentityAmbiguous && matched.ReaderKey != "" {
		return pcsc.ReaderInfo{}, fmt.Errorf("%w: target reader identity is ambiguous", pcsc.ErrAmbiguousReader)
	}
	if !matched.CardPresent {
		return pcsc.ReaderInfo{}, pcsc.ErrNoCard
	}
	return pcsc.ReaderInfo{
		Name:              matched.Name,
		Index:             matched.Index,
		USBPath:           matched.USBPath,
		SerialNo:          matched.SerialNo,
		SlotNo:            matched.SlotNo,
		ReaderKey:         matched.ReaderKey,
		IdentityAmbiguous: matched.IdentityAmbiguous,
		CardPresent:       matched.CardPresent,
		EventCounter:      matched.EventCounter,
	}, nil
}

func (m *Manager) resolveLPACReaderIFID(ctx context.Context, reader pcsc.ReaderInfo) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, m.binPath, "driver", "apdu", "list")
	cmd.Env = cleanEnv(os.Environ(), map[string]string{
		"LPAC_APDU": "pcsc",
		"LPAC_HTTP": "curl",
	})
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("lpac driver apdu list failed: %w", err)
	}
	data, _, pErr := parseLPACOutput(out, nil, nil)
	if pErr != nil {
		return "", fmt.Errorf("lpac driver apdu list parse failed: %w", pErr)
	}
	var entries []struct {
		Env  any    `json:"env"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(data, &entries); err != nil {
		return "", fmt.Errorf("lpac driver apdu list JSON invalid: %w", err)
	}
	targetName := strings.TrimSpace(reader.Name)
	var matches []string
	for _, e := range entries {
		if strings.TrimSpace(e.Name) != targetName {
			continue
		}
		switch v := e.Env.(type) {
		case string:
			if s := strings.TrimSpace(v); s != "" {
				matches = append(matches, s)
			}
		case float64:
			matches = append(matches, strconv.Itoa(int(v)))
		}
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("lpac reader %q not found in driver apdu list", targetName)
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("lpac reader %q is ambiguous (%d entries in driver apdu list)", targetName, len(matches))
	}
	return matches[0], nil
}

func (m *Manager) runLPAC(
	ctx context.Context,
	target Target,
	proxyID string,
	_ bool,
	timeout time.Duration,
	args ...string,
) (json.RawMessage, []string, pcsc.ReaderInfo, error) {
	if !m.available {
		return nil, nil, pcsc.ReaderInfo{}, errors.New("lpac binary is not available")
	}
	var (
		stdout, stderr bytes.Buffer
		finalReader    pcsc.ReaderInfo
	)
	runWithReader := func(matched pcsc.RawReader) error {
		if !matched.CardPresent {
			return pcsc.ErrNoCard
		}
		finalReader = pcsc.ReaderInfo{
			Name:              matched.Name,
			Index:             matched.Index,
			USBPath:           matched.USBPath,
			SerialNo:          matched.SerialNo,
			SlotNo:            matched.SlotNo,
			ReaderKey:         matched.ReaderKey,
			IdentityAmbiguous: matched.IdentityAmbiguous,
			CardPresent:       matched.CardPresent,
			EventCounter:      matched.EventCounter,
		}
		ifid, ifErr := m.resolveLPACReaderIFID(ctx, finalReader)
		if ifErr != nil {
			return ifErr
		}
		extraEnv := map[string]string{
			"LPAC_APDU":               "pcsc",
			"LPAC_HTTP":               "curl",
			"LPAC_APDU_PCSC_DRV_IFID": ifid,
			"LPAC_APDU_PCSC_DRV_NAME": finalReader.Name,
		}
		if aid := strings.TrimSpace(target.ISDRAID); aid != "" {
			validAID, err := ValidateHexID(aid)
			if err != nil {
				return fmt.Errorf("invalid isdr_aid: %w", err)
			}
			extraEnv["LPAC_CUSTOM_ISD_R_AID"] = validAID
		}
		if id := strings.TrimSpace(proxyID); id != "" && !strings.EqualFold(id, "direct") && m.proxies != nil {
			socksURL, _, err := m.proxies.SOCKS5URLByID(id)
			if err != nil {
				return err
			}
			if socksURL != "" {
				extraEnv["http_proxy"] = socksURL
				extraEnv["https_proxy"] = socksURL
				extraEnv["ALL_PROXY"] = socksURL
				extraEnv["NO_PROXY"] = ""
			}
		}

		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		cmd := exec.CommandContext(cctx, m.binPath, args...)
		cmd.Env = cleanEnv(os.Environ(), extraEnv)
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		return cmd.Run()
	}

	var runErr error
	if m.pcsc != nil {
		// Share the exact multi-key slot lease and continuity guard with PC/SC operations.
		runErr = m.pcsc.WithTargetLock(ctx, pcsc.Selector{
			USBPath: target.ReaderPort,
			Name:    target.ReaderName,
		}, runWithReader)
	} else {
		return nil, nil, pcsc.ReaderInfo{}, pcsc.ErrUnavailable
	}
	if stdout.Len() == 0 && stderr.Len() == 0 && runErr != nil {
		return nil, nil, finalReader, runErr
	}
	data, progress, pErr := parseLPACOutput(stdout.Bytes(), stderr.Bytes(), runErr)
	if pErr != nil {
		return nil, progress, finalReader, pErr
	}
	return data, progress, finalReader, nil
}

func (m *Manager) scheduleResume(lineIDs []string) {
	if m.lines == nil || len(lineIDs) == 0 {
		return
	}
	copied := append([]string(nil), lineIDs...)
	go func() {
		time.Sleep(1500 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		m.lines.ResumeLines(ctx, copied)
	}()
}

func (m *Manager) scheduleResumeMatched(target Target, suspended []string, activeICCID string) {
	if m.lines == nil {
		return
	}
	if matcher, ok := m.lines.(ReaderCardMatcher); ok {
		go func() {
			time.Sleep(1500 * time.Millisecond)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			matcher.ResumeMatchingLinesForReader(ctx, target.ReaderPort, target.ReaderName, activeICCID)
		}()
		return
	}
	m.scheduleResume(suspended)
}

func (m *Manager) preflight(ctx context.Context, target Target, proxyID string) (pcsc.ReaderInfo, error) {
	if !m.available {
		return pcsc.ReaderInfo{}, errors.New("lpac binary is not available")
	}
	var reader pcsc.ReaderInfo
	if m.pcsc != nil {
		r, err := m.resolveReader(ctx, target)
		if err != nil {
			return pcsc.ReaderInfo{}, err
		}
		reader = r
	}
	if id := strings.TrimSpace(proxyID); id != "" && !strings.EqualFold(id, "direct") && m.proxies != nil {
		if _, _, err := m.proxies.SOCKS5URLByID(id); err != nil {
			return reader, err
		}
	}
	return reader, nil
}

func parseChipInfo(raw json.RawMessage) ChipInfo {
	info := ChipInfo{Raw: raw}
	var doc struct {
		EID                      string `json:"eidValue"`
		EuiccConfiguredAddresses struct {
			DefaultDPAddress *string `json:"defaultDpAddress"`
			RootDSAddress    *string `json:"rootDsAddress"`
		} `json:"EuiccConfiguredAddresses"`
		EUICCInfo2 struct {
			ProfileVersion         string `json:"profileVersion"`
			SVN                    string `json:"svn"`
			FirmwareVer            string `json:"euiccFirmwareVer"`
			SASAccreditationNumber string `json:"sasAcreditationNumber"`
			ExtCardResource        struct {
				FreeNonVolatile int64 `json:"freeNonVolatileMemory"`
				FreeVolatile    int64 `json:"freeVolatileMemory"`
			} `json:"extCardResource"`
		} `json:"EUICCInfo2"`
	}
	if err := json.Unmarshal(raw, &doc); err == nil {
		info.EID = doc.EID
		if doc.EuiccConfiguredAddresses.DefaultDPAddress != nil {
			info.DefaultSMDP = *doc.EuiccConfiguredAddresses.DefaultDPAddress
		}
		if doc.EuiccConfiguredAddresses.RootDSAddress != nil {
			info.RootSMDS = *doc.EuiccConfiguredAddresses.RootDSAddress
		}
		info.ProfileVersion = doc.EUICCInfo2.ProfileVersion
		info.SVN = doc.EUICCInfo2.SVN
		info.FirmwareVersion = doc.EUICCInfo2.FirmwareVer
		info.SASAccreditation = doc.EUICCInfo2.SASAccreditationNumber
		info.FreeNonVolatile = doc.EUICCInfo2.ExtCardResource.FreeNonVolatile
		info.FreeVolatile = doc.EUICCInfo2.ExtCardResource.FreeVolatile
	}
	return info
}

func parseProfileListStrict(raw json.RawMessage) ([]Profile, int, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, 0, false, errors.New("lpac profile list returned empty or null data")
	}
	if trimmed[0] != '[' {
		return nil, 0, false, fmt.Errorf("lpac profile list returned non-array JSON payload")
	}
	var list []Profile
	if err := json.Unmarshal(trimmed, &list); err != nil {
		return nil, 0, false, fmt.Errorf("invalid lpac profile list JSON: %w", err)
	}
	enabledCount := 0
	hasUnknown := false
	for _, p := range list {
		switch strings.ToLower(strings.TrimSpace(p.State)) {
		case "enabled":
			enabledCount++
		case "disabled":
		default:
			hasUnknown = true
		}
	}
	return list, enabledCount, hasUnknown, nil
}

func (m *Manager) Overview(ctx context.Context, target Target) (Overview, error) {
	chipRaw, _, reader, err := m.runLPAC(ctx, target, "", true, 30*time.Second, "chip", "info")
	if err != nil {
		return Overview{}, err
	}
	var activeLines []string
	if m.lines != nil {
		activeLines = m.lines.ActiveLinesForReader(reader.USBPath, reader.Name)
	}
	ov := Overview{
		Reader:        reader,
		ActiveLines:   activeLines,
		Chip:          parseChipInfo(chipRaw),
		Profiles:      []Profile{},
		Notifications: []Notification{},
	}
	profRaw, _, _, pErr := m.runLPAC(ctx, target, "", true, 30*time.Second, "profile", "list")
	if pErr != nil {
		ov.ProfileListOK = false
		ov.ProfileListError = pErr.Error()
		m.logger.Warn("lpac profile list failed", "reader", reader.Name, "error", pErr)
	} else if list, enabledCount, hasUnknown, parseErr := parseProfileListStrict(profRaw); parseErr != nil {
		ov.ProfileListOK = false
		ov.ProfileListError = parseErr.Error()
		m.logger.Warn("lpac profile list invalid", "reader", reader.Name, "error", parseErr)
	} else {
		ov.ProfileListOK = true
		ov.Profiles = list
		ov.EnabledProfileCount = enabledCount
		ov.HasUnknownProfileState = hasUnknown
	}
	if notifRaw, _, _, nErr := m.runLPAC(ctx, target, "", true, 30*time.Second, "notification", "list"); nErr == nil {
		var list []Notification
		if json.Unmarshal(notifRaw, &list) == nil && list != nil {
			ov.Notifications = list
		}
	} else {
		m.logger.Warn("lpac notification list failed", "reader", reader.Name, "error", nErr)
	}
	return ov, nil
}

func (m *Manager) pauseReaderLines(target Target) []string {
	if m.lines == nil {
		return nil
	}
	return m.lines.StopLinesForReader(target.ReaderPort, target.ReaderName)
}

func validateDigits(v, label string) (string, error) {
	s := strings.TrimSpace(v)
	if s == "" {
		return "", nil
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return "", fmt.Errorf("%s must contain only digits", label)
		}
	}
	return s, nil
}

func (m *Manager) Download(ctx context.Context, req DownloadRequest) (ActionResult, error) {
	args := []string{"profile", "download"}
	if strings.TrimSpace(req.ActivationCode) != "" {
		ac, err := ParseActivationCode(req.ActivationCode)
		if err != nil {
			return ActionResult{}, err
		}
		args = append(args, "-a", ac.ActivationCode)
	} else {
		smdp, err := ValidateNoControl(req.SMDP, 255)
		if err != nil || smdp == "" || strings.HasPrefix(smdp, "-") {
			return ActionResult{}, errors.New("valid activation code or SM-DP+ address is required")
		}
		args = append(args, "-s", smdp)
		if mid, err := ValidateNoControl(req.MatchingID, 255); err != nil {
			return ActionResult{}, err
		} else if mid != "" {
			args = append(args, "-m", mid)
		}
	}
	if cc, err := ValidateNoControl(req.ConfirmationCode, 128); err != nil {
		return ActionResult{}, err
	} else if cc != "" {
		args = append(args, "-c", cc)
	}
	if imei, err := validateDigits(req.IMEI, "IMEI"); err != nil {
		return ActionResult{}, err
	} else if imei != "" {
		args = append(args, "-i", imei)
	}

	if _, err := m.preflight(ctx, req.Target, req.ProxyID); err != nil {
		return ActionResult{}, err
	}
	suspended := m.pauseReaderLines(req.Target)
	defer m.scheduleResume(suspended)

	data, progress, _, err := m.runLPAC(ctx, req.Target, req.ProxyID, false, 120*time.Second, args...)
	if err != nil {
		return ActionResult{OK: false, Progress: progress, SuspendedLines: suspended, ResumedLines: suspended}, err
	}
	res := ActionResult{
		OK:             true,
		Message:        "Profile 下载并写入成功（默认处于已停用状态）",
		Progress:       progress,
		Data:           data,
		SuspendedLines: suspended,
		ResumedLines:   suspended,
	}

	if req.AutoProcessNotification {
		var dl struct {
			SeqNumber uint64 `json:"seqNumber"`
		}
		_ = json.Unmarshal(data, &dl)
		nArgs := []string{"notification", "process", "-r"}
		if dl.SeqNumber > 0 {
			nArgs = append(nArgs, strconv.FormatUint(dl.SeqNumber, 10))
		} else {
			nArgs = append(nArgs, "-a")
		}
		if _, nProg, _, nErr := m.runLPAC(ctx, req.Target, req.ProxyID, false, 60*time.Second, nArgs...); nErr != nil {
			res.NotificationWarning = nErr.Error()
		} else {
			res.Progress = append(res.Progress, nProg...)
		}
	}
	return res, nil
}

func (m *Manager) Discover(ctx context.Context, target Target, smds, imei, proxyID string) (ActionResult, error) {
	args := []string{"profile", "discovery"}
	if s, err := ValidateNoControl(smds, 255); err != nil {
		return ActionResult{}, err
	} else if s != "" {
		if strings.HasPrefix(s, "-") {
			return ActionResult{}, errors.New("SM-DS address cannot start with '-'")
		}
		args = append(args, "-s", s)
	}
	if im, err := validateDigits(imei, "IMEI"); err != nil {
		return ActionResult{}, err
	} else if im != "" {
		args = append(args, "-i", im)
	}
	data, progress, _, err := m.runLPAC(ctx, target, proxyID, false, 60*time.Second, args...)
	if err != nil {
		return ActionResult{OK: false, Progress: progress}, err
	}
	return ActionResult{OK: true, Message: "SM-DS 发现完成", Progress: progress, Data: data}, nil
}

func (m *Manager) EnableProfile(ctx context.Context, target Target, id string, refresh bool) (ActionResult, error) {
	validID, err := ValidateHexID(id)
	if err != nil {
		return ActionResult{}, err
	}
	rf := "0"
	if refresh {
		rf = "1"
	}
	if _, err := m.preflight(ctx, target, ""); err != nil {
		return ActionResult{}, err
	}
	suspended := m.pauseReaderLines(target)

	data, progress, _, err := m.runLPAC(ctx, target, "", true, 30*time.Second, "profile", "enable", validID, rf)
	if err != nil {
		m.scheduleResumeMatched(target, suspended, "")
		return ActionResult{OK: false, Progress: progress, SuspendedLines: suspended}, err
	}
	m.scheduleResumeMatched(target, suspended, "")
	return ActionResult{
		OK:             true,
		Message:        "Profile 已启用（将仅恢复与新激活 ICCID 匹配的已启用线路）",
		Progress:       progress,
		Data:           data,
		SuspendedLines: suspended,
	}, nil
}

func (m *Manager) DisableProfile(ctx context.Context, target Target, id string, refresh bool) (ActionResult, error) {
	validID, err := ValidateHexID(id)
	if err != nil {
		return ActionResult{}, err
	}
	rf := "0"
	if refresh {
		rf = "1"
	}
	if _, err := m.preflight(ctx, target, ""); err != nil {
		return ActionResult{}, err
	}
	suspended := m.pauseReaderLines(target)
	data, progress, _, err := m.runLPAC(ctx, target, "", true, 30*time.Second, "profile", "disable", validID, rf)
	if err != nil {
		m.scheduleResumeMatched(target, suspended, "")
		return ActionResult{OK: false, Progress: progress, SuspendedLines: suspended}, err
	}
	return ActionResult{
		OK:             true,
		Message:        "Profile 已停用",
		Progress:       progress,
		Data:           data,
		SuspendedLines: suspended,
	}, nil
}

func (m *Manager) SetNickname(ctx context.Context, target Target, iccid, nickname string) (ActionResult, error) {
	validID, err := ValidateHexID(iccid)
	if err != nil {
		return ActionResult{}, err
	}
	cleanName, err := ValidateNoControl(nickname, 64)
	if err != nil {
		return ActionResult{}, err
	}
	if _, err := m.preflight(ctx, target, ""); err != nil {
		return ActionResult{}, err
	}
	suspended := m.pauseReaderLines(target)
	defer m.scheduleResume(suspended)

	data, progress, _, err := m.runLPAC(ctx, target, "", true, 30*time.Second, "profile", "nickname", validID, cleanName)
	if err != nil {
		return ActionResult{OK: false, Progress: progress, SuspendedLines: suspended, ResumedLines: suspended}, err
	}
	return ActionResult{
		OK:             true,
		Message:        "别名已更新",
		Progress:       progress,
		Data:           data,
		SuspendedLines: suspended,
		ResumedLines:   suspended,
	}, nil
}

func (m *Manager) DeleteProfile(ctx context.Context, target Target, id, proxyID string, autoProcessNotification bool) (ActionResult, error) {
	validID, err := ValidateHexID(id)
	if err != nil {
		return ActionResult{}, err
	}
	if _, err := m.preflight(ctx, target, ""); err != nil {
		return ActionResult{}, err
	}
	suspended := m.pauseReaderLines(target)
	data, progress, _, err := m.runLPAC(ctx, target, "", true, 30*time.Second, "profile", "delete", validID)
	if err != nil {
		m.scheduleResumeMatched(target, suspended, "")
		return ActionResult{OK: false, Progress: progress, SuspendedLines: suspended}, err
	}
	res := ActionResult{
		OK:             true,
		Message:        "Profile 已删除",
		Progress:       progress,
		Data:           data,
		SuspendedLines: suspended,
	}
	if autoProcessNotification {
		if _, nProg, _, nErr := m.runLPAC(ctx, target, proxyID, false, 60*time.Second, "notification", "process", "-a", "-r"); nErr != nil {
			res.NotificationWarning = nErr.Error()
		} else {
			res.Progress = append(res.Progress, nProg...)
		}
	}
	if _, ok := m.lines.(ReaderCardMatcher); ok {
		m.scheduleResumeMatched(target, suspended, "")
	}
	return res, nil
}

func (m *Manager) ProcessNotifications(ctx context.Context, target Target, seq *uint64, all, remove bool, proxyID string) (ActionResult, error) {
	args := []string{"notification", "process"}
	if remove {
		args = append(args, "-r")
	}
	if all {
		args = append(args, "-a")
	} else if seq != nil {
		args = append(args, strconv.FormatUint(*seq, 10))
	} else {
		return ActionResult{}, errors.New("specify seq number or all=true")
	}
	if _, err := m.preflight(ctx, target, proxyID); err != nil {
		return ActionResult{}, err
	}
	suspended := m.pauseReaderLines(target)
	defer m.scheduleResume(suspended)

	data, progress, _, err := m.runLPAC(ctx, target, proxyID, false, 90*time.Second, args...)
	if err != nil {
		return ActionResult{OK: false, Progress: progress, SuspendedLines: suspended, ResumedLines: suspended}, err
	}
	return ActionResult{
		OK:             true,
		Message:        "通知处理完成",
		Progress:       progress,
		Data:           data,
		SuspendedLines: suspended,
		ResumedLines:   suspended,
	}, nil
}

func (m *Manager) RemoveNotifications(ctx context.Context, target Target, seq *uint64, all bool) (ActionResult, error) {
	args := []string{"notification", "remove"}
	if all {
		args = append(args, "-a")
	} else if seq != nil {
		args = append(args, strconv.FormatUint(*seq, 10))
	} else {
		return ActionResult{}, errors.New("specify seq number or all=true")
	}
	if _, err := m.preflight(ctx, target, ""); err != nil {
		return ActionResult{}, err
	}
	suspended := m.pauseReaderLines(target)
	defer m.scheduleResume(suspended)

	data, progress, _, err := m.runLPAC(ctx, target, "", true, 30*time.Second, args...)
	if err != nil {
		return ActionResult{OK: false, Progress: progress, SuspendedLines: suspended, ResumedLines: suspended}, err
	}
	return ActionResult{
		OK:             true,
		Message:        "通知已清理",
		Progress:       progress,
		Data:           data,
		SuspendedLines: suspended,
		ResumedLines:   suspended,
	}, nil
}
