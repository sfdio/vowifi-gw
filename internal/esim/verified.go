package esim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/sfdio/vowifi-gw/internal/pcsc"
)

var (
	ErrEIDMismatch      = errors.New("esim: chip EID mismatch")
	ErrProfileNotFound  = errors.New("esim: target profile not found on eUICC")
	ErrUncertainOutcome = errors.New("esim: operation outcome uncertain; re-read chip before retrying")
)

type VerifiedTarget struct {
	Selector             pcsc.Selector
	ExpectedEID          string
	ExpectedProfileID    string
	ISDRAID              string
	ValidateBeforeMutate func() error
}

func readerInfoFromRaw(matched pcsc.RawReader) pcsc.ReaderInfo {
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
	}
}

func (m *Manager) execLPACLocked(
	ctx context.Context,
	reader pcsc.ReaderInfo,
	ifid, proxyID, isdrAID string,
	timeout time.Duration,
	args ...string,
) (json.RawMessage, []string, bool, error) {
	return m.execLPACChecked(ctx, reader, ifid, proxyID, isdrAID, timeout, nil, args...)
}

func (m *Manager) execLPACChecked(
	ctx context.Context,
	reader pcsc.ReaderInfo,
	ifid, proxyID, isdrAID string,
	timeout time.Duration,
	beforeStart func() error,
	args ...string,
) (json.RawMessage, []string, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, false, err
	}
	extraEnv := map[string]string{
		"LPAC_APDU":               "pcsc",
		"LPAC_HTTP":               "curl",
		"LPAC_APDU_PCSC_DRV_IFID": ifid,
		"LPAC_APDU_PCSC_DRV_NAME": reader.Name,
	}
	if aid := strings.TrimSpace(isdrAID); aid != "" {
		validAID, err := ValidateHexID(aid)
		if err != nil {
			return nil, nil, false, fmt.Errorf("invalid isdr_aid: %w", err)
		}
		extraEnv["LPAC_CUSTOM_ISD_R_AID"] = validAID
	}
	if id := strings.TrimSpace(proxyID); id != "" && !strings.EqualFold(id, "direct") {
		if m.proxies == nil {
			return nil, nil, false, errors.New("esim: selected proxy has no resolver")
		}
		socksURL, _, err := m.proxies.SOCKS5URLByID(id)
		if err != nil {
			return nil, nil, false, err
		}
		socksURL = strings.TrimSpace(socksURL)
		if socksURL == "" {
			return nil, nil, false, errors.New("esim: selected proxy has no endpoint")
		}
		extraEnv["http_proxy"] = socksURL
		extraEnv["https_proxy"] = socksURL
		extraEnv["ALL_PROXY"] = socksURL
		extraEnv["NO_PROXY"] = ""
	}

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(cctx, m.binPath, args...)
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = cleanEnv(os.Environ(), extraEnv)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if beforeStart != nil {
		if err := beforeStart(); err != nil {
			return nil, nil, false, err
		}
	}
	runErr := cmd.Run()

	if stdout.Len() == 0 && stderr.Len() == 0 && runErr != nil {
		uncertain := cctx.Err() != nil || ctx.Err() != nil || !errors.Is(runErr, exec.ErrNotFound)
		return nil, nil, uncertain, runErr
	}
	data, progress, explicitCode, code, pErr := parseLPACOutputDetailed(stdout.Bytes(), stderr.Bytes(), runErr)
	if cctx.Err() != nil || ctx.Err() != nil {
		err := cctx.Err()
		if err == nil {
			err = ctx.Err()
		}
		return nil, progress, true, err
	}
	if pErr != nil {
		uncertain := !explicitCode || code == 0
		return nil, progress, uncertain, pErr
	}
	if runErr != nil {
		// Contradictory completion evidence: stdout claimed code=0, but process exited non-zero.
		return nil, progress, true, runErr
	}
	return data, progress, false, nil
}

// execVerifiedWrite prepares proxy and process environment before running the
// final target continuity, context, and lease checks right prior to exec.
func (m *Manager) execVerifiedWrite(
	ctx context.Context,
	vt VerifiedTarget,
	reader pcsc.ReaderInfo,
	ifid string,
	baseline pcsc.RawReader,
	eid, profileID, proxyID string,
	timeout time.Duration,
	args ...string,
) (json.RawMessage, []string, bool, error) {
	return m.execLPACChecked(ctx, reader, ifid, proxyID, vt.ISDRAID, timeout, func() error {
		return m.reverifyTargetBeforeWriteLocked(ctx, vt, reader, ifid, baseline, eid, profileID)
	}, args...)
}

func (m *Manager) withVerifiedLock(
	ctx context.Context,
	vt VerifiedTarget,
	fn func(reader pcsc.ReaderInfo, ifid string, baseline pcsc.RawReader) error,
) error {
	if !m.available {
		return errors.New("lpac binary is not available")
	}
	if m.pcsc == nil {
		return pcsc.ErrUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return m.pcsc.WithTargetLock(ctx, vt.Selector, func(matched pcsc.RawReader) error {
		if !matched.CardPresent {
			return pcsc.ErrNoCard
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		baseline := matched
		if len(matched.ATR) > 0 {
			baseline.ATR = append([]byte(nil), matched.ATR...)
		}
		reader := readerInfoFromRaw(matched)
		ifid, err := m.resolveLPACReaderIFID(ctx, reader)
		if err != nil {
			return err
		}
		return fn(reader, ifid, baseline)
	})
}

func (m *Manager) checkLPACBindingLocked(ctx context.Context, vt VerifiedTarget, reader pcsc.ReaderInfo, ifid string, baseline pcsc.RawReader) error {
	actual, err := m.resolveLPACReaderIFID(ctx, reader)
	if err != nil {
		return err
	}
	if actual != ifid {
		return fmt.Errorf("%w: lpac IFID changed (%q->%q)", pcsc.ErrReaderChanged, ifid, actual)
	}
	// The driver listing runs in a subprocess; sample PC/SC after it returns.
	current, err := m.pcsc.CheckTargetContinuity(ctx, vt.Selector, baseline)
	if err != nil {
		return err
	}
	if current.Name != baseline.Name || current.Index != baseline.Index {
		return fmt.Errorf("%w: PC/SC enumeration changed (name %q->%q index %d->%d)", pcsc.ErrReaderChanged, baseline.Name, current.Name, baseline.Index, current.Index)
	}
	return nil
}

func (m *Manager) reverifyTargetBeforeWriteLocked(
	ctx context.Context,
	vt VerifiedTarget,
	reader pcsc.ReaderInfo,
	ifid string,
	baseline pcsc.RawReader,
	expectedEID string,
	requireProfileID string,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if vt.ValidateBeforeMutate != nil {
		if err := vt.ValidateBeforeMutate(); err != nil {
			return err
		}
	}
	if err := m.checkLPACBindingLocked(ctx, vt, reader, ifid, baseline); err != nil {
		return err
	}
	chipRaw, _, _, err := m.execLPACLocked(ctx, reader, ifid, "", vt.ISDRAID, 30*time.Second, "chip", "info")
	if err != nil {
		return err
	}
	chip := parseChipInfo(chipRaw)
	gotEID := strings.TrimSpace(chip.EID)
	if gotEID == "" {
		return fmt.Errorf("%w: empty chip EID on re-verification", ErrEIDMismatch)
	}
	if exp := strings.TrimSpace(expectedEID); exp != "" && !strings.EqualFold(gotEID, exp) {
		return fmt.Errorf("%w: got %q expected %q", ErrEIDMismatch, gotEID, exp)
	}
	if requireProfileID != "" && baseline.EventCounterUnsupported {
		profRaw, _, _, err := m.execLPACLocked(ctx, reader, ifid, "", vt.ISDRAID, 30*time.Second, "profile", "list")
		if err != nil {
			return err
		}
		profiles, _, _, err := parseProfileListStrict(profRaw)
		if err != nil {
			return err
		}
		found := false
		for _, p := range profiles {
			if strings.EqualFold(strings.TrimSpace(p.ICCID), requireProfileID) || strings.EqualFold(strings.TrimSpace(p.ISDPAID), requireProfileID) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%w: %s", ErrProfileNotFound, requireProfileID)
		}
	}
	if err := m.checkLPACBindingLocked(ctx, vt, reader, ifid, baseline); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if vt.ValidateBeforeMutate != nil {
		if err := vt.ValidateBeforeMutate(); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) verifyChipAndProfileLocked(
	ctx context.Context,
	reader pcsc.ReaderInfo,
	ifid string,
	vt VerifiedTarget,
	requireProfileID string,
) (ChipInfo, []Profile, error) {
	exp := strings.TrimSpace(vt.ExpectedEID)
	if exp == "" {
		return ChipInfo{}, nil, fmt.Errorf("%w: expected chip EID is required before mutating eUICC", ErrEIDMismatch)
	}
	chipRaw, _, _, err := m.execLPACLocked(ctx, reader, ifid, "", vt.ISDRAID, 30*time.Second, "chip", "info")
	if err != nil {
		return ChipInfo{}, nil, err
	}
	chip := parseChipInfo(chipRaw)
	if !strings.EqualFold(strings.TrimSpace(chip.EID), exp) {
		return chip, nil, fmt.Errorf("%w: got %q expected %q", ErrEIDMismatch, chip.EID, exp)
	}
	if requireProfileID == "" {
		return chip, nil, nil
	}
	profRaw, _, _, err := m.execLPACLocked(ctx, reader, ifid, "", vt.ISDRAID, 30*time.Second, "profile", "list")
	if err != nil {
		return chip, nil, err
	}
	profiles, _, _, err := parseProfileListStrict(profRaw)
	if err != nil {
		return chip, nil, err
	}
	found := false
	for _, p := range profiles {
		if strings.EqualFold(strings.TrimSpace(p.ICCID), requireProfileID) || strings.EqualFold(strings.TrimSpace(p.ISDPAID), requireProfileID) {
			found = true
			break
		}
	}
	if !found {
		return chip, profiles, fmt.Errorf("%w: %s", ErrProfileNotFound, requireProfileID)
	}
	return chip, profiles, nil
}

// VerifiedOverview reads chip info, profile list, and notifications under one
// exclusive slot lease and marks BlankConfirmed only when profile list succeeds
// with zero enabled profiles and no unknown states.
func (m *Manager) VerifiedOverview(ctx context.Context, sel pcsc.Selector, isdrAID string) (Overview, error) {
	var ov Overview
	vt := VerifiedTarget{Selector: sel, ISDRAID: isdrAID}
	err := m.withVerifiedLock(ctx, vt, func(reader pcsc.ReaderInfo, ifid string, baseline pcsc.RawReader) error {
		chipRaw, _, _, err := m.execLPACLocked(ctx, reader, ifid, "", isdrAID, 30*time.Second, "chip", "info")
		if err != nil {
			return err
		}
		chip := parseChipInfo(chipRaw)
		ov = Overview{
			Reader:        reader,
			Chip:          chip,
			Profiles:      []Profile{},
			Notifications: []Notification{},
		}
		if profRaw, _, _, pErr := m.execLPACLocked(ctx, reader, ifid, "", isdrAID, 30*time.Second, "profile", "list"); pErr != nil {
			ov.ProfileListOK = false
			ov.ProfileListError = pErr.Error()
		} else if list, enabledCount, hasUnknown, parseErr := parseProfileListStrict(profRaw); parseErr != nil {
			ov.ProfileListOK = false
			ov.ProfileListError = parseErr.Error()
		} else {
			hasEmptyICCID := false
			for _, p := range list {
				if strings.TrimSpace(p.ICCID) == "" {
					hasEmptyICCID = true
					break
				}
			}
			ov.ProfileListOK = true
			ov.Profiles = list
			ov.EnabledProfileCount = enabledCount
			ov.HasUnknownProfileState = hasUnknown
			ov.BlankConfirmed = strings.TrimSpace(chip.EID) != "" && enabledCount == 0 && !hasUnknown && !hasEmptyICCID
		}
		if notifRaw, _, _, nErr := m.execLPACLocked(ctx, reader, ifid, "", isdrAID, 30*time.Second, "notification", "list"); nErr == nil {
			var list []Notification
			if json.Unmarshal(notifRaw, &list) == nil && list != nil {
				ov.Notifications = list
			}
		}
		if strings.TrimSpace(chip.EID) == "" {
			return fmt.Errorf("%w: empty chip EID on overview", ErrEIDMismatch)
		}
		return m.reverifyTargetBeforeWriteLocked(ctx, vt, reader, ifid, baseline, chip.EID, "")
	})
	if err != nil {
		return Overview{}, err
	}
	return ov, nil
}

func (m *Manager) VerifiedDownload(ctx context.Context, vt VerifiedTarget, req DownloadRequest) (ActionResult, error) {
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

	var res ActionResult
	err := m.withVerifiedLock(ctx, vt, func(reader pcsc.ReaderInfo, ifid string, baseline pcsc.RawReader) error {
		chip, _, err := m.verifyChipAndProfileLocked(ctx, reader, ifid, vt, "")
		if err != nil {
			return err
		}
		res.EID = chip.EID
		data, progress, uncertain, runErr := m.execVerifiedWrite(ctx, vt, reader, ifid, baseline, chip.EID, "", req.ProxyID, 120*time.Second, args...)
		res.Progress = progress
		if runErr != nil {
			res.UncertainOutcome = uncertain
			if uncertain {
				return fmt.Errorf("%w: %v", ErrUncertainOutcome, runErr)
			}
			return runErr
		}
		res.OK = true
		res.Message = "Profile 下载并写入成功（默认处于已停用状态）"
		res.Data = data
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
			if _, nProg, _, nErr := m.execVerifiedWrite(ctx, vt, reader, ifid, baseline, chip.EID, "", req.ProxyID, 60*time.Second, nArgs...); nErr != nil {
				res.NotificationWarning = nErr.Error()
			} else {
				res.Progress = append(res.Progress, nProg...)
			}
		}
		return nil
	})
	return res, err
}

func (m *Manager) verifiedProfileAction(
	ctx context.Context,
	vt VerifiedTarget,
	id string,
	proxyID string,
	timeout time.Duration,
	okMsg string,
	args []string,
	postFn func(reader pcsc.ReaderInfo, ifid string, baseline pcsc.RawReader, verifiedEID string, res *ActionResult),
) (ActionResult, error) {
	validID, err := ValidateHexID(id)
	if err != nil {
		return ActionResult{}, err
	}
	if exp := strings.TrimSpace(vt.ExpectedProfileID); exp != "" && !strings.EqualFold(exp, validID) {
		return ActionResult{}, fmt.Errorf("%w: expected %s got %s", ErrProfileNotFound, exp, validID)
	}
	var res ActionResult
	err = m.withVerifiedLock(ctx, vt, func(reader pcsc.ReaderInfo, ifid string, baseline pcsc.RawReader) error {
		chip, _, err := m.verifyChipAndProfileLocked(ctx, reader, ifid, vt, validID)
		if err != nil {
			return err
		}
		res.EID = chip.EID
		data, progress, uncertain, runErr := m.execVerifiedWrite(ctx, vt, reader, ifid, baseline, chip.EID, validID, proxyID, timeout, args...)
		res.Progress = progress
		if runErr != nil {
			res.UncertainOutcome = uncertain
			if uncertain {
				return fmt.Errorf("%w: %v", ErrUncertainOutcome, runErr)
			}
			return runErr
		}
		res.OK = true
		res.Message = okMsg
		res.Data = data
		if postFn != nil {
			postFn(reader, ifid, baseline, chip.EID, &res)
		}
		return nil
	})
	return res, err
}

func (m *Manager) VerifiedEnableProfile(ctx context.Context, vt VerifiedTarget, id string, refresh bool) (ActionResult, error) {
	validID, err := ValidateHexID(id)
	if err != nil {
		return ActionResult{}, err
	}
	rf := "0"
	if refresh {
		rf = "1"
	}
	return m.verifiedProfileAction(ctx, vt, validID, "", 30*time.Second, "Profile 已启用", []string{"profile", "enable", validID, rf}, nil)
}

func (m *Manager) VerifiedDisableProfile(ctx context.Context, vt VerifiedTarget, id string, refresh bool) (ActionResult, error) {
	validID, err := ValidateHexID(id)
	if err != nil {
		return ActionResult{}, err
	}
	rf := "0"
	if refresh {
		rf = "1"
	}
	return m.verifiedProfileAction(ctx, vt, validID, "", 30*time.Second, "Profile 已停用", []string{"profile", "disable", validID, rf}, nil)
}

func (m *Manager) VerifiedSetNickname(ctx context.Context, vt VerifiedTarget, id, nickname string) (ActionResult, error) {
	validID, err := ValidateHexID(id)
	if err != nil {
		return ActionResult{}, err
	}
	cleanName, err := ValidateNoControl(nickname, 64)
	if err != nil {
		return ActionResult{}, err
	}
	return m.verifiedProfileAction(ctx, vt, validID, "", 30*time.Second, "别名已更新", []string{"profile", "nickname", validID, cleanName}, nil)
}

func (m *Manager) VerifiedDeleteProfile(ctx context.Context, vt VerifiedTarget, id, proxyID string, autoProcessNotification bool) (ActionResult, error) {
	validID, err := ValidateHexID(id)
	if err != nil {
		return ActionResult{}, err
	}
	var post func(pcsc.ReaderInfo, string, pcsc.RawReader, string, *ActionResult)
	if autoProcessNotification {
		post = func(reader pcsc.ReaderInfo, ifid string, baseline pcsc.RawReader, verifiedEID string, res *ActionResult) {
			if _, nProg, _, nErr := m.execVerifiedWrite(ctx, vt, reader, ifid, baseline, verifiedEID, "", proxyID, 60*time.Second, "notification", "process", "-a", "-r"); nErr != nil {
				res.NotificationWarning = nErr.Error()
			} else {
				res.Progress = append(res.Progress, nProg...)
			}
		}
	}
	return m.verifiedProfileAction(ctx, vt, validID, "", 30*time.Second, "Profile 已删除", []string{"profile", "delete", validID}, post)
}

func (m *Manager) VerifiedProcessNotifications(ctx context.Context, vt VerifiedTarget, seq *uint64, all, remove bool, proxyID string) (ActionResult, error) {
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
	var res ActionResult
	err := m.withVerifiedLock(ctx, vt, func(reader pcsc.ReaderInfo, ifid string, baseline pcsc.RawReader) error {
		chip, _, err := m.verifyChipAndProfileLocked(ctx, reader, ifid, vt, "")
		if err != nil {
			return err
		}
		res.EID = chip.EID
		data, progress, uncertain, runErr := m.execVerifiedWrite(ctx, vt, reader, ifid, baseline, chip.EID, "", proxyID, 90*time.Second, args...)
		res.Progress = progress
		if runErr != nil {
			res.UncertainOutcome = uncertain
			if uncertain {
				return fmt.Errorf("%w: %v", ErrUncertainOutcome, runErr)
			}
			return runErr
		}
		res.OK = true
		res.Message = "通知处理完成"
		res.Data = data
		return nil
	})
	return res, err
}

func (m *Manager) VerifiedRemoveNotifications(ctx context.Context, vt VerifiedTarget, seq *uint64, all bool) (ActionResult, error) {
	args := []string{"notification", "remove"}
	if all {
		args = append(args, "-a")
	} else if seq != nil {
		args = append(args, strconv.FormatUint(*seq, 10))
	} else {
		return ActionResult{}, errors.New("specify seq number or all=true")
	}
	var res ActionResult
	err := m.withVerifiedLock(ctx, vt, func(reader pcsc.ReaderInfo, ifid string, baseline pcsc.RawReader) error {
		chip, _, err := m.verifyChipAndProfileLocked(ctx, reader, ifid, vt, "")
		if err != nil {
			return err
		}
		res.EID = chip.EID
		data, progress, uncertain, runErr := m.execVerifiedWrite(ctx, vt, reader, ifid, baseline, chip.EID, "", "", 30*time.Second, args...)
		res.Progress = progress
		if runErr != nil {
			res.UncertainOutcome = uncertain
			if uncertain {
				return fmt.Errorf("%w: %v", ErrUncertainOutcome, runErr)
			}
			return runErr
		}
		res.OK = true
		res.Message = "通知已清理"
		res.Data = data
		return nil
	})
	return res, err
}
