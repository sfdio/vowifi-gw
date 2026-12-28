package web

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/store"
	"github.com/sfdio/vowifi-gw/internal/v2runtime"
)

type V2CapabilitiesDTO struct {
	SMS  bool `json:"sms"`
	Call bool `json:"call"`
	ESIM bool `json:"esim"`
}

type V2CallDTO struct {
	State      string `json:"state"`
	SessionID  string `json:"session_id,omitempty"`
	Direction  string `json:"direction,omitempty"`
	Peer       string `json:"peer,omitempty"`
	Codec      string `json:"codec,omitempty"`
	EarlyMedia bool   `json:"early_media,omitempty"`
	MediaReady bool   `json:"media_ready,omitempty"`
}

type V2RuntimeDTO struct {
	Registered     bool      `json:"registered"`
	MessagingReady bool      `json:"messaging_ready"`
	CallReady      bool      `json:"call_ready"`
	Carrier        string    `json:"carrier,omitempty"`
	MSISDN         string    `json:"msisdn,omitempty"`
	MCC            string    `json:"mcc,omitempty"`
	MNC            string    `json:"mnc,omitempty"`
	ProxyResolved  string    `json:"proxy_resolved,omitempty"`
	ProxyName      string    `json:"proxy_name,omitempty"`
	Call           V2CallDTO `json:"call"`
}

type V2CurrentCardDTO struct {
	ICCID         string `json:"iccid"`
	Name          string `json:"name,omitempty"`
	MCC           string `json:"mcc,omitempty"`
	MNC           string `json:"mnc,omitempty"`
	MSISDN        string `json:"msisdn,omitempty"`
	SPN           string `json:"spn,omitempty"`
	ProxyMode     string `json:"proxy_mode,omitempty"`
	AutoStart     bool   `json:"auto_start"`
	PolicyVersion int64  `json:"policy_version"`
	NeedsReview   bool   `json:"needs_review"`
}

type V2LastKnownDTO struct {
	ICCID    string     `json:"iccid,omitempty"`
	CardName string     `json:"card_name,omitempty"`
	EID      string     `json:"eid,omitempty"`
	SeenAt   *time.Time `json:"seen_at,omitempty"`
}

type V2EUICCCacheSummaryDTO struct {
	DefaultSMDP     string     `json:"default_smdp,omitempty"`
	FirmwareVersion string     `json:"firmware_version,omitempty"`
	FreeNVMem       int64      `json:"free_nv_mem"`
	InstalledCount  int        `json:"installed_count"`
	EnabledCount    int        `json:"enabled_count"`
	LastSyncedAt    *time.Time `json:"last_synced_at,omitempty"`
}

type V2ReaderDTO struct {
	ReaderID          string                  `json:"reader_id"`
	ReaderKey         string                  `json:"reader_key,omitempty"`
	DisplayName       string                  `json:"display_name"`
	ReaderName        string                  `json:"reader_name,omitempty"`
	USBPath           string                  `json:"usb_path,omitempty"`
	SerialNo          string                  `json:"serial_no,omitempty"`
	SlotNo            int                     `json:"slot_no"`
	DefaultIMEI       string                  `json:"default_imei,omitempty"`
	DefaultUserAgent  string                  `json:"default_user_agent,omitempty"`
	IdentityAmbiguous bool                    `json:"identity_ambiguous,omitempty"`
	Online            bool                    `json:"online"`
	State             string                  `json:"state"`
	Lease             string                  `json:"lease"`
	SlotVersion       string                  `json:"slot_version,omitempty"`
	CardPresent       bool                    `json:"card_present"`
	ICCIDStatus       string                  `json:"iccid_status"` // verified | unknown
	EIDStatus         string                  `json:"eid_status"`   // verified | cached | unknown
	CurrentCard       *V2CurrentCardDTO       `json:"current_card"`
	ConflictICCID     string                  `json:"conflict_iccid,omitempty"`
	CurrentEID        string                  `json:"current_eid"`
	CachedEID         string                  `json:"cached_eid,omitempty"`
	EUICCCache        *V2EUICCCacheSummaryDTO `json:"euicc_cache,omitempty"`
	LastKnown         *V2LastKnownDTO         `json:"last_known,omitempty"`
	Capabilities      V2CapabilitiesDTO       `json:"capabilities"`
	Runtime           *V2RuntimeDTO           `json:"runtime"`
	WaitingReason     string                  `json:"waiting_reason,omitempty"`
	LastError         string                  `json:"last_error,omitempty"`
	LastObservedAt    *time.Time              `json:"last_observed_at,omitempty"`
}

type V2ReaderSummaryDTO struct {
	Total       int `json:"total"`
	Online      int `json:"online"`
	Offline     int `json:"offline"`
	Ready       int `json:"ready"`
	NeedsReview int `json:"needs_review"`
	EUICCOnline int `json:"euicc_online"`
}

type V2CardConflictDTO struct {
	LegacyLineID   string    `json:"legacy_line_id"`
	ConflictFields string    `json:"conflict_fields"`
	Resolved       bool      `json:"resolved"`
	CreatedAt      time.Time `json:"created_at"`
}

type V2CardDTO struct {
	ICCID                string              `json:"iccid"`
	Name                 string              `json:"name,omitempty"`
	MCC                  string              `json:"mcc,omitempty"`
	MNC                  string              `json:"mnc,omitempty"`
	MSISDN               string              `json:"msisdn,omitempty"`
	SPN                  string              `json:"spn,omitempty"`
	ProxyMode            string              `json:"proxy_mode"`
	ProxyID              string              `json:"proxy_id,omitempty"`
	IMEI                 string              `json:"imei,omitempty"`
	UserAgent            string              `json:"user_agent,omitempty"`
	EPDGOverride         string              `json:"epdg_override,omitempty"`
	APNOverride          string              `json:"apn_override,omitempty"`
	EPDGSkipCertVerify   bool                `json:"epdg_skip_cert_verify"`
	CarrierOverridesYAML string              `json:"carrier_overrides_yaml,omitempty"`
	AutoStart            bool                `json:"auto_start"`
	HasPIN               bool                `json:"has_pin"`
	PolicyVersion        int64               `json:"policy_version"`
	NeedsReview          bool                `json:"needs_review"`
	FallbackToReaderExt  bool                `json:"fallback_to_reader_ext"`
	ICCIDStatus          string              `json:"iccid_status"` // verified | cached
	EIDStatus            string              `json:"eid_status"`   // cached | unknown
	CachedEID            string              `json:"cached_eid,omitempty"`
	ActiveReaderID       string              `json:"active_reader_id,omitempty"`
	ActiveReaderName     string              `json:"active_reader_name,omitempty"`
	ActiveState          string              `json:"active_state,omitempty"`
	LastReaderID         string              `json:"last_reader_id,omitempty"`
	LastSeenAt           *time.Time          `json:"last_seen_at,omitempty"`
	Conflicts            []V2CardConflictDTO `json:"conflicts,omitempty"`
}

type V2ESIMProfileDTO struct {
	ICCID        string    `json:"iccid"`
	State        string    `json:"state"`
	Nickname     string    `json:"nickname,omitempty"`
	Provider     string    `json:"provider,omitempty"`
	ProfileName  string    `json:"profile_name,omitempty"`
	ProfileClass string    `json:"profile_class,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type V2EUICCDTO struct {
	EID              string             `json:"eid"`
	Online           bool               `json:"online"`
	EIDStatus        string             `json:"eid_status"` // verified | cached
	CacheStatus      string             `json:"cache_status"`
	ActiveReaderID   string             `json:"active_reader_id,omitempty"`
	ActiveReaderName string             `json:"active_reader_name,omitempty"`
	LastReaderID     string             `json:"last_reader_id,omitempty"`
	DefaultSMDP      string             `json:"default_smdp,omitempty"`
	RootSMDS         string             `json:"root_smds,omitempty"`
	ProfileVersion   string             `json:"profile_version,omitempty"`
	FirmwareVersion  string             `json:"firmware_version,omitempty"`
	FreeNVMem        int64              `json:"free_nv_mem"`
	FreeVolMem       int64              `json:"free_vol_mem"`
	InstalledCount   int                `json:"installed_count"`
	EnabledCount     int                `json:"enabled_count"`
	LastSyncedAt     *time.Time         `json:"last_synced_at,omitempty"`
	Profiles         []V2ESIMProfileDTO `json:"profiles,omitempty"`
}

type V2HealthDTO struct {
	OK                 bool                      `json:"ok"`
	Arch               string                    `json:"arch"`
	Version            string                    `json:"version"`
	SimMode            bool                      `json:"sim_mode"`
	Degraded           bool                      `json:"degraded"`
	DegradedReason     string                    `json:"degraded_reason,omitempty"`
	Observation        *v2runtime.ObserverStatus `json:"observation,omitempty"`
	Summary            V2ReaderSummaryDTO        `json:"summary"`
	CardsCount         int                       `json:"cards_count"`
	EUICCsCount        int                       `json:"euiccs_count"`
	NeedsReviewCount   int                       `json:"needs_review_count"`
	UnreadSMS          int                       `json:"unread_sms"`
	UnassignedMessages int                       `json:"unassigned_messages"`
	UnassignedCalls    int                       `json:"unassigned_calls"`
	GeneratedAt        time.Time                 `json:"generated_at"`
}

type V2MessageDTO struct {
	ID          string    `json:"id"`
	CardICCID   string    `json:"card_iccid"`
	CardName    string    `json:"card_name,omitempty"`
	ReaderID    string    `json:"reader_id,omitempty"`
	ReaderName  string    `json:"reader_name,omitempty"`
	Direction   string    `json:"direction"`
	Peer        string    `json:"peer"`
	Body        string    `json:"body"`
	Status      string    `json:"status"`
	DedupKey    string    `json:"dedup_key,omitempty"`
	Read        bool      `json:"read"`
	Incomplete  bool      `json:"incomplete,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	PersistedAt time.Time `json:"persisted_at"`
}

type V2CallRecordDTO struct {
	ID          string     `json:"id"`
	CardICCID   string     `json:"card_iccid"`
	CardName    string     `json:"card_name,omitempty"`
	ReaderID    string     `json:"reader_id,omitempty"`
	ReaderName  string     `json:"reader_name,omitempty"`
	CallID      string     `json:"call_id"`
	Direction   string     `json:"direction"`
	Peer        string     `json:"peer"`
	State       string     `json:"state"`
	Codec       string     `json:"codec,omitempty"`
	Reason      string     `json:"reason,omitempty"`
	StartedAt   time.Time  `json:"started_at"`
	AnsweredAt  *time.Time `json:"answered_at,omitempty"`
	EndedAt     *time.Time `json:"ended_at,omitempty"`
	DurationSec int        `json:"duration_sec"`
}

type V2SIPExtensionDTO struct {
	ID                string    `json:"id"`
	Username          string    `json:"username"`
	HasPassword       bool      `json:"has_password"`
	BindType          string    `json:"bind_type"`
	ReaderID          string    `json:"reader_id,omitempty"`
	ReaderName        string    `json:"reader_name,omitempty"`
	CardICCID         string    `json:"card_iccid,omitempty"`
	CardName          string    `json:"card_name,omitempty"`
	Priority          int       `json:"priority"`
	Enabled           bool      `json:"enabled"`
	SMSSendEnabled    bool      `json:"sms_send_enabled"`
	SMSReceiveEnabled bool      `json:"sms_receive_enabled"`
	UpdatedAt         time.Time `json:"updated_at"`
}

type v2RefreshHint struct {
	Seq         uint64    `json:"seq"`
	Type        string    `json:"type"`
	ReaderID    string    `json:"reader_id,omitempty"`
	SlotVersion string    `json:"slot_version,omitempty"`
	At          time.Time `json:"at"`
}

func sanitizeV2Text(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	switch {
	case strings.Contains(lower, "sqlite"), strings.Contains(lower, "sql:"), strings.Contains(lower, "database is locked"):
		return "存储状态暂时不可用"
	case strings.Contains(lower, "pin"):
		return "SIM PIN 校验异常，请检查卡片状态"
	case strings.Contains(lower, "duplicate iccid"):
		return "检测到重复 ICCID，已在其他槽位激活"
	case strings.Contains(lower, "migration conflicts"), strings.Contains(lower, "needs review"):
		return "卡片存在未解决的迁移冲突"
	case strings.Contains(lower, "waiting for configured egress"), strings.Contains(lower, "proxy"):
		return "等待可用代理出口"
	case strings.Contains(lower, "unreadable"):
		return "无法读取卡片 ICCID"
	case strings.Contains(lower, "ambiguous"):
		return "读卡器身份存在歧义"
	case strings.Contains(lower, "unavailable"):
		return "设备服务暂时不可用"
	case strings.Contains(lower, "context canceled"), strings.Contains(lower, "deadline exceeded"):
		return "操作超时或已取消"
	default:
		if len(s) > 120 {
			return s[:120]
		}
		return s
	}
}

func readerDisplayName(displayName, readerName, usbPath, id string) string {
	if s := strings.TrimSpace(displayName); s != "" {
		return s
	}
	if s := strings.TrimSpace(readerName); s != "" {
		return s
	}
	if s := strings.TrimSpace(usbPath); s != "" {
		return "读卡器 USB " + s
	}
	return id
}

func maskICCIDSuffix(iccid string) string {
	s := strings.TrimSpace(iccid)
	if len(s) <= 4 {
		return s
	}
	return s[len(s)-4:]
}

func buildReaderDTOs(
	snaps []gateway.ReaderSnapshot,
	dbReaders []store.Reader,
	dbCards []store.SimCard,
	dbEUICCs []store.EUICC,
	profilesByEID map[string][]store.ESIMProfile,
) ([]V2ReaderDTO, V2ReaderSummaryDTO) {
	cardsByICCID := make(map[string]store.SimCard, len(dbCards))
	for _, c := range dbCards {
		cardsByICCID[c.ICCID] = c
	}
	euiccsByEID := make(map[string]store.EUICC, len(dbEUICCs))
	for _, e := range dbEUICCs {
		euiccsByEID[e.EID] = e
	}
	dbReaderByID := make(map[string]store.Reader, len(dbReaders))
	for _, r := range dbReaders {
		dbReaderByID[r.ID] = r
	}
	snapByID := make(map[string]gateway.ReaderSnapshot, len(snaps))
	for _, s := range snaps {
		snapByID[s.ReaderID] = s
	}

	seen := make(map[string]bool, len(snaps)+len(dbReaders))
	ids := make([]string, 0, len(snaps)+len(dbReaders))
	for _, s := range snaps {
		if !seen[s.ReaderID] {
			seen[s.ReaderID] = true
			ids = append(ids, s.ReaderID)
		}
	}
	for _, r := range dbReaders {
		if !seen[r.ID] {
			seen[r.ID] = true
			ids = append(ids, r.ID)
		}
	}

	items := make([]V2ReaderDTO, 0, len(ids))
	for _, id := range ids {
		snap, hasSnap := snapByID[id]
		dbR, hasDB := dbReaderByID[id]
		online := hasSnap && snap.State != gateway.StateDisconnected

		dto := V2ReaderDTO{
			ReaderID:    id,
			ICCIDStatus: "unknown",
			EIDStatus:   "unknown",
			Lease:       string(gateway.LeaseNone),
			State:       string(gateway.StateDisconnected),
		}
		if hasDB {
			dto.ReaderKey = dbR.ReaderKey
			dto.ReaderName = dbR.ReaderName
			dto.USBPath = dbR.USBPath
			dto.SerialNo = dbR.SerialNo
			dto.SlotNo = dbR.SlotNo
			dto.DefaultIMEI = dbR.DefaultIMEI
			dto.DefaultUserAgent = dbR.DefaultUserAgent
			dto.IdentityAmbiguous = dbR.IdentityAmbiguous
			dto.DisplayName = readerDisplayName(dbR.DisplayName, dbR.ReaderName, dbR.USBPath, id)
			if dbR.LastSeenAt != nil {
				t := *dbR.LastSeenAt
				dto.LastObservedAt = &t
			}
		}
		if hasSnap {
			if snap.ReaderKey != "" {
				dto.ReaderKey = snap.ReaderKey
			}
			if snap.ReaderName != "" {
				dto.ReaderName = snap.ReaderName
			}
			if snap.USBPath != "" {
				dto.USBPath = snap.USBPath
			}
			if snap.SerialNo != "" {
				dto.SerialNo = snap.SerialNo
			}
			dto.SlotNo = snap.SlotNo
			dto.IdentityAmbiguous = snap.IdentityAmbiguous
			dto.DisplayName = readerDisplayName(snap.DisplayName, snap.ReaderName, snap.USBPath, id)
			dto.State = string(snap.State)
			dto.Lease = string(snap.Lease)
			dto.Online = online
			dto.WaitingReason = sanitizeV2Text(snap.WaitingReason)
			dto.LastError = sanitizeV2Text(snap.LastError)
			if !snap.UpdatedAt.IsZero() {
				t := snap.UpdatedAt
				dto.LastObservedAt = &t
			}
		}

		if !online {
			dto.Online = false
			dto.State = string(gateway.StateDisconnected)
			dto.CardPresent = false
			dto.SlotVersion = ""
			dto.ICCIDStatus = "unknown"
			dto.EIDStatus = "unknown"
			dto.CurrentCard = nil
			dto.CurrentEID = ""
			dto.CachedEID = ""
			dto.Runtime = nil
			dto.Capabilities = V2CapabilitiesDTO{}
			// Populate last_known strictly from the reader table itself; never reverse-infer from cards!
			if hasDB && (strings.TrimSpace(dbR.LastICCID) != "" || strings.TrimSpace(dbR.LastEID) != "") {
				lk := &V2LastKnownDTO{
					ICCID: strings.TrimSpace(dbR.LastICCID),
					EID:   strings.TrimSpace(dbR.LastEID),
				}
				if lk.ICCID != "" {
					if c, ok := cardsByICCID[lk.ICCID]; ok {
						lk.CardName = c.Name
					}
				}
				if dbR.LastSeenAt != nil {
					t := *dbR.LastSeenAt
					lk.SeenAt = &t
				}
				dto.LastKnown = lk
			}
			items = append(items, dto)
			continue
		}

		dto.CardPresent = snap.CardPresent
		dto.SlotVersion = snap.SlotVersion

		// Strict independent ICCID & EID provenance rules (Codex Req #2).
		validCardState := snap.CardPresent &&
			strings.TrimSpace(snap.ICCID) != "" &&
			!strings.HasPrefix(snap.ICCID, "unassigned:") &&
			!snap.IdentityAmbiguous &&
			snap.State != gateway.StateDuplicateICCIDConflict &&
			snap.State != gateway.StateCardIdentityUnknown &&
			snap.State != gateway.StateEmpty &&
			snap.State != gateway.StateEUICCNoProfile

		if snap.State == gateway.StateDuplicateICCIDConflict && strings.TrimSpace(snap.ICCID) != "" {
			dto.ICCIDStatus = "unknown"
			dto.ConflictICCID = maskICCIDSuffix(snap.ICCID)
		} else if validCardState {
			iccid := strings.TrimSpace(snap.ICCID)
			dto.ICCIDStatus = "verified"
			card := cardsByICCID[iccid]
			msisdn := snap.MSISDN
			if msisdn == "" {
				msisdn = card.MSISDN
			}
			mcc := snap.MCC
			if mcc == "" {
				mcc = card.MCC
			}
			mnc := snap.MNC
			if mnc == "" {
				mnc = card.MNC
			}
			autoStart := snap.AutoStart
			needsReview := snap.NeedsReview
			if card.ICCID != "" {
				autoStart = card.AutoStart
				needsReview = card.NeedsReview
			}
			dto.CurrentCard = &V2CurrentCardDTO{
				ICCID:         iccid,
				Name:          card.Name,
				MCC:           mcc,
				MNC:           mnc,
				MSISDN:        msisdn,
				SPN:           card.SPN,
				ProxyMode:     card.ProxyMode,
				AutoStart:     autoStart,
				PolicyVersion: snap.PolicyVersion,
				NeedsReview:   needsReview,
			}
			if dto.CurrentCard.PolicyVersion == 0 {
				dto.CurrentCard.PolicyVersion = card.PolicyVersion
			}
			// Ordinary card probe never performs live eUICC chip read: any EID is cached only!
			if strings.TrimSpace(snap.EID) != "" {
				dto.EIDStatus = "cached"
				dto.CurrentEID = ""
				dto.CachedEID = strings.TrimSpace(snap.EID)
			}
		} else if snap.CardPresent && !snap.IdentityAmbiguous && snap.State == gateway.StateEUICCNoProfile && strings.TrimSpace(snap.EID) != "" {
			eid := strings.TrimSpace(snap.EID)
			dto.EIDStatus = "verified"
			dto.CurrentEID = eid
			dto.CachedEID = ""
			dto.Capabilities.ESIM = true
			if eRow, ok := euiccsByEID[eid]; ok {
				profs := profilesByEID[eid]
				enabledCnt := 0
				for _, p := range profs {
					if strings.EqualFold(p.State, "enabled") {
						enabledCnt++
					}
				}
				dto.EUICCCache = &V2EUICCCacheSummaryDTO{
					DefaultSMDP:     eRow.DefaultSMDP,
					FirmwareVersion: eRow.FirmwareVersion,
					FreeNVMem:       eRow.FreeNVMem,
					InstalledCount:  len(profs),
					EnabledCount:    enabledCnt,
					LastSyncedAt:    eRow.LastSyncedAt,
				}
			}
		}

		callState := strings.TrimSpace(snap.Call.State)
		if callState == "" {
			callState = "idle"
		}
		dto.Runtime = &V2RuntimeDTO{
			Registered:     snap.Registered,
			MessagingReady: snap.MessagingReady,
			CallReady:      snap.CallReady,
			Carrier:        snap.Carrier,
			MSISDN:         snap.MSISDN,
			MCC:            snap.MCC,
			MNC:            snap.MNC,
			ProxyResolved:  snap.ProxyResolved,
			ProxyName:      snap.ProxyName,
			Call: V2CallDTO{
				State:      callState,
				SessionID:  snap.ActiveSessionID,
				Direction:  snap.Call.Direction,
				Peer:       snap.Call.Peer,
				Codec:      snap.Call.Codec,
				EarlyMedia: snap.Call.EarlyMedia,
				MediaReady: snap.Call.MediaReady,
			},
		}
		if dto.ICCIDStatus == "verified" && snap.State == gateway.StateReady && snap.Registered {
			dto.Capabilities.SMS = snap.MessagingReady
			dto.Capabilities.Call = snap.CallReady
		}

		items = append(items, dto)
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].DisplayName != items[j].DisplayName {
			return items[i].DisplayName < items[j].DisplayName
		}
		return items[i].ReaderID < items[j].ReaderID
	})

	var sum V2ReaderSummaryDTO
	sum.Total = len(items)
	for _, it := range items {
		if it.Online {
			sum.Online++
			if it.State == string(gateway.StateReady) {
				sum.Ready++
			}
			if it.State == string(gateway.StateNeedsReview) || (it.CurrentCard != nil && it.CurrentCard.NeedsReview) {
				sum.NeedsReview++
			}
			if it.EIDStatus == "verified" {
				sum.EUICCOnline++
			}
		} else {
			sum.Offline++
		}
	}
	return items, sum
}

func buildCardDTOs(
	cards []store.SimCard,
	readers []V2ReaderDTO,
) ([]V2CardDTO, int) {
	type activeInfo struct {
		readerID   string
		readerName string
		state      string
	}
	activeByICCID := make(map[string]activeInfo)
	for _, r := range readers {
		// Only verified non-ambiguous non-conflict owners may claim active ownership.
		if !r.Online || r.ICCIDStatus != "verified" || r.IdentityAmbiguous || r.CurrentCard == nil {
			continue
		}
		activeByICCID[r.CurrentCard.ICCID] = activeInfo{
			readerID:   r.ReaderID,
			readerName: r.DisplayName,
			state:      r.State,
		}
	}

	out := make([]V2CardDTO, 0, len(cards))
	unassigned := 0
	for _, c := range cards {
		if c.ArchivedUnassigned || strings.HasPrefix(c.ICCID, "unassigned:") {
			unassigned++
			continue
		}
		dto := V2CardDTO{
			ICCID:                c.ICCID,
			Name:                 c.Name,
			MCC:                  c.MCC,
			MNC:                  c.MNC,
			MSISDN:               c.MSISDN,
			SPN:                  c.SPN,
			ProxyMode:            c.ProxyMode,
			ProxyID:              c.ProxyID,
			IMEI:                 c.IMEI,
			UserAgent:            c.UserAgent,
			EPDGOverride:         c.EPDGOverride,
			APNOverride:          c.APNOverride,
			EPDGSkipCertVerify:   c.EPDGSkipCertVerify,
			CarrierOverridesYAML: c.CarrierOverridesYAML,
			AutoStart:            c.AutoStart,
			HasPIN:               strings.TrimSpace(c.PIN) != "",
			PolicyVersion:        c.PolicyVersion,
			NeedsReview:          c.NeedsReview,
			FallbackToReaderExt:  c.FallbackToReaderExt,
			ICCIDStatus:          "cached",
			EIDStatus:            "unknown",
			CachedEID:            strings.TrimSpace(c.EID),
			LastReaderID:         c.LastReaderID,
			LastSeenAt:           c.LastSeenAt,
		}
		if dto.CachedEID != "" {
			dto.EIDStatus = "cached"
		}
		if act, ok := activeByICCID[c.ICCID]; ok {
			dto.ICCIDStatus = "verified"
			dto.ActiveReaderID = act.readerID
			dto.ActiveReaderName = act.readerName
			dto.ActiveState = act.state
		}
		out = append(out, dto)
	}
	sort.Slice(out, func(i, j int) bool {
		ai, aj := out[i].ActiveReaderID != "", out[j].ActiveReaderID != ""
		if ai != aj {
			return ai
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ICCID < out[j].ICCID
	})
	return out, unassigned
}

func buildEUICCDTOs(
	euiccs []store.EUICC,
	profilesByEID map[string][]store.ESIMProfile,
	readers []V2ReaderDTO,
	includeProfiles bool,
) []V2EUICCDTO {
	type liveChip struct {
		readerID   string
		readerName string
	}
	liveByEID := make(map[string]liveChip)
	for _, r := range readers {
		if r.Online && !r.IdentityAmbiguous && r.EIDStatus == "verified" && r.CurrentEID != "" {
			liveByEID[r.CurrentEID] = liveChip{
				readerID:   r.ReaderID,
				readerName: r.DisplayName,
			}
		}
	}

	out := make([]V2EUICCDTO, 0, len(euiccs))
	for _, e := range euiccs {
		profs := profilesByEID[e.EID]
		enabledCnt := 0
		for _, p := range profs {
			if strings.EqualFold(p.State, "enabled") {
				enabledCnt++
			}
		}
		dto := V2EUICCDTO{
			EID:             e.EID,
			EIDStatus:       "cached",
			CacheStatus:     "cached",
			LastReaderID:    e.LastReaderID,
			DefaultSMDP:     e.DefaultSMDP,
			RootSMDS:        e.RootSMDS,
			ProfileVersion:  e.ProfileVersion,
			FirmwareVersion: e.FirmwareVersion,
			FreeNVMem:       e.FreeNVMem,
			FreeVolMem:      e.FreeVolMem,
			InstalledCount:  len(profs),
			EnabledCount:    enabledCnt,
			LastSyncedAt:    e.LastSyncedAt,
		}
		if live, ok := liveByEID[e.EID]; ok {
			dto.Online = true
			dto.EIDStatus = "verified"
			dto.ActiveReaderID = live.readerID
			dto.ActiveReaderName = live.readerName
		}
		if includeProfiles {
			dto.Profiles = make([]V2ESIMProfileDTO, 0, len(profs))
			for _, p := range profs {
				dto.Profiles = append(dto.Profiles, V2ESIMProfileDTO{
					ICCID:        p.ICCID,
					State:        p.State,
					Nickname:     p.Nickname,
					Provider:     p.Provider,
					ProfileName:  p.ProfileName,
					ProfileClass: p.ProfileClass,
					UpdatedAt:    p.UpdatedAt,
				})
			}
		}
		out = append(out, dto)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Online != out[j].Online {
			return out[i].Online
		}
		return out[i].EID < out[j].EID
	})
	return out
}

func formatSuffix(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 4 {
		return s
	}
	return fmt.Sprintf("•••• %s", s[len(s)-4:])
}
