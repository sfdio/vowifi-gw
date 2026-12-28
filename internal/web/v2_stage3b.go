package web

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/store"
)

func (s *V2Server) requireSameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
				writeJSON(w, http.StatusForbidden, map[string]any{
					"error": map[string]any{"code": "csrf_rejected", "message": "跨站请求已被拒绝"},
				})
				return
			}
			host := strings.TrimSpace(r.Host)
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				u, err := url.Parse(origin)
				if err != nil || !strings.EqualFold(u.Host, host) {
					writeJSON(w, http.StatusForbidden, map[string]any{
						"error": map[string]any{"code": "csrf_rejected", "message": "来源域名不匹配"},
					})
					return
				}
			} else if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
				u, err := url.Parse(ref)
				if err != nil || !strings.EqualFold(u.Host, host) {
					writeJSON(w, http.StatusForbidden, map[string]any{
						"error": map[string]any{"code": "csrf_rejected", "message": "来源引用不匹配"},
					})
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func normalizeIfMatch(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "W/")
	s = strings.Trim(s, `"`)
	return strings.TrimSpace(s)
}

func parseCardTargetGuard(r *http.Request, bodySlotVer, expectedICCID string) (gateway.ReaderTargetGuard, string, string) {
	ifMatch := normalizeIfMatch(r.Header.Get("If-Match"))
	bodyVer := strings.TrimSpace(bodySlotVer)
	if ifMatch != "" && bodyVer != "" && ifMatch != bodyVer {
		return gateway.ReaderTargetGuard{}, "invalid_target", "If-Match 与请求体 slot_version 不一致"
	}
	ver := bodyVer
	if ver == "" {
		ver = ifMatch
	}
	iccid := strings.TrimSpace(expectedICCID)
	if ver == "" {
		return gateway.ReaderTargetGuard{}, "missing_slot_version", "缺少原始 slot_version 或 If-Match"
	}
	if iccid == "" {
		return gateway.ReaderTargetGuard{}, "missing_expected_iccid", "缺少目标 expected_iccid"
	}
	if strings.HasPrefix(iccid, "unassigned:") {
		return gateway.ReaderTargetGuard{}, "invalid_target", "未归属占位记录不允许执行设备操作"
	}
	return gateway.ReaderTargetGuard{
		ExpectedSlotVersion: ver,
		ExpectedICCID:       iccid,
		UseIfMatch:          true,
	}, "", ""
}

func writeGatewayErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, gateway.ErrPreconditionFailed):
		writeJSON(w, http.StatusPreconditionFailed, map[string]any{
			"error": map[string]any{"code": "slot_version_mismatch", "message": "槽位状态已变化，请刷新确认后重试"},
		})
	case errors.Is(err, gateway.ErrTargetConflict):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": map[string]any{"code": "target_conflict", "message": "目标卡片或版本冲突，操作已拒绝"},
		})
	case errors.Is(err, gateway.ErrDuplicateICCID):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": map[string]any{"code": "duplicate_iccid", "message": "该卡片已在其他槽位激活"},
		})
	case errors.Is(err, gateway.ErrReaderNotFound):
		writeJSON(w, http.StatusNotFound, map[string]any{
			"error": map[string]any{"code": "reader_not_found", "message": "未找到对应读卡器"},
		})
	case errors.Is(err, gateway.ErrNoActiveCard):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": map[string]any{"code": "no_active_card", "message": "当前槽位没有已就绪的 SIM 卡"},
		})
	case errors.Is(err, gateway.ErrCallInProgress):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": map[string]any{"code": "call_in_progress", "message": "当前槽位正在通话中"},
		})
	case errors.Is(err, gateway.ErrSlotBusyESIM), errors.Is(err, gateway.ErrSlotBusy), errors.Is(err, gateway.ErrTeardownPending):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": map[string]any{"code": "slot_busy", "message": "当前槽位正忙，请稍后重试"},
		})
	case errors.Is(err, gateway.ErrSessionEnded):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": map[string]any{"code": "session_ended", "message": "该通话会话已结束或已切换"},
		})
	case errors.Is(err, gateway.ErrCardNeedsReview), errors.Is(err, store.ErrCardNeedsReview):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": map[string]any{"code": "needs_review", "message": "卡片存在未解决的迁移冲突"},
		})
	default:
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": map[string]any{"code": "operation_failed", "message": sanitizeV2Text(err.Error())},
		})
	}
}

func (s *V2Server) registerStage3BRoutes(api *http.ServeMux) {
	mut := func(h http.HandlerFunc) http.Handler { return s.requireSameOrigin(h) }

	api.Handle("POST /api/v2/readers/{id}/sms", mut(s.handleV2SendSMS))
	api.Handle("POST /api/v2/readers/{id}/start", mut(s.handleV2StartReader))
	api.Handle("POST /api/v2/readers/{id}/stop", mut(s.handleV2StopReader))
	api.Handle("POST /api/v2/readers/{id}/rescan", mut(s.handleV2RescanReader))
	api.Handle("PATCH /api/v2/readers/{id}", mut(s.handleV2UpdateReader))
	api.Handle("POST /api/v2/readers/{id}/dial", mut(s.handleV2Dial))

	api.Handle("POST /api/v2/calls/{session_id}/answer", mut(s.handleV2CallAnswer))
	api.Handle("POST /api/v2/calls/{session_id}/reject", mut(s.handleV2CallReject))
	api.Handle("POST /api/v2/calls/{session_id}/hangup", mut(s.handleV2CallHangup))
	api.Handle("POST /api/v2/calls/{session_id}/dtmf", mut(s.handleV2CallDTMF))

	api.Handle("PATCH /api/v2/cards/{iccid}", mut(s.handleV2UpdateCardPolicy))
	api.Handle("DELETE /api/v2/cards/{iccid}", mut(s.handleV2DeleteOfflineCard))

	api.HandleFunc("GET /api/v2/messages", s.handleV2ListMessages)
	api.Handle("POST /api/v2/messages/read", mut(s.handleV2MarkMessagesRead))
	api.HandleFunc("GET /api/v2/calls", s.handleV2ListCalls)

	api.HandleFunc("GET /api/v2/sip/extensions", s.handleV2ListSIPExtensions)
	api.Handle("POST /api/v2/sip/extensions", mut(s.handleV2CreateSIPExtension))
	api.Handle("PATCH /api/v2/sip/extensions/{id}", mut(s.handleV2UpdateSIPExtension))
	api.Handle("DELETE /api/v2/sip/extensions/{id}", mut(s.handleV2DeleteSIPExtension))
}

func (s *V2Server) nameMaps() (readerNames, cardNames map[string]string) {
	readerNames = make(map[string]string)
	cardNames = make(map[string]string)
	if s.store == nil {
		return
	}
	if rs, err := s.store.ListReaders(); err == nil {
		for _, r := range rs {
			readerNames[r.ID] = readerDisplayName(r.DisplayName, r.ReaderName, r.USBPath, r.ID)
		}
	}
	if cs, err := s.store.ListSimCards(); err == nil {
		for _, c := range cs {
			cardNames[c.ICCID] = c.Name
		}
	}
	return
}

func (s *V2Server) toMessageDTO(m store.V2Message, rNames, cNames map[string]string) V2MessageDTO {
	cardName := cNames[m.CardICCID]
	if strings.HasPrefix(m.CardICCID, "unassigned:") {
		cardName = "未归属历史"
	}
	return V2MessageDTO{
		ID:          m.ID,
		CardICCID:   m.CardICCID,
		CardName:    cardName,
		ReaderID:    m.ReaderID,
		ReaderName:  rNames[m.ReaderID],
		Direction:   m.Direction,
		Peer:        m.Peer,
		Body:        m.Body,
		Status:      m.Status,
		DedupKey:    m.DedupKey,
		Read:        m.Read,
		Incomplete:  m.Incomplete,
		CreatedAt:   m.CreatedAt,
		PersistedAt: m.PersistedAt,
	}
}

func (s *V2Server) handleV2SendSMS(w http.ResponseWriter, r *http.Request) {
	if s.rm == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "manager_unavailable", "message": "设备管理器未就绪"},
		})
		return
	}
	readerID := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		SlotVersion   string `json:"slot_version"`
		ExpectedICCID string `json:"expected_iccid"`
		Recipient     string `json:"recipient"`
		Text          string `json:"text"`
		ClientMsgID   string `json:"client_msg_id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_body", "message": "短信请求格式无效"},
		})
		return
	}
	guard, code, msg := parseCardTargetGuard(r, req.SlotVersion, req.ExpectedICCID)
	if code != "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": code, "message": msg},
		})
		return
	}
	recipient := strings.TrimSpace(req.Recipient)
	if recipient == "" || req.Text == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_sms", "message": "收件号码与短信内容不能为空"},
		})
		return
	}

	res, err := s.rm.SendSMSEx(r.Context(), readerID, guard, gateway.SMSRequest{
		Recipient:   recipient,
		Text:        req.Text,
		ClientMsgID: strings.TrimSpace(req.ClientMsgID),
	})
	rNames, cNames := s.nameMaps()
	w.Header().Set("Cache-Control", "no-store")

	if errors.Is(err, gateway.ErrSMSIDConflict) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": map[string]any{
				"code":    "sms_id_conflict",
				"message": "提交编号已用于其他短信，请核对发送历史",
			},
		})
		return
	}
	if res.EngineExecuted || res.Duplicate {
		msgDTO := s.toMessageDTO(res.Message, rNames, cNames)
		switch res.DeliveryState {
		case "history_save_failed":
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"ok":                false,
				"delivery_state":    "history_save_failed",
				"engine_executed":   true,
				"history_persisted": false,
				"duplicate":         res.Duplicate,
				"message":           msgDTO,
				"error": map[string]any{
					"code":    "history_save_failed",
					"message": "短信已提交至引擎，但本地历史保存失败，请勿自动重发",
				},
			})
			return
		case "unknown":
			writeJSON(w, http.StatusGatewayTimeout, map[string]any{
				"ok":                false,
				"delivery_state":    "unknown",
				"engine_executed":   res.EngineExecuted,
				"history_persisted": res.HistoryPersisted,
				"duplicate":         res.Duplicate,
				"message":           msgDTO,
				"error": map[string]any{
					"code":    "sms_outcome_unknown",
					"message": "发送结果未知（超时或断线），请勿自动重发",
				},
			})
			return
		case "failed":
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"ok":                false,
				"delivery_state":    "failed",
				"engine_executed":   res.EngineExecuted,
				"history_persisted": res.HistoryPersisted,
				"duplicate":         res.Duplicate,
				"message":           msgDTO,
				"error": map[string]any{
					"code":    "sms_send_failed",
					"message": "短信发送失败",
				},
			})
			return
		default:
			s.BroadcastRefresh("sms", readerID, guard.ExpectedSlotVersion)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":                true,
				"delivery_state":    res.DeliveryState,
				"engine_executed":   res.EngineExecuted,
				"history_persisted": res.HistoryPersisted,
				"duplicate":         res.Duplicate,
				"message":           msgDTO,
			})
			return
		}
	}
	writeGatewayErr(w, err)
}

func (s *V2Server) handleV2StartReader(w http.ResponseWriter, r *http.Request) {
	if s.rm == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "manager_unavailable", "message": "设备管理器未就绪"},
		})
		return
	}
	readerID := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		SlotVersion   string `json:"slot_version"`
		ExpectedICCID string `json:"expected_iccid"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_body", "message": "启动请求格式无效"},
		})
		return
	}
	guard, code, msg := parseCardTargetGuard(r, req.SlotVersion, req.ExpectedICCID)
	if code != "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": code, "message": msg},
		})
		return
	}
	if err := s.rm.ManualStart(r.Context(), readerID, guard); err != nil {
		writeGatewayErr(w, err)
		return
	}
	s.BroadcastRefresh("reader_status", readerID, "")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *V2Server) handleV2StopReader(w http.ResponseWriter, r *http.Request) {
	if s.rm == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "manager_unavailable", "message": "设备管理器未就绪"},
		})
		return
	}
	readerID := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		SlotVersion   string `json:"slot_version"`
		ExpectedICCID string `json:"expected_iccid"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_body", "message": "停止请求格式无效"},
		})
		return
	}
	guard, code, msg := parseCardTargetGuard(r, req.SlotVersion, req.ExpectedICCID)
	if code != "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": code, "message": msg},
		})
		return
	}
	res, err := s.rm.ManualStop(r.Context(), readerID, guard)
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		if errors.Is(err, gateway.ErrPreconditionFailed) ||
			errors.Is(err, gateway.ErrTargetConflict) ||
			errors.Is(err, gateway.ErrDuplicateICCID) ||
			errors.Is(err, gateway.ErrReaderNotFound) ||
			errors.Is(err, gateway.ErrSlotBusyESIM) ||
			errors.Is(err, gateway.ErrSlotBusy) ||
			errors.Is(err, gateway.ErrTeardownPending) {
			writeGatewayErr(w, err)
			return
		}
		s.BroadcastRefresh("reader_status", readerID, res.SlotVersion)
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"ok":             false,
			"stopped":        res.Stopped,
			"persisted":      res.Persisted,
			"slot_version":   res.SlotVersion,
			"target_iccid":   res.TargetICCID,
			"policy_version": res.PolicyVersion,
			"error": map[string]any{
				"code":    "stop_persist_failed",
				"message": sanitizeV2Text(err.Error()),
			},
		})
		return
	}
	s.BroadcastRefresh("reader_status", readerID, res.SlotVersion)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"stopped":        res.Stopped,
		"persisted":      res.Persisted,
		"slot_version":   res.SlotVersion,
		"target_iccid":   res.TargetICCID,
		"policy_version": res.PolicyVersion,
	})
}

func (s *V2Server) handleV2RescanReader(w http.ResponseWriter, r *http.Request) {
	if s.rm == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "manager_unavailable", "message": "设备管理器未就绪"},
		})
		return
	}
	readerID := strings.TrimSpace(r.PathValue("id"))
	if err := s.rm.Rescan(r.Context(), readerID); err != nil {
		writeGatewayErr(w, err)
		return
	}
	s.BroadcastRefresh("reader_status", readerID, "")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *V2Server) handleV2UpdateReader(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"},
		})
		return
	}
	readerID := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		DisplayName      *string `json:"display_name"`
		DefaultIMEI      *string `json:"default_imei"`
		DefaultUserAgent *string `json:"default_user_agent"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_body", "message": "读卡器配置无效"},
		})
		return
	}
	updated, err := s.store.UpdateReaderConfig(readerID, store.ReaderConfigPatch{
		DisplayName:      req.DisplayName,
		DefaultIMEI:      req.DefaultIMEI,
		DefaultUserAgent: req.DefaultUserAgent,
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{
				"error": map[string]any{"code": "reader_not_found", "message": "未找到对应读卡器"},
			})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": map[string]any{"code": "storage_error", "message": "保存读卡器配置失败"},
		})
		return
	}
	s.BroadcastRefresh("reader_status", readerID, "")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reader": updated})
}

func (s *V2Server) handleV2Dial(w http.ResponseWriter, r *http.Request) {
	if s.rm == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "manager_unavailable", "message": "设备管理器未就绪"},
		})
		return
	}
	readerID := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		SlotVersion   string `json:"slot_version"`
		ExpectedICCID string `json:"expected_iccid"`
		Destination   string `json:"destination"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_body", "message": "拨号请求格式无效"},
		})
		return
	}
	guard, code, msg := parseCardTargetGuard(r, req.SlotVersion, req.ExpectedICCID)
	if code != "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": code, "message": msg},
		})
		return
	}
	dest := strings.TrimSpace(req.Destination)
	if dest == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_destination", "message": "被叫号码不能为空"},
		})
		return
	}
	sessionID, err := s.rm.ManualDial(r.Context(), readerID, guard, dest)
	if err != nil {
		writeGatewayErr(w, err)
		return
	}
	s.BroadcastRefresh("reader_status", readerID, guard.ExpectedSlotVersion)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session_id": sessionID})
}

func (s *V2Server) handleV2CallAnswer(w http.ResponseWriter, r *http.Request) {
	if s.rm == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"code": "manager_unavailable", "message": "设备管理器未就绪"}})
		return
	}
	sid := strings.TrimSpace(r.PathValue("session_id"))
	if sid == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "missing_session_id", "message": "缺少 session_id"}})
		return
	}
	if _, err := s.rm.AnswerSession(r.Context(), sid); err != nil {
		writeGatewayErr(w, err)
		return
	}
	s.BroadcastRefresh("reader_status", "", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session_id": sid})
}

func (s *V2Server) handleV2CallReject(w http.ResponseWriter, r *http.Request) {
	if s.rm == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"code": "manager_unavailable", "message": "设备管理器未就绪"}})
		return
	}
	sid := strings.TrimSpace(r.PathValue("session_id"))
	if sid == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "missing_session_id", "message": "缺少 session_id"}})
		return
	}
	if err := s.rm.RejectSession(sid); err != nil {
		writeGatewayErr(w, err)
		return
	}
	s.BroadcastRefresh("reader_status", "", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session_id": sid})
}

func (s *V2Server) handleV2CallHangup(w http.ResponseWriter, r *http.Request) {
	if s.rm == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"code": "manager_unavailable", "message": "设备管理器未就绪"}})
		return
	}
	sid := strings.TrimSpace(r.PathValue("session_id"))
	if sid == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "missing_session_id", "message": "缺少 session_id"}})
		return
	}
	if err := s.rm.HangupSession(sid); err != nil {
		writeGatewayErr(w, err)
		return
	}
	s.BroadcastRefresh("reader_status", "", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session_id": sid})
}

func (s *V2Server) handleV2CallDTMF(w http.ResponseWriter, r *http.Request) {
	if s.rm == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"code": "manager_unavailable", "message": "设备管理器未就绪"}})
		return
	}
	sid := strings.TrimSpace(r.PathValue("session_id"))
	var req struct {
		Digit string `json:"digit"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_body", "message": "DTMF 请求无效"}})
		return
	}
	digit := strings.TrimSpace(req.Digit)
	if sid == "" || len(digit) != 1 || !strings.ContainsRune("0123456789*#ABCD", rune(strings.ToUpper(digit)[0])) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_dtmf", "message": "DTMF 按键无效"}})
		return
	}
	if err := s.rm.SendDTMFSession(sid, strings.ToUpper(digit)); err != nil {
		writeGatewayErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session_id": sid, "digit": strings.ToUpper(digit)})
}

func (s *V2Server) handleV2UpdateCardPolicy(w http.ResponseWriter, r *http.Request) {
	if s.rm == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"code": "manager_unavailable", "message": "设备管理器未就绪"}})
		return
	}
	iccid := strings.TrimSpace(r.PathValue("iccid"))
	if iccid == "" || strings.HasPrefix(iccid, "unassigned:") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_iccid", "message": "无效的 ICCID"}})
		return
	}
	var req struct {
		ExpectedPolicyVersion *int64  `json:"expected_policy_version"`
		Name                  *string `json:"name"`
		PIN                   *string `json:"pin"`
		ClearPIN              bool    `json:"clear_pin"`
		IMEI                  *string `json:"imei"`
		UserAgent             *string `json:"user_agent"`
		EPDGOverride          *string `json:"epdg_override"`
		APNOverride           *string `json:"apn_override"`
		EPDGSkipCertVerify    *bool   `json:"epdg_skip_cert_verify"`
		CarrierOverridesYAML  *string `json:"carrier_overrides_yaml"`
		ProxyMode             *string `json:"proxy_mode"`
		ProxyID               *string `json:"proxy_id"`
		AutoStart             *bool   `json:"auto_start"`
		FallbackToReaderExt   *bool   `json:"fallback_to_reader_ext"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_body", "message": "策略请求格式无效"}})
		return
	}
	if req.ExpectedPolicyVersion == nil || *req.ExpectedPolicyVersion <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "missing_policy_version", "message": "缺少 expected_policy_version"},
		})
		return
	}
	patch := store.SimCardPolicyPatch{
		Name:                 req.Name,
		IMEI:                 req.IMEI,
		UserAgent:            req.UserAgent,
		EPDGOverride:         req.EPDGOverride,
		APNOverride:          req.APNOverride,
		EPDGSkipCertVerify:   req.EPDGSkipCertVerify,
		CarrierOverridesYAML: req.CarrierOverridesYAML,
		ProxyMode:            req.ProxyMode,
		ProxyID:              req.ProxyID,
		AutoStart:            req.AutoStart,
		FallbackToReaderExt:  req.FallbackToReaderExt,
	}
	if req.ClearPIN {
		empty := ""
		patch.PIN = &empty
	} else if req.PIN != nil && strings.TrimSpace(*req.PIN) != "" {
		patch.PIN = req.PIN
	}
	updated, err := s.rm.UpdateCardPolicy(r.Context(), iccid, *req.ExpectedPolicyVersion, patch)
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		if errors.Is(err, store.ErrVersionConflict) {
			readers, _, dbCards, _, _, lErr := s.loadState()
			var latest *V2CardDTO
			if lErr == nil {
				cards, _ := buildCardDTOs(dbCards, readers)
				for i := range cards {
					if cards[i].ICCID == iccid {
						cp := cards[i]
						latest = &cp
						break
					}
				}
			}
			writeJSON(w, http.StatusConflict, map[string]any{
				"current_policy_version": updated.PolicyVersion,
				"card":                   latest,
				"error": map[string]any{
					"code":    "policy_version_conflict",
					"message": "卡片策略版本已更新，请重新确认后再保存",
				},
			})
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "card_not_found", "message": "未找到对应 SIM 卡档案"}})
			return
		}
		writeGatewayErr(w, err)
		return
	}
	readers, _, dbCards, _, _, _ := s.loadState()
	cards, _ := buildCardDTOs(dbCards, readers)
	var dto *V2CardDTO
	for i := range cards {
		if cards[i].ICCID == updated.ICCID {
			cp := cards[i]
			dto = &cp
			break
		}
	}
	s.BroadcastRefresh("card_policy", "", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "policy_version": updated.PolicyVersion, "card": dto})
}

func (s *V2Server) handleV2DeleteOfflineCard(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"}})
		return
	}
	iccid := strings.TrimSpace(r.PathValue("iccid"))
	if iccid == "" || strings.HasPrefix(iccid, "unassigned:") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_iccid", "message": "无效的 ICCID"}})
		return
	}
	readers, _, _, _, _, err := s.loadState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"code": "storage_error", "message": "无法读取当前设备状态"}})
		return
	}
	for _, rd := range readers {
		if rd.Online && rd.CurrentCard != nil && rd.CurrentCard.ICCID == iccid {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": map[string]any{"code": "card_active", "message": "在线卡片不能删除，请先拔卡或停用"},
			})
			return
		}
	}
	if s.rm == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "manager_unavailable", "message": "无法核实卡片是否离线"},
		})
		return
	}
	if s.beforeDeleteOfflineCardHook != nil {
		s.beforeDeleteOfflineCardHook(r.Context(), iccid)
	}
	if err := s.rm.DeleteOfflineCard(iccid); err != nil {
		if errors.Is(err, gateway.ErrTargetConflict) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": map[string]any{"code": "card_active", "message": "卡片仍在使用，不能删除档案"},
			})
			return
		}
		if errors.Is(err, store.ErrInvalidTarget) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": map[string]any{"code": "invalid_iccid", "message": "无效的 ICCID"},
			})
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "card_not_found", "message": "未找到对应离线卡片"}})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"code": "storage_error", "message": "删除离线卡片失败"}})
		return
	}
	s.BroadcastRefresh("card_deleted", "", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "history_preserved": true})
}

func (s *V2Server) handleV2ListMessages(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"}})
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	msgs, err := s.store.ListMessagesFiltered(q.Get("iccid"), q.Get("scope"), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"code": "storage_error", "message": "无法读取短信历史"}})
		return
	}
	rNames, cNames := s.nameMaps()
	items := make([]V2MessageDTO, 0, len(msgs))
	for _, m := range msgs {
		items = append(items, s.toMessageDTO(m, rNames, cNames))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"generated_at": time.Now().UTC(),
		"items":        items,
	})
}

func (s *V2Server) handleV2MarkMessagesRead(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"}})
		return
	}
	var req struct {
		ICCID string `json:"iccid"`
		Scope string `json:"scope"`
	}
	defer func() { _ = r.Body.Close() }()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	err := dec.Decode(&req)
	if err == nil {
		var extra any
		if tErr := dec.Decode(&extra); tErr != io.EOF {
			err = errors.New("trailing json token")
		}
	}
	id := strings.TrimSpace(req.ICCID)
	switch {
	case err == nil && req.Scope == "" && id != "" && !strings.HasPrefix(strings.ToLower(id), "unassigned:"):
		err = s.store.MarkMessagesRead(id)
	case err == nil && req.Scope == "assigned" && req.ICCID == "":
		err = s.store.MarkAssignedInboundRead()
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_scope", "message": "请明确选择卡片或全部已归属短信"},
		})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"code": "storage_error", "message": "更新已读状态失败"}})
		return
	}
	s.BroadcastRefresh("sms_read", "", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *V2Server) handleV2ListCalls(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"}})
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	calls, err := s.store.ListCallsFiltered(q.Get("iccid"), q.Get("scope"), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"code": "storage_error", "message": "无法读取通话历史"}})
		return
	}
	rNames, cNames := s.nameMaps()
	items := make([]V2CallRecordDTO, 0, len(calls))
	for _, c := range calls {
		cardName := cNames[c.CardICCID]
		if strings.HasPrefix(c.CardICCID, "unassigned:") {
			cardName = "未归属历史"
		}
		items = append(items, V2CallRecordDTO{
			ID:          c.ID,
			CardICCID:   c.CardICCID,
			CardName:    cardName,
			ReaderID:    c.ReaderID,
			ReaderName:  rNames[c.ReaderID],
			CallID:      c.CallID,
			Direction:   c.Direction,
			Peer:        c.Peer,
			State:       c.State,
			Codec:       c.Codec,
			Reason:      c.Reason,
			StartedAt:   c.StartedAt,
			AnsweredAt:  c.AnsweredAt,
			EndedAt:     c.EndedAt,
			DurationSec: c.DurationSec,
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"generated_at": time.Now().UTC(),
		"items":        items,
	})
}

func toSIPExtDTO(e store.SIPExtension, rNames, cNames map[string]string) V2SIPExtensionDTO {
	return V2SIPExtensionDTO{
		ID:                e.ID,
		Username:          e.Username,
		HasPassword:       strings.TrimSpace(e.Password) != "",
		BindType:          e.BindType,
		ReaderID:          e.ReaderID,
		ReaderName:        rNames[e.ReaderID],
		CardICCID:         e.CardICCID,
		CardName:          cNames[e.CardICCID],
		Priority:          e.Priority,
		Enabled:           e.Enabled,
		SMSSendEnabled:    e.SMSSendEnabled,
		SMSReceiveEnabled: e.SMSReceiveEnabled,
		UpdatedAt:         e.UpdatedAt,
	}
}

func (s *V2Server) handleV2ListSIPExtensions(w http.ResponseWriter, _ *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"}})
		return
	}
	exts, err := s.store.ListSIPExtensions()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"code": "storage_error", "message": "无法读取 SIP 分机列表"}})
		return
	}
	rNames, cNames := s.nameMaps()
	items := make([]V2SIPExtensionDTO, 0, len(exts))
	for _, e := range exts {
		items = append(items, toSIPExtDTO(e, rNames, cNames))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"generated_at": time.Now().UTC(),
		"items":        items,
	})
}

func (s *V2Server) handleV2CreateSIPExtension(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"}})
		return
	}
	var req struct {
		Username          string `json:"username"`
		Password          string `json:"password"`
		BindType          string `json:"bind_type"`
		ReaderID          string `json:"reader_id"`
		CardICCID         string `json:"card_iccid"`
		Priority          int    `json:"priority"`
		Enabled           *bool  `json:"enabled"`
		SMSSendEnabled    bool   `json:"sms_send_enabled"`
		SMSReceiveEnabled bool   `json:"sms_receive_enabled"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_body", "message": "分机请求格式无效"}})
		return
	}
	username := strings.TrimSpace(req.Username)
	password := strings.TrimSpace(req.Password)
	if username == "" || password == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_credentials", "message": "分机用户名与密码不能为空"}})
		return
	}
	bindType := strings.ToLower(strings.TrimSpace(req.BindType))
	if bindType == "reader" && (req.SMSSendEnabled || req.SMSReceiveEnabled) {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_sms_permission", "message": "读卡器绑定的语音分机不能开启短信权限"},
		})
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	created, err := s.store.CreateSIPExtension(store.SIPExtension{
		Username:          username,
		Password:          password,
		BindType:          bindType,
		ReaderID:          strings.TrimSpace(req.ReaderID),
		CardICCID:         strings.TrimSpace(req.CardICCID),
		Priority:          req.Priority,
		Enabled:           enabled,
		SMSSendEnabled:    req.SMSSendEnabled,
		SMSReceiveEnabled: req.SMSReceiveEnabled,
	})
	if err != nil {
		if errors.Is(err, store.ErrInvalidTarget) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_target", "message": sanitizeV2Text(err.Error())}})
			return
		}
		writeJSON(w, http.StatusConflict, map[string]any{"error": map[string]any{"code": "create_failed", "message": "创建分机失败，请检查用户名是否重复"}})
		return
	}
	rNames, cNames := s.nameMaps()
	s.BroadcastRefresh("sip_ext", "", "")
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "extension": toSIPExtDTO(created, rNames, cNames)})
}

func (s *V2Server) handleV2UpdateSIPExtension(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"}})
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	cur, err := s.store.GetSIPExtension(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "ext_not_found", "message": "未找到对应分机"}})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"code": "storage_error", "message": "读取分机失败"}})
		return
	}
	var req struct {
		Password          *string `json:"password"`
		Priority          *int    `json:"priority"`
		Enabled           *bool   `json:"enabled"`
		SMSSendEnabled    *bool   `json:"sms_send_enabled"`
		SMSReceiveEnabled *bool   `json:"sms_receive_enabled"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_body", "message": "分机更新请求无效"}})
		return
	}
	if req.Password != nil && strings.TrimSpace(*req.Password) != "" {
		cur.Password = strings.TrimSpace(*req.Password)
	}
	if req.Priority != nil {
		cur.Priority = *req.Priority
	}
	if req.Enabled != nil {
		cur.Enabled = *req.Enabled
	}
	if req.SMSSendEnabled != nil {
		cur.SMSSendEnabled = *req.SMSSendEnabled
	}
	if req.SMSReceiveEnabled != nil {
		cur.SMSReceiveEnabled = *req.SMSReceiveEnabled
	}
	if cur.BindType == "reader" && (cur.SMSSendEnabled || cur.SMSReceiveEnabled) {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_sms_permission", "message": "读卡器绑定的语音分机不能开启短信权限"},
		})
		return
	}
	updated, err := s.store.UpdateSIPExtension(cur)
	if err != nil {
		if errors.Is(err, store.ErrInvalidTarget) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_target", "message": sanitizeV2Text(err.Error())}})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"code": "storage_error", "message": "更新分机失败"}})
		return
	}
	rNames, cNames := s.nameMaps()
	s.BroadcastRefresh("sip_ext", "", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "extension": toSIPExtDTO(updated, rNames, cNames)})
}

func (s *V2Server) handleV2DeleteSIPExtension(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"}})
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.DeleteSIPExtension(id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "ext_not_found", "message": "未找到对应分机"}})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"code": "storage_error", "message": "删除分机失败"}})
		return
	}
	s.BroadcastRefresh("sip_ext", "", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
