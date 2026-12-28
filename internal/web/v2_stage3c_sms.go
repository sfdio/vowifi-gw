package web

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/sfdio/vowifi-gw/internal/store"
	"github.com/sfdio/vowifi-gw/internal/v2runtime"
)

func (s *V2Server) registerStage3CSIPSMSRoutes(api *http.ServeMux) {
	mut := func(h http.HandlerFunc) http.Handler { return s.requireSameOrigin(h) }
	api.HandleFunc("GET /api/v2/sip/sms/status", s.handleV2GetSIPSMSStatus)
	api.Handle("PATCH /api/v2/sip/sms/config", mut(s.handleV2UpdateSIPSMSConfig))
}

func (s *V2Server) handleV2GetSIPSMSStatus(w http.ResponseWriter, _ *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"},
		})
		return
	}
	var (
		st  v2runtime.SIPSMSStatus
		err error
	)
	if s.cfg.SIPSMS != nil {
		st, err = s.cfg.SIPSMS.Status()
	} else {
		cfg, cErr := s.store.GetSIPSMSConfig()
		if cErr != nil {
			err = cErr
		} else {
			counts, recent, sErr := s.store.SummarizeSIPDeliveries(20)
			if sErr != nil {
				err = sErr
			} else {
				st = v2runtime.SIPSMSStatus{
					Enabled:              cfg.Enabled,
					SIPListening:         false,
					RegisteredExtensions: []string{},
					OTPOfflineReplay:     false,
					TTLSeconds:           cfg.TTLSeconds,
					MaxAttempts:          cfg.MaxAttempts,
					Counts:               counts,
					RecentDeliveries:     v2runtime.BuildSIPSMSDeliverySummaries(recent),
				}
			}
		}
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": map[string]any{"code": "storage_error", "message": "无法读取 SIP 短信状态"},
		})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, st)
}

func (s *V2Server) handleV2UpdateSIPSMSConfig(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"},
		})
		return
	}
	var req struct {
		Enabled     *bool `json:"enabled"`
		TTLSeconds  *int  `json:"ttl_seconds"`
		MaxAttempts *int  `json:"max_attempts"`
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
	if err != nil || (req.Enabled == nil && req.TTLSeconds == nil && req.MaxAttempts == nil) {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_config", "message": "SIP 短信配置参数无效"},
		})
		return
	}
	if _, err := s.store.SetSIPSMSConfig(req.Enabled, req.TTLSeconds, req.MaxAttempts, time.Now().UTC()); err != nil {
		if errors.Is(err, store.ErrInvalidTarget) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": map[string]any{"code": "invalid_range", "message": "过期时间须在 60–604800 秒，重试次数须在 1–20 次"},
			})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": map[string]any{"code": "storage_error", "message": "保存 SIP 短信配置失败"},
		})
		return
	}
	if s.cfg.SIPSMS != nil {
		s.cfg.SIPSMS.NotifyWake()
	}
	s.BroadcastRefresh("sip_sms_config", "", "")
	s.handleV2GetSIPSMSStatus(w, r)
}
