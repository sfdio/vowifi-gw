package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/sfdio/vowifi-gw/internal/proxy"
	"github.com/sfdio/vowifi-gw/internal/store"
)

var proxyURIRegex = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://\S+`)

func sanitizeProxyError(err error) string {
	if err == nil {
		return ""
	}
	s := strings.TrimSpace(err.Error())
	s = proxyURIRegex.ReplaceAllString(s, "[redacted-uri]")
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

func (s *V2Server) registerStage3DProxyRoutes(api *http.ServeMux) {
	mut := func(h http.HandlerFunc) http.Handler { return s.requireSameOrigin(h) }

	api.HandleFunc("GET /api/v2/proxies", s.handleV2ListProxies)
	api.Handle("POST /api/v2/proxies", mut(s.handleV2CreateProxy))
	api.Handle("POST /api/v2/proxies/import", mut(s.handleV2ImportProxies))
	api.Handle("PATCH /api/v2/proxies/{id}", mut(s.handleV2UpdateProxy))
	api.Handle("PUT /api/v2/proxies/{id}", mut(s.handleV2UpdateProxy))
	api.Handle("DELETE /api/v2/proxies/{id}", mut(s.handleV2DeleteProxy))
	api.Handle("POST /api/v2/proxies/{id}/probe", mut(s.handleV2ProbeProxy))

	api.HandleFunc("GET /api/v2/country-exits", s.handleV2GetCountryExits)
	api.Handle("PUT /api/v2/country-exits", mut(s.handleV2PutCountryExits))
}

func (s *V2Server) notifyProxyStateChanged(ctx context.Context, reloadSingBox bool) error {
	var reloadErr error
	if s.cfg.Proxies != nil {
		if reloadSingBox {
			reloadErr = s.cfg.Proxies.Reload()
		}
		s.cfg.Proxies.NotifyConfigChanged()
	} else if s.rm != nil {
		s.rm.OnProxyConfigChanged(ctx)
	}
	s.BroadcastRefresh("proxy", "", "")
	return reloadErr
}

func (s *V2Server) handleV2ListProxies(w http.ResponseWriter, _ *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"},
		})
		return
	}
	list, err := s.store.ListProxies()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": map[string]any{"code": "storage_error", "message": "无法读取代理节点列表"},
		})
		return
	}
	items := make([]map[string]any, 0, len(list))
	for _, p := range list {
		items = append(items, sanitizeProxyForAPI(p))
	}
	st := proxy.Status{}
	if s.cfg.Proxies != nil {
		st = s.cfg.Proxies.Status()
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"status": st,
		"items":  items,
	})
}

func (s *V2Server) handleV2CreateProxy(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"},
		})
		return
	}
	var req struct {
		Name    string `json:"name"`
		URI     string `json:"uri"`
		Country string `json:"country"`
		Enabled *bool  `json:"enabled"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_body", "message": "代理请求格式无效"},
		})
		return
	}
	parsed, err := proxy.ParseShareURI(req.URI)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_uri", "message": sanitizeProxyError(err)},
		})
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = parsed.Name
	}
	country := strings.ToLower(strings.TrimSpace(req.Country))
	if country == "" {
		country = strings.ToLower(strings.TrimSpace(parsed.CountryHint))
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	created, err := s.store.CreateProxy(store.Proxy{
		Name:          name,
		Protocol:      parsed.Protocol,
		RawURI:        parsed.RawURI,
		ServerDisplay: parsed.ServerDisplay,
		OutboundJSON:  parsed.OutboundJSON,
		Country:       country,
		Enabled:       enabled,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "create_failed", "message": "保存代理节点失败"},
		})
		return
	}
	reloadErr := s.notifyProxyStateChanged(r.Context(), true)
	if latest, gErr := s.store.GetProxy(created.ID); gErr == nil {
		created = latest
	}
	resp := sanitizeProxyForAPI(created)
	if reloadErr != nil {
		resp["reload_warning"] = sanitizeProxyError(reloadErr)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, resp)
}

func (s *V2Server) handleV2ImportProxies(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"},
		})
		return
	}
	var req struct {
		Text string `json:"text"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_body", "message": "导入请求格式无效"},
		})
		return
	}
	lines := strings.Split(req.Text, "\n")
	createdIDs := make([]string, 0)
	errs := make([]string, 0)
	for idx, raw := range lines {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		parsed, err := proxy.ParseShareURI(raw)
		if err != nil {
			errs = append(errs, fmt.Sprintf("第 %d 行：%s", idx+1, sanitizeProxyError(err)))
			continue
		}
		created, err := s.store.CreateProxy(store.Proxy{
			Name:          parsed.Name,
			Protocol:      parsed.Protocol,
			RawURI:        parsed.RawURI,
			ServerDisplay: parsed.ServerDisplay,
			OutboundJSON:  parsed.OutboundJSON,
			Country:       strings.ToLower(strings.TrimSpace(parsed.CountryHint)),
			Enabled:       true,
		})
		if err != nil {
			errs = append(errs, fmt.Sprintf("第 %d 行：保存失败", idx+1))
			continue
		}
		createdIDs = append(createdIDs, created.ID)
	}
	var reloadErr error
	if len(createdIDs) > 0 {
		reloadErr = s.notifyProxyStateChanged(r.Context(), true)
	}
	items := make([]map[string]any, 0, len(createdIDs))
	for _, id := range createdIDs {
		if p, err := s.store.GetProxy(id); err == nil {
			items = append(items, sanitizeProxyForAPI(p))
		}
	}
	res := map[string]any{
		"imported": len(items),
		"items":    items,
		"errors":   errs,
	}
	if reloadErr != nil {
		res["reload_warning"] = sanitizeProxyError(reloadErr)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, res)
}

func (s *V2Server) handleV2UpdateProxy(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"},
		})
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	existing, err := s.store.GetProxy(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{
				"error": map[string]any{"code": "proxy_not_found", "message": "未找到对应代理节点"},
			})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": map[string]any{"code": "storage_error", "message": "读取代理节点失败"},
		})
		return
	}
	var req struct {
		Name    *string `json:"name"`
		URI     *string `json:"uri"`
		Country *string `json:"country"`
		Enabled *bool   `json:"enabled"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_body", "message": "更新请求格式无效"},
		})
		return
	}
	reloadSingBox := false
	if req.Name != nil {
		existing.Name = strings.TrimSpace(*req.Name)
	}
	if req.Country != nil {
		existing.Country = strings.ToLower(strings.TrimSpace(*req.Country))
	}
	if req.Enabled != nil {
		if existing.Enabled != *req.Enabled {
			reloadSingBox = true
		}
		existing.Enabled = *req.Enabled
	}
	if req.URI != nil && strings.TrimSpace(*req.URI) != "" {
		parsed, err := proxy.ParseShareURI(*req.URI)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": map[string]any{"code": "invalid_uri", "message": sanitizeProxyError(err)},
			})
			return
		}
		existing.Protocol = parsed.Protocol
		existing.RawURI = parsed.RawURI
		existing.ServerDisplay = parsed.ServerDisplay
		existing.OutboundJSON = parsed.OutboundJSON
		reloadSingBox = true
	}
	updated, err := s.store.UpdateProxy(existing)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "update_failed", "message": "更新代理节点失败"},
		})
		return
	}
	reloadErr := s.notifyProxyStateChanged(r.Context(), reloadSingBox)
	if latest, gErr := s.store.GetProxy(updated.ID); gErr == nil {
		updated = latest
	}
	resp := sanitizeProxyForAPI(updated)
	if reloadErr != nil {
		resp["reload_warning"] = sanitizeProxyError(reloadErr)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, resp)
}

func (s *V2Server) handleV2DeleteProxy(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"},
		})
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.DeleteProxy(id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{
				"error": map[string]any{"code": "proxy_not_found", "message": "未找到对应代理节点"},
			})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": map[string]any{"code": "storage_error", "message": "删除代理节点失败"},
		})
		return
	}
	_ = s.notifyProxyStateChanged(r.Context(), true)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *V2Server) handleV2ProbeProxy(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"},
		})
		return
	}
	if s.cfg.SimMode || s.cfg.Proxies == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "probe_unavailable", "message": "模拟环境不支持真实代理探活"},
		})
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if _, err := s.store.GetProxy(id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{
				"error": map[string]any{"code": "proxy_not_found", "message": "未找到对应代理节点"},
			})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": map[string]any{"code": "storage_error", "message": "读取代理节点失败"},
		})
		return
	}
	res, err := s.cfg.Proxies.ProbeProxy(r.Context(), id)
	if err != nil {
		res.Error = sanitizeProxyError(err)
	}
	s.BroadcastRefresh("proxy", "", "")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, res)
}

func (s *V2Server) handleV2GetCountryExits(w http.ResponseWriter, _ *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"},
		})
		return
	}
	exits, err := s.store.ListCountryExits()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": map[string]any{"code": "storage_error", "message": "读取国家出口映射失败"},
		})
		return
	}
	m := make(map[string]string, len(exits))
	for _, ce := range exits {
		m[ce.CountryCode] = ce.ProxyID
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"exits": m})
}

func (s *V2Server) handleV2PutCountryExits(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{"code": "storage_unavailable", "message": "存储未就绪"},
		})
		return
	}
	var req struct {
		Exits map[string]string `json:"exits"`
	}
	if err := readJSON(r, &req); err != nil || req.Exits == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_body", "message": "国家出口映射格式无效"},
		})
		return
	}
	cleaned := make(map[string]string, len(req.Exits))
	for rawCode, rawID := range req.Exits {
		code := strings.ToLower(strings.TrimSpace(rawCode))
		pid := strings.TrimSpace(rawID)
		if pid == "" {
			continue
		}
		if code == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": map[string]any{"code": "invalid_country", "message": "国家代码不能为空"},
			})
			return
		}
		if _, err := s.store.GetProxy(pid); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusBadRequest, map[string]any{
					"error": map[string]any{"code": "invalid_proxy_id", "message": fmt.Sprintf("国家 %s 指向的代理节点不存在", code)},
				})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"error": map[string]any{"code": "storage_error", "message": "校验代理节点失败"},
			})
			return
		}
		cleaned[code] = pid
	}
	if err := s.store.SetCountryExits(cleaned); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "save_failed", "message": "保存国家出口映射失败"},
		})
		return
	}
	_ = s.notifyProxyStateChanged(r.Context(), false)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "exits": cleaned})
}
