package web

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/sfdio/vowifi-gw/internal/esim"
)

const maxQRImageBytes = 4 << 20 // 4 MiB

func (s *Server) registerESIMRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/esim/status", s.handleESIMStatus)
	api.HandleFunc("GET /api/esim/overview", s.handleESIMOverview)
	api.HandleFunc("POST /api/esim/decode-qr", s.handleESIMDecodeQR)
	api.HandleFunc("POST /api/esim/download", s.handleESIMDownload)
	api.HandleFunc("POST /api/esim/discovery", s.handleESIMDiscovery)
	api.HandleFunc("POST /api/esim/profiles/enable", s.handleESIMEnable)
	api.HandleFunc("POST /api/esim/profiles/disable", s.handleESIMDisable)
	api.HandleFunc("POST /api/esim/profiles/nickname", s.handleESIMNickname)
	api.HandleFunc("POST /api/esim/profiles/delete", s.handleESIMDelete)
	api.HandleFunc("POST /api/esim/notifications/process", s.handleESIMProcessNotifications)
	api.HandleFunc("POST /api/esim/notifications/remove", s.handleESIMRemoveNotifications)
}

func (s *Server) requireESIM(w http.ResponseWriter) bool {
	if s.esim == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "eSIM manager is not configured"})
		return false
	}
	return true
}

func (s *Server) handleESIMStatus(w http.ResponseWriter, _ *http.Request) {
	if !s.requireESIM(w) {
		return
	}
	writeJSON(w, http.StatusOK, s.esim.Status())
}

func (s *Server) handleESIMOverview(w http.ResponseWriter, r *http.Request) {
	if !s.requireESIM(w) {
		return
	}
	target := esim.Target{
		ReaderPort: strings.TrimSpace(r.URL.Query().Get("port")),
		ReaderName: strings.TrimSpace(r.URL.Query().Get("name")),
		ISDRAID:    strings.TrimSpace(r.URL.Query().Get("isdr_aid")),
	}
	ov, err := s.esim.Overview(r.Context(), target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

func (s *Server) handleESIMDecodeQR(w http.ResponseWriter, r *http.Request) {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	var imgBytes []byte
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(maxQRImageBytes + (64 << 10)); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid multipart upload: " + err.Error()})
			return
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing form file field 'file'"})
			return
		}
		defer func() { _ = file.Close() }()
		imgBytes, err = io.ReadAll(io.LimitReader(file, maxQRImageBytes+1))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	} else {
		var req struct {
			ImageBase64 string `json:"image_base64"`
		}
		defer func() { _ = r.Body.Close() }()
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, int64(maxQRImageBytes*2)))
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body: " + err.Error()})
			return
		}
		raw := strings.TrimSpace(req.ImageBase64)
		if idx := strings.Index(raw, ","); strings.HasPrefix(raw, "data:") && idx >= 0 {
			raw = raw[idx+1:]
		}
		raw = strings.ReplaceAll(raw, "\n", "")
		raw = strings.ReplaceAll(raw, "\r", "")
		decoded, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid base64 image: " + err.Error()})
			return
		}
		imgBytes = decoded
	}
	if len(imgBytes) == 0 || len(imgBytes) > maxQRImageBytes {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "QR image must be between 1 byte and 4 MiB"})
		return
	}
	ac, err := esim.DecodeQRImage(imgBytes)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, ac)
}

func (s *Server) handleESIMDownload(w http.ResponseWriter, r *http.Request) {
	if !s.requireESIM(w) {
		return
	}
	var req esim.DownloadRequest
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	res, err := s.esim.Download(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "result": res})
		return
	}
	s.logger.Info("eSIM profile downloaded", "reader_port", req.ReaderPort, "proxy_id", req.ProxyID)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleESIMDiscovery(w http.ResponseWriter, r *http.Request) {
	if !s.requireESIM(w) {
		return
	}
	var req struct {
		esim.Target
		SMDS    string `json:"smds"`
		IMEI    string `json:"imei"`
		ProxyID string `json:"proxy_id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	res, err := s.esim.Discover(r.Context(), req.Target, req.SMDS, req.IMEI, req.ProxyID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleESIMEnable(w http.ResponseWriter, r *http.Request) {
	if !s.requireESIM(w) {
		return
	}
	var req struct {
		esim.Target
		ID      string `json:"id"`
		Refresh *bool  `json:"refresh"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	refresh := true
	if req.Refresh != nil {
		refresh = *req.Refresh
	}
	res, err := s.esim.EnableProfile(r.Context(), req.Target, req.ID, refresh)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "result": res})
		return
	}
	s.logger.Info("eSIM profile enabled", "reader_port", req.ReaderPort, "id", req.ID)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleESIMDisable(w http.ResponseWriter, r *http.Request) {
	if !s.requireESIM(w) {
		return
	}
	var req struct {
		esim.Target
		ID      string `json:"id"`
		Refresh *bool  `json:"refresh"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	refresh := true
	if req.Refresh != nil {
		refresh = *req.Refresh
	}
	res, err := s.esim.DisableProfile(r.Context(), req.Target, req.ID, refresh)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "result": res})
		return
	}
	s.logger.Info("eSIM profile disabled", "reader_port", req.ReaderPort, "id", req.ID)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleESIMNickname(w http.ResponseWriter, r *http.Request) {
	if !s.requireESIM(w) {
		return
	}
	var req struct {
		esim.Target
		ICCID    string `json:"iccid"`
		Nickname string `json:"nickname"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	res, err := s.esim.SetNickname(r.Context(), req.Target, req.ICCID, req.Nickname)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleESIMDelete(w http.ResponseWriter, r *http.Request) {
	if !s.requireESIM(w) {
		return
	}
	var req struct {
		esim.Target
		ID                      string `json:"id"`
		ProxyID                 string `json:"proxy_id"`
		AutoProcessNotification bool   `json:"auto_process_notification"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	res, err := s.esim.DeleteProfile(r.Context(), req.Target, req.ID, req.ProxyID, req.AutoProcessNotification)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "result": res})
		return
	}
	s.logger.Info("eSIM profile deleted", "reader_port", req.ReaderPort, "id", req.ID)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleESIMProcessNotifications(w http.ResponseWriter, r *http.Request) {
	if !s.requireESIM(w) {
		return
	}
	var req struct {
		esim.Target
		Seq     *uint64 `json:"seq"`
		All     bool    `json:"all"`
		Remove  bool    `json:"remove"`
		ProxyID string  `json:"proxy_id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	res, err := s.esim.ProcessNotifications(r.Context(), req.Target, req.Seq, req.All, req.Remove, req.ProxyID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleESIMRemoveNotifications(w http.ResponseWriter, r *http.Request) {
	if !s.requireESIM(w) {
		return
	}
	var req struct {
		esim.Target
		Seq *uint64 `json:"seq"`
		All bool    `json:"all"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	res, err := s.esim.RemoveNotifications(r.Context(), req.Target, req.Seq, req.All)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}
