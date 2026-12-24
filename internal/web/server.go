package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/esim"
	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/pcsc"
	"github.com/sfdio/vowifi-gw/internal/proxy"
	"github.com/sfdio/vowifi-gw/internal/sipbridge"
	"github.com/sfdio/vowifi-gw/internal/store"
)

//go:embed static/*
var staticFS embed.FS

type Config struct {
	ListenAddr      string
	Version         string
	AdminPassword   string
	SIPPort         int
	SIPAdvertise    string
	SIPAdvertiseEnv string
	RTPStart        int
	RTPEnd          int
}

type Server struct {
	cfg     Config
	store   *store.Store
	pcsc    *pcsc.Service
	proxies *proxy.Manager
	gw      *gateway.Manager
	sip     *sipbridge.Server
	esim    *esim.Manager
	logger  *slog.Logger
	httpSrv *http.Server

	mu         sync.RWMutex
	settingsMu sync.RWMutex
	sessions   map[string]time.Time
}

func NewServer(
	cfg Config,
	st *store.Store,
	pcscSvc *pcsc.Service,
	pxMgr *proxy.Manager,
	gwMgr *gateway.Manager,
	sipSrv *sipbridge.Server,
	esimMgr *esim.Manager,
	logger *slog.Logger,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8090"
	}
	if cfg.Version == "" {
		cfg.Version = "0.1.0"
	}
	s := &Server{
		cfg:      cfg,
		store:    st,
		pcsc:     pcscSvc,
		proxies:  pxMgr,
		gw:       gwMgr,
		sip:      sipSrv,
		esim:     esimMgr,
		logger:   logger,
		sessions: make(map[string]time.Time),
	}
	s.httpSrv = &http.Server{
		Addr:    cfg.ListenAddr,
		Handler: s.Handler(),
	}
	return s
}

func (s *Server) Start() error {
	go func() {
		s.logger.Info("Web UI listening", "addr", s.cfg.ListenAddr)
		if err := s.httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("Web server error", "error", err)
		}
	}()
	return nil
}

func (s *Server) Close(ctx context.Context) error {
	return s.httpSrv.Shutdown(ctx)
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// Public endpoints
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)

	// Protected API endpoints
	api := http.NewServeMux()
	api.HandleFunc("GET /api/readers", s.handleListReaders)
	api.HandleFunc("POST /api/readers/probe", s.handleProbeReader)

	api.HandleFunc("GET /api/lines", s.handleListLines)
	api.HandleFunc("POST /api/lines", s.handleCreateLine)
	api.HandleFunc("PUT /api/lines/{id}", s.handleUpdateLine)
	api.HandleFunc("DELETE /api/lines/{id}", s.handleDeleteLine)
	api.HandleFunc("GET /api/lines/{id}/sip-secret", s.handleGetLineSIPSecret)
	api.HandleFunc("POST /api/lines/{id}/start", s.handleStartLine)
	api.HandleFunc("POST /api/lines/{id}/stop", s.handleStopLine)
	api.HandleFunc("POST /api/lines/{id}/reconnect", s.handleReconnectLine)
	api.HandleFunc("POST /api/lines/{id}/sms", s.handleSendSMS)
	api.HandleFunc("POST /api/lines/{id}/dial", s.handleDial)
	api.HandleFunc("POST /api/lines/{id}/hangup", s.handleHangup)

	api.HandleFunc("GET /api/proxies", s.handleListProxies)
	api.HandleFunc("POST /api/proxies", s.handleCreateProxy)
	api.HandleFunc("POST /api/proxies/import", s.handleImportProxies)
	api.HandleFunc("PUT /api/proxies/{id}", s.handleUpdateProxy)
	api.HandleFunc("DELETE /api/proxies/{id}", s.handleDeleteProxy)
	api.HandleFunc("POST /api/proxies/{id}/probe", s.handleProbeProxy)

	api.HandleFunc("GET /api/country-exits", s.handleGetCountryExits)
	api.HandleFunc("PUT /api/country-exits", s.handlePutCountryExits)

	api.HandleFunc("GET /api/messages", s.handleListMessages)
	api.HandleFunc("POST /api/messages/mark-read", s.handleMarkMessagesRead)

	api.HandleFunc("GET /api/calls", s.handleListCalls)
	api.HandleFunc("GET /api/sip/status", s.handleSIPStatus)
	api.HandleFunc("GET /api/logs", s.handleLogs)
	api.HandleFunc("GET /api/events", s.handleEvents)
	api.HandleFunc("GET /api/settings", s.handleGetSettings)
	api.HandleFunc("PUT /api/settings", s.handlePutSettings)

	s.registerESIMRoutes(api)

	mux.Handle("/api/", s.requireAuth(api))

	sub, _ := fs.Sub(staticFS, "static")
	mux.Handle("/", http.FileServer(http.FS(sub)))
	return mux
}

func (s *Server) authRequired() bool {
	return s.cfg.AdminPassword != ""
}

func (s *Server) isAuthed(r *http.Request) bool {
	if !s.authRequired() {
		return true
	}
	c, err := r.Cookie("vgw_session")
	if err != nil || c.Value == "" {
		return false
	}
	s.mu.RLock()
	exp, ok := s.sessions[c.Value]
	s.mu.RUnlock()
	return ok && time.Now().UTC().Before(exp)
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthed(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, dst any) error {
	defer func() { _ = r.Body.Close() }()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	return dec.Decode(dst)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	ps := s.proxies.Status()
	lines, _ := s.store.ListLines()
	proxies, _ := s.store.ListProxies()
	unread, _ := s.store.CountUnreadMessages()
	regCount := 0
	if s.sip != nil {
		regCount = len(s.sip.Registrations())
	}
	lpacAvail := false
	lpacVer := ""
	if s.esim != nil {
		es := s.esim.Status()
		lpacAvail = es.Available
		lpacVer = es.Version
	}
	effAdv, advSrc := s.effectiveSIPAdvertise()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                      true,
		"version":                 s.cfg.Version,
		"amr_nb":                  mobilecore.AMRNBAvailable(),
		"amr_wb":                  mobilecore.AMRWBAvailable(),
		"pcsc_available":          s.pcsc != nil && s.pcsc.Available(),
		"lpac_available":          lpacAvail,
		"lpac_version":            lpacVer,
		"sing_box_available":      ps.Available,
		"sing_box_version":        ps.Version,
		"sing_box_running":        ps.Running,
		"sing_box_active":         ps.ActiveCount,
		"sip_port":                s.cfg.SIPPort,
		"sip_advertise_ip":        effAdv,
		"sip_advertise_effective": effAdv,
		"sip_advertise_source":    advSrc,
		"rtp_start":               s.cfg.RTPStart,
		"rtp_end":                 s.cfg.RTPEnd,
		"lines_count":             len(lines),
		"proxies_count":           len(proxies),
		"unread_sms":              unread,
		"sip_registrations":       regCount,
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"required":      s.authRequired(),
		"authenticated": s.isAuthed(r),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.authRequired() {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid body"})
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.Password), []byte(s.cfg.AdminPassword)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid password"})
		return
	}
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	tok := hex.EncodeToString(b)
	s.mu.Lock()
	s.sessions[tok] = time.Now().UTC().Add(7 * 24 * time.Hour)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     "vgw_session",
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   7 * 24 * 3600,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("vgw_session"); err == nil && c.Value != "" {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "vgw_session", Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListReaders(w http.ResponseWriter, r *http.Request) {
	if s.pcsc == nil {
		writeJSON(w, http.StatusOK, []pcsc.ReaderInfo{})
		return
	}
	readers, err := s.pcsc.ListReaders(r.Context())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"readers": []pcsc.ReaderInfo{}, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"readers": readers})
}

func (s *Server) handleProbeReader(w http.ResponseWriter, r *http.Request) {
	var req struct {
		USBPath string `json:"usb_path"`
		Name    string `json:"name"`
		Index   *int   `json:"index"`
		PIN     string `json:"pin"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	info, err := s.pcsc.ProbeReader(r.Context(), pcsc.Selector{USBPath: req.USBPath, Name: req.Name, Index: req.Index}, req.PIN)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "reader": info})
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func sanitizeLineForAPI(l store.Line) store.Line {
	l.HasPIN = l.PIN != ""
	l.HasSIPPassword = l.SIPPassword != ""
	l.PIN = ""
	l.SIPPassword = ""
	return l
}

func (s *Server) handleGetLineSIPSecret(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	line, err := s.store.GetLine(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"line_id":      line.ID,
		"sip_username": line.SIPUsername,
		"sip_password": line.SIPPassword,
	})
}

func sanitizeUserAgent(raw string) string {
	cleaned := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return -1
		}
		return r
	}, raw)
	cleaned = strings.TrimSpace(cleaned)
	runes := []rune(cleaned)
	if len(runes) > 128 {
		cleaned = strings.TrimSpace(string(runes[:128]))
	}
	return cleaned
}

func validateIMEI(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) != 15 {
		return "", errors.New("IMEI must be exactly 15 ASCII digits")
	}
	sum := 0
	for i := 0; i < 15; i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return "", errors.New("IMEI must be exactly 15 ASCII digits")
		}
		d := int(c - '0')
		if i%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	if sum%10 != 0 {
		return "", errors.New("IMEI failed Luhn checksum verification")
	}
	return s, nil
}

func (s *Server) handleListLines(w http.ResponseWriter, _ *http.Request) {
	lines, err := s.store.ListLines()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	statuses := make(map[string]gateway.LineStatus)
	if s.gw != nil {
		for _, st := range s.gw.LineStatuses() {
			statuses[st.LineID] = st
		}
	}
	out := make([]map[string]any, 0, len(lines))
	for _, l := range lines {
		out = append(out, map[string]any{
			"line":   sanitizeLineForAPI(l),
			"status": statuses[l.ID],
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) handleCreateLine(w http.ResponseWriter, r *http.Request) {
	var req store.Line
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	imei, err := validateIMEI(req.IMEI)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	req.IMEI = imei
	req.UserAgent = sanitizeUserAgent(req.UserAgent)
	created, err := s.store.CreateLine(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if created.Enabled && s.gw != nil {
		go func(id string) { _ = s.gw.StartLine(context.Background(), id) }(created.ID)
	}
	writeJSON(w, http.StatusCreated, sanitizeLineForAPI(created))
}

func (s *Server) handleUpdateLine(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	existing, err := s.store.GetLine(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	prev := existing
	var req struct {
		Name                 *string `json:"name"`
		Enabled              *bool   `json:"enabled"`
		ReaderPort           *string `json:"reader_port"`
		ReaderName           *string `json:"reader_name"`
		ICCID                *string `json:"iccid"`
		IMSI                 *string `json:"imsi"`
		MCC                  *string `json:"mcc"`
		MNC                  *string `json:"mnc"`
		MSISDN               *string `json:"msisdn"`
		SMSC                 *string `json:"smsc"`
		IMEI                 *string `json:"imei"`
		UserAgent            *string `json:"user_agent"`
		EPDGSkipCertVerify   *bool   `json:"epdg_skip_cert_verify"`
		PIN                  *string `json:"pin"`
		EPDGOverride         *string `json:"epdg_override"`
		APNOverride          *string `json:"apn_override"`
		CarrierOverridesYAML *string `json:"carrier_overrides_yaml"`
		ProxyMode            *string `json:"proxy_mode"`
		ProxyID              *string `json:"proxy_id"`
		SIPUsername          *string `json:"sip_username"`
		SIPPassword          *string `json:"sip_password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if req.Name != nil {
		existing.Name = *req.Name
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	if req.ReaderPort != nil {
		existing.ReaderPort = *req.ReaderPort
	}
	if req.ReaderName != nil {
		existing.ReaderName = *req.ReaderName
	}
	if req.ICCID != nil {
		existing.ICCID = *req.ICCID
	}
	if req.IMSI != nil {
		existing.IMSI = *req.IMSI
	}
	if req.MCC != nil {
		existing.MCC = *req.MCC
	}
	if req.MNC != nil {
		existing.MNC = *req.MNC
	}
	if req.MSISDN != nil {
		existing.MSISDN = *req.MSISDN
	}
	if req.SMSC != nil {
		existing.SMSC = *req.SMSC
	}
	if req.IMEI != nil {
		imei, err := validateIMEI(*req.IMEI)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		existing.IMEI = imei
	}
	if req.UserAgent != nil {
		existing.UserAgent = sanitizeUserAgent(*req.UserAgent)
	}
	if req.EPDGSkipCertVerify != nil {
		existing.EPDGSkipCertVerify = *req.EPDGSkipCertVerify
	}
	if req.PIN != nil {
		existing.PIN = *req.PIN
	}
	if req.EPDGOverride != nil {
		existing.EPDGOverride = *req.EPDGOverride
	}
	if req.APNOverride != nil {
		existing.APNOverride = *req.APNOverride
	}
	if req.CarrierOverridesYAML != nil {
		existing.CarrierOverridesYAML = *req.CarrierOverridesYAML
	}
	if req.ProxyMode != nil {
		existing.ProxyMode = *req.ProxyMode
	}
	if req.ProxyID != nil {
		existing.ProxyID = *req.ProxyID
	}
	if req.SIPUsername != nil {
		existing.SIPUsername = *req.SIPUsername
	}
	if req.SIPPassword != nil {
		existing.SIPPassword = *req.SIPPassword
	}
	updated, err := s.store.UpdateLine(existing)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	connChanged := prev.ReaderPort != updated.ReaderPort ||
		prev.ReaderName != updated.ReaderName ||
		prev.MCC != updated.MCC ||
		prev.MNC != updated.MNC ||
		prev.IMEI != updated.IMEI ||
		prev.UserAgent != updated.UserAgent ||
		prev.EPDGSkipCertVerify != updated.EPDGSkipCertVerify ||
		prev.PIN != updated.PIN ||
		prev.EPDGOverride != updated.EPDGOverride ||
		prev.APNOverride != updated.APNOverride ||
		prev.CarrierOverridesYAML != updated.CarrierOverridesYAML ||
		prev.ProxyMode != updated.ProxyMode ||
		prev.ProxyID != updated.ProxyID
	if connChanged && s.gw != nil && s.gw.IsLineRunning(updated.ID) {
		go func(lineID string) {
			_ = s.gw.ReconnectLine(context.Background(), lineID)
		}(updated.ID)
	}
	writeJSON(w, http.StatusOK, sanitizeLineForAPI(updated))
}

func (s *Server) handleDeleteLine(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.gw != nil {
		_ = s.gw.StopLine(id)
	}
	if err := s.store.DeleteLine(id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleStartLine(w http.ResponseWriter, r *http.Request) {
	if err := s.gw.StartLine(r.Context(), r.PathValue("id")); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleStopLine(w http.ResponseWriter, r *http.Request) {
	if err := s.gw.DisableLine(r.PathValue("id")); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleReconnectLine(w http.ResponseWriter, r *http.Request) {
	if err := s.gw.ReconnectLine(r.Context(), r.PathValue("id")); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSendSMS(w http.ResponseWriter, r *http.Request) {
	var req struct {
		To   string `json:"to"`
		Text string `json:"text"`
	}
	if err := readJSON(r, &req); err != nil || strings.TrimSpace(req.To) == "" || req.Text == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "recipient and text are required"})
		return
	}
	msg, err := s.gw.SendSMS(r.Context(), r.PathValue("id"), req.To, req.Text)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "message": msg})
		return
	}
	writeJSON(w, http.StatusOK, msg)
}

func (s *Server) handleDial(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Peer string `json:"peer"`
	}
	if err := readJSON(r, &req); err != nil || strings.TrimSpace(req.Peer) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "peer is required"})
		return
	}
	if err := s.gw.ManualDial(r.Context(), r.PathValue("id"), req.Peer); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleHangup(w http.ResponseWriter, r *http.Request) {
	if err := s.gw.Hangup(r.Context(), r.PathValue("id")); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func sanitizeProxyForAPI(p store.Proxy) map[string]any {
	return map[string]any{
		"id":              p.ID,
		"name":            p.Name,
		"protocol":        p.Protocol,
		"redacted_uri":    proxy.RedactURI(p.RawURI),
		"server_display":  p.ServerDisplay,
		"country":         p.Country,
		"local_port":      p.LocalPort,
		"enabled":         p.Enabled,
		"last_latency_ms": p.LastLatencyMs,
		"last_exit_ip":    p.LastExitIP,
		"last_error":      p.LastError,
		"last_checked_at": p.LastCheckedAt,
		"created_at":      p.CreatedAt,
		"updated_at":      p.UpdatedAt,
	}
}

func (s *Server) handleListProxies(w http.ResponseWriter, _ *http.Request) {
	list, err := s.store.ListProxies()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	items := make([]map[string]any, 0, len(list))
	for _, p := range list {
		items = append(items, sanitizeProxyForAPI(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": s.proxies.Status(),
		"items":  items,
	})
}

func (s *Server) handleCreateProxy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string `json:"name"`
		URI     string `json:"uri"`
		Country string `json:"country"`
		Enabled *bool  `json:"enabled"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	parsed, err := proxy.ParseShareURI(req.URI)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = parsed.Name
	}
	country := strings.TrimSpace(req.Country)
	if country == "" {
		country = parsed.CountryHint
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
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	reloadErr := s.proxies.Reload()
	if s.gw != nil {
		s.gw.ReconnectLinesWithChangedProxy(r.Context())
	}
	created, _ = s.store.GetProxy(created.ID)
	resp := sanitizeProxyForAPI(created)
	if reloadErr != nil {
		resp["reload_warning"] = reloadErr.Error()
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleImportProxies(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	lines := strings.Split(req.Text, "\n")
	imported := make([]map[string]any, 0)
	var errs []string
	for idx, raw := range lines {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		parsed, err := proxy.ParseShareURI(raw)
		if err != nil {
			errs = append(errs, fmt.Sprintf("line %d: %v", idx+1, err))
			continue
		}
		created, err := s.store.CreateProxy(store.Proxy{
			Name:          parsed.Name,
			Protocol:      parsed.Protocol,
			RawURI:        parsed.RawURI,
			ServerDisplay: parsed.ServerDisplay,
			OutboundJSON:  parsed.OutboundJSON,
			Country:       parsed.CountryHint,
			Enabled:       true,
		})
		if err != nil {
			errs = append(errs, fmt.Sprintf("line %d: %v", idx+1, err))
			continue
		}
		imported = append(imported, sanitizeProxyForAPI(created))
	}
	reloadErr := s.proxies.Reload()
	if s.gw != nil {
		s.gw.ReconnectLinesWithChangedProxy(r.Context())
	}
	res := map[string]any{
		"imported": len(imported),
		"items":    imported,
		"errors":   errs,
	}
	if reloadErr != nil {
		res["reload_warning"] = reloadErr.Error()
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleUpdateProxy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	existing, err := s.store.GetProxy(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	var req struct {
		Name    *string `json:"name"`
		URI     *string `json:"uri"`
		Country *string `json:"country"`
		Enabled *bool   `json:"enabled"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if req.Name != nil {
		existing.Name = *req.Name
	}
	if req.Country != nil {
		existing.Country = *req.Country
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	if req.URI != nil && strings.TrimSpace(*req.URI) != "" {
		parsed, err := proxy.ParseShareURI(*req.URI)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		existing.Protocol = parsed.Protocol
		existing.RawURI = parsed.RawURI
		existing.ServerDisplay = parsed.ServerDisplay
		existing.OutboundJSON = parsed.OutboundJSON
	}
	updated, err := s.store.UpdateProxy(existing)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	reloadErr := s.proxies.Reload()
	if s.gw != nil {
		s.gw.ReconnectLinesWithChangedProxy(r.Context())
	}
	updated, _ = s.store.GetProxy(updated.ID)
	resp := sanitizeProxyForAPI(updated)
	if reloadErr != nil {
		resp["reload_warning"] = reloadErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDeleteProxy(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteProxy(r.PathValue("id")); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	_ = s.proxies.Reload()
	if s.gw != nil {
		s.gw.ReconnectLinesWithChangedProxy(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleProbeProxy(w http.ResponseWriter, r *http.Request) {
	res, err := s.proxies.ProbeProxy(r.Context(), r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusOK, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGetCountryExits(w http.ResponseWriter, _ *http.Request) {
	exits, err := s.store.ListCountryExits()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	m := make(map[string]string, len(exits))
	for _, ce := range exits {
		m[ce.CountryCode] = ce.ProxyID
	}
	writeJSON(w, http.StatusOK, map[string]any{"exits": m})
}

func (s *Server) handlePutCountryExits(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Exits map[string]string `json:"exits"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err := s.store.SetCountryExits(req.Exits); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	reconnected := []string{}
	if s.gw != nil {
		if changed := s.gw.ReconnectLinesWithChangedProxy(r.Context()); len(changed) > 0 {
			reconnected = changed
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reconnected_lines": reconnected})
}

func (s *Server) handleListMessages(w http.ResponseWriter, r *http.Request) {
	lineID := r.URL.Query().Get("line_id")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	msgs, err := s.store.ListMessages(lineID, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": msgs})
}

func (s *Server) handleMarkMessagesRead(w http.ResponseWriter, r *http.Request) {
	var req struct {
		LineID string `json:"line_id"`
	}
	_ = readJSON(r, &req)
	if err := s.store.MarkMessagesRead(req.LineID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListCalls(w http.ResponseWriter, r *http.Request) {
	lineID := r.URL.Query().Get("line_id")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	calls, err := s.store.ListCalls(lineID, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": calls})
}

func (s *Server) effectiveSIPAdvertiseLocked() (effective, source string) {
	if envIP := strings.TrimSpace(s.cfg.SIPAdvertiseEnv); envIP != "" {
		return envIP, "env"
	}
	if s.sip != nil {
		if live := strings.TrimSpace(s.sip.AdvertiseIP()); live != "" {
			return live, "db"
		}
		return "", "auto"
	}
	if all, err := s.store.AllSettings(); err == nil {
		if v, exists := all["sip_advertise_ip"]; exists {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return trimmed, "db"
			}
			return "", "auto"
		}
	}
	if cfgIP := strings.TrimSpace(s.cfg.SIPAdvertise); cfgIP != "" {
		return cfgIP, "db"
	}
	return "", "auto"
}

func (s *Server) effectiveSIPAdvertise() (effective, source string) {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return s.effectiveSIPAdvertiseLocked()
}

func (s *Server) handleSIPStatus(w http.ResponseWriter, _ *http.Request) {
	lines, _ := s.store.ListLines()
	exts := make([]map[string]any, 0, len(lines))
	for _, l := range lines {
		exts = append(exts, map[string]any{
			"line_id":          l.ID,
			"name":             l.Name,
			"msisdn":           l.MSISDN,
			"sip_username":     l.SIPUsername,
			"has_sip_password": l.SIPPassword != "",
		})
	}
	regs := []sipbridge.Registration{}
	if s.sip != nil {
		regs = s.sip.Registrations()
	}
	effAdv, advSrc := s.effectiveSIPAdvertise()
	writeJSON(w, http.StatusOK, map[string]any{
		"port":                    s.cfg.SIPPort,
		"advertise_ip":            effAdv,
		"sip_advertise_effective": effAdv,
		"sip_advertise_source":    advSrc,
		"rtp_range":               fmt.Sprintf("%d-%d", s.cfg.RTPStart, s.cfg.RTPEnd),
		"extensions":              exts,
		"registrations":           regs,
	})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 150
	}
	items := []gateway.LogEntry{}
	if s.gw != nil {
		items = s.gw.Logs(limit)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	ch, unsub := s.gw.Subscribe()
	defer unsub()
	_, _ = fmt.Fprintf(w, ": connected\n\n")
	flusher.Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-ch:
			if !open {
				return
			}
			b, _ := json.Marshal(ev)
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, string(b))
			flusher.Flush()
		}
	}
}

func (s *Server) handleGetSettings(w http.ResponseWriter, _ *http.Request) {
	s.settingsMu.RLock()
	all, err := s.store.AllSettings()
	effAdv, advSrc := s.effectiveSIPAdvertiseLocked()
	s.settingsMu.RUnlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if all["sip_advertise_ip"] == "" && effAdv != "" {
		all["sip_advertise_ip"] = effAdv
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"settings":                all,
		"sip_advertise_effective": effAdv,
		"sip_advertise_source":    advSrc,
	})
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Settings map[string]string `json:"settings"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	// Serialize DB persistence + live SIP update + effective value read so
	// concurrent PUT requests can never leave DB and runtime out of sync.
	s.settingsMu.Lock()
	for k, v := range req.Settings {
		k = strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		if k != "" {
			if err := s.store.SetSetting(k, val); err != nil {
				s.settingsMu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
		}
		if k == "sip_advertise_ip" && strings.TrimSpace(s.cfg.SIPAdvertiseEnv) == "" {
			if s.sip != nil {
				s.sip.SetAdvertiseIP(val)
			}
		}
	}
	effAdv, advSrc := s.effectiveSIPAdvertiseLocked()
	s.settingsMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                      true,
		"sip_advertise_effective": effAdv,
		"sip_advertise_source":    advSrc,
	})
}
