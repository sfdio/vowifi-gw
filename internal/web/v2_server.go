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
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/proxy"
	"github.com/sfdio/vowifi-gw/internal/simdev"
	"github.com/sfdio/vowifi-gw/internal/store"
	"github.com/sfdio/vowifi-gw/internal/v2runtime"
)

//go:embed static_v2/*
var staticV2FS embed.FS

// V2Config configures the Stage 3A read-only V2 web server.
type V2Config struct {
	ListenAddr         string
	Version            string
	AdminPassword      string
	AllowInsecureLocal bool
	SimMode            bool
	Sim                *simdev.Harness
	Observer           *v2runtime.Observer
	SIPSMS             *v2runtime.SIPSMSEngine
	Proxies            *proxy.Manager
}

// ValidateV2AuthConfig enforces V2 authentication safety: empty password is
// rejected unless allowInsecureLocal is explicitly enabled AND listenAddr is
// strictly bound to a loopback host (never empty host, 0.0.0.0, or [::]).
func ValidateV2AuthConfig(listenAddr, adminPassword string, allowInsecureLocal bool) error {
	if strings.TrimSpace(adminPassword) != "" {
		return nil
	}
	if !allowInsecureLocal {
		return errors.New("v2 web: VOWIFI_ADMIN_PASSWORD is required (for local-only simulation, set VOWIFI_V2_ALLOW_INSECURE_LOCAL=true and bind to loopback)")
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return fmt.Errorf("v2 web: invalid listen address %q for insecure local mode: %w", listenAddr, err)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("v2 web: insecure local mode requires an explicit loopback host (127.0.0.1, ::1, or localhost)")
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("v2 web: insecure local mode refused on non-loopback host %q", host)
	}
	return nil
}

// V2Server serves only the V2 read-only API, authentication, SSE refresh hints,
// and the embedded V2 UI. No V1 line or port-based eSIM endpoints are mounted.
type V2Server struct {
	cfg     V2Config
	store   *store.V2Store
	rm      *gateway.ReaderManager
	logger  *slog.Logger
	httpSrv *http.Server

	mu         sync.RWMutex
	sessions   map[string]time.Time
	statusSubs map[chan v2RefreshHint]struct{}
	hintSeq    atomic.Uint64
	closeCh    chan struct{}
	closeOnce  sync.Once

	beforeDeleteOfflineCardHook func(ctx context.Context, iccid string)
}

func NewV2Server(cfg V2Config, st *store.V2Store, rm *gateway.ReaderManager, logger *slog.Logger) (*V2Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = "127.0.0.1:8090"
	}
	if strings.TrimSpace(cfg.Version) == "" {
		cfg.Version = "0.2.0-stage3a"
	}
	if err := ValidateV2AuthConfig(cfg.ListenAddr, cfg.AdminPassword, cfg.SimMode && cfg.AllowInsecureLocal); err != nil {
		return nil, err
	}
	s := &V2Server{
		cfg:        cfg,
		store:      st,
		rm:         rm,
		logger:     logger,
		sessions:   make(map[string]time.Time),
		statusSubs: make(map[chan v2RefreshHint]struct{}),
		closeCh:    make(chan struct{}),
	}
	s.httpSrv = &http.Server{
		Addr:    cfg.ListenAddr,
		Handler: s.Handler(),
	}
	return s, nil
}

func (s *V2Server) Start() error {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	return s.StartOnListener(ln)
}

func (s *V2Server) StartOnListener(ln net.Listener) error {
	go func() {
		s.logger.Info("V2 Web UI listening", "addr", ln.Addr().String(), "sim_mode", s.cfg.SimMode)
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("V2 web server error", "error", err)
		}
	}()
	return nil
}

// BroadcastRefresh sends a lightweight sanitized refresh hint to all connected SSE clients.
func (s *V2Server) BroadcastRefresh(kind, readerID, slotVersion string) {
	hint := v2RefreshHint{
		Seq:         s.hintSeq.Add(1),
		Type:        kind,
		ReaderID:    readerID,
		SlotVersion: slotVersion,
		At:          time.Now().UTC(),
	}
	s.mu.RLock()
	for ch := range s.statusSubs {
		select {
		case ch <- hint:
		default:
		}
	}
	s.mu.RUnlock()
}

func (s *V2Server) Close(ctx context.Context) error {
	s.closeOnce.Do(func() {
		close(s.closeCh)
	})
	return s.httpSrv.Shutdown(ctx)
}

func (s *V2Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// Minimal public endpoints only.
	mux.HandleFunc("GET /api/health", s.handlePublicHealth)
	mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)

	// Protected V2 read-only API endpoints.
	api := http.NewServeMux()
	api.HandleFunc("GET /api/v2/health", s.handleV2Health)
	api.HandleFunc("GET /api/v2/readers", s.handleV2ListReaders)
	api.HandleFunc("GET /api/v2/readers/{id}", s.handleV2GetReader)
	api.HandleFunc("GET /api/v2/cards", s.handleV2ListCards)
	api.HandleFunc("GET /api/v2/cards/{iccid}", s.handleV2GetCard)
	api.HandleFunc("GET /api/v2/euiccs", s.handleV2ListEUICCs)
	api.HandleFunc("GET /api/v2/euiccs/{eid}", s.handleV2GetEUICC)
	api.HandleFunc("GET /api/v2/events", s.handleV2Events)

	s.registerStage3BRoutes(api)
	s.registerStage3CSIPSMSRoutes(api)
	s.registerStage3DProxyRoutes(api)

	if s.cfg.SimMode && s.cfg.Sim != nil {
		api.HandleFunc("GET /api/v2/sim/scenarios", s.handleV2ListScenarios)
		api.Handle("POST /api/v2/sim/scenario", s.requireSameOrigin(http.HandlerFunc(s.handleV2ApplyScenario)))
	}

	mux.Handle("/api/v2/", s.requireAuth(api))

	// Any unmounted /api/* route (including V1 /api/lines*, /api/esim/*) returns 404.
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"error": map[string]any{"code": "not_found", "message": "endpoint not available in v2"},
		})
	})

	sub, _ := fs.Sub(staticV2FS, "static_v2")
	fileSrv := http.FileServer(http.FS(sub))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		fileSrv.ServeHTTP(w, r)
	}))
	return mux
}

func (s *V2Server) authRequired() bool {
	return strings.TrimSpace(s.cfg.AdminPassword) != ""
}

func (s *V2Server) isAuthed(r *http.Request) bool {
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

func (s *V2Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthed(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error": map[string]any{"code": "auth_required", "message": "请先登录管理控制台"},
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *V2Server) handlePublicHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"arch":    "v2",
		"version": s.cfg.Version,
	})
}

func (s *V2Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"required":      s.authRequired(),
		"authenticated": s.isAuthed(r),
	})
}

func (s *V2Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.authRequired() {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_body", "message": "请求体无效"},
		})
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.Password), []byte(s.cfg.AdminPassword)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error": map[string]any{"code": "invalid_password", "message": "管理员密码不正确"},
		})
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

func (s *V2Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("vgw_session"); err == nil && c.Value != "" {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "vgw_session", Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *V2Server) loadState() ([]V2ReaderDTO, V2ReaderSummaryDTO, []store.SimCard, []store.EUICC, map[string][]store.ESIMProfile, error) {
	var snaps []gateway.ReaderSnapshot
	if s.rm != nil {
		snaps = s.rm.Snapshots()
	}
	var (
		dbReaders []store.Reader
		dbCards   []store.SimCard
		dbEUICCs  []store.EUICC
		err       error
	)
	profilesByEID := make(map[string][]store.ESIMProfile)
	if s.store != nil {
		if dbReaders, err = s.store.ListReaders(); err != nil {
			return nil, V2ReaderSummaryDTO{}, nil, nil, nil, err
		}
		if dbCards, err = s.store.ListSimCards(); err != nil {
			return nil, V2ReaderSummaryDTO{}, nil, nil, nil, err
		}
		if dbEUICCs, err = s.store.ListEUICCs(); err != nil {
			return nil, V2ReaderSummaryDTO{}, nil, nil, nil, err
		}
		for _, e := range dbEUICCs {
			if profs, pErr := s.store.ListESIMProfiles(e.EID); pErr == nil {
				profilesByEID[e.EID] = profs
			}
		}
	}
	readers, sum := buildReaderDTOs(snaps, dbReaders, dbCards, dbEUICCs, profilesByEID)
	return readers, sum, dbCards, dbEUICCs, profilesByEID, nil
}

func (s *V2Server) handleV2Health(w http.ResponseWriter, _ *http.Request) {
	readers, sum, dbCards, dbEUICCs, _, err := s.loadState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": map[string]any{"code": "storage_error", "message": "无法读取网关状态"},
		})
		return
	}
	cards, _ := buildCardDTOs(dbCards, readers)
	needsReview := 0
	for _, c := range cards {
		if c.NeedsReview {
			needsReview++
		}
	}
	unread := 0
	unassignedMsgs := 0
	unassignedCalls := 0
	if s.store != nil {
		unread, err = s.store.CountUnreadMessages()
		if err == nil {
			unassignedMsgs, unassignedCalls, err = s.store.CountUnassignedHistory()
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"error": map[string]any{"code": "storage_error", "message": "无法读取历史记录统计"},
			})
			return
		}
	}
	dto := V2HealthDTO{
		OK:                 true,
		Arch:               "v2",
		Version:            s.cfg.Version,
		SimMode:            s.cfg.SimMode,
		Summary:            sum,
		CardsCount:         len(cards),
		EUICCsCount:        len(dbEUICCs),
		NeedsReviewCount:   needsReview,
		UnreadSMS:          unread,
		UnassignedMessages: unassignedMsgs,
		UnassignedCalls:    unassignedCalls,
		GeneratedAt:        time.Now().UTC(),
	}
	if s.cfg.Observer != nil {
		os := s.cfg.Observer.Status()
		dto.Observation = &os
		dto.Degraded = os.Degraded
		dto.DegradedReason = os.DegradedReason
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, dto)
}

func (s *V2Server) handleV2ListReaders(w http.ResponseWriter, _ *http.Request) {
	readers, sum, _, _, _, err := s.loadState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": map[string]any{"code": "storage_error", "message": "无法读取读卡器列表"},
		})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"generated_at": time.Now().UTC(),
		"summary":      sum,
		"items":        readers,
	})
}

func (s *V2Server) handleV2GetReader(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	readers, _, _, _, _, err := s.loadState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": map[string]any{"code": "storage_error", "message": "无法读取读卡器详情"},
		})
		return
	}
	for _, it := range readers {
		if it.ReaderID == id {
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusOK, it)
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]any{
		"error": map[string]any{"code": "reader_not_found", "message": "未找到对应读卡器"},
	})
}

func (s *V2Server) handleV2ListCards(w http.ResponseWriter, _ *http.Request) {
	readers, _, dbCards, _, _, err := s.loadState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": map[string]any{"code": "storage_error", "message": "无法读取卡片列表"},
		})
		return
	}
	cards, unassigned := buildCardDTOs(dbCards, readers)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"generated_at":     time.Now().UTC(),
		"unassigned_count": unassigned,
		"items":            cards,
	})
}

func (s *V2Server) handleV2GetCard(w http.ResponseWriter, r *http.Request) {
	iccid := strings.TrimSpace(r.PathValue("iccid"))
	if strings.HasPrefix(iccid, "unassigned:") {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"error": map[string]any{"code": "card_not_found", "message": "未归属占位记录不可作为卡片档案打开"},
		})
		return
	}
	readers, _, dbCards, _, _, err := s.loadState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": map[string]any{"code": "storage_error", "message": "无法读取卡片详情"},
		})
		return
	}
	cards, _ := buildCardDTOs(dbCards, readers)
	for _, it := range cards {
		if it.ICCID == iccid {
			if s.store != nil {
				if conflicts, cErr := s.store.ListMigrationConflicts(iccid); cErr == nil && len(conflicts) > 0 {
					it.Conflicts = make([]V2CardConflictDTO, 0, len(conflicts))
					for _, mc := range conflicts {
						it.Conflicts = append(it.Conflicts, V2CardConflictDTO{
							LegacyLineID:   mc.LegacyLineID,
							ConflictFields: mc.ConflictFields,
							Resolved:       mc.Resolved,
							CreatedAt:      mc.CreatedAt,
						})
					}
				}
			}
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusOK, it)
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]any{
		"error": map[string]any{"code": "card_not_found", "message": "未找到对应 SIM 卡片档案"},
	})
}

func (s *V2Server) handleV2ListEUICCs(w http.ResponseWriter, _ *http.Request) {
	readers, _, _, dbEUICCs, profilesByEID, err := s.loadState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": map[string]any{"code": "storage_error", "message": "无法读取 eUICC 列表"},
		})
		return
	}
	items := buildEUICCDTOs(dbEUICCs, profilesByEID, readers, true)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"generated_at": time.Now().UTC(),
		"items":        items,
	})
}

func (s *V2Server) handleV2GetEUICC(w http.ResponseWriter, r *http.Request) {
	eid := strings.TrimSpace(r.PathValue("eid"))
	readers, _, _, dbEUICCs, profilesByEID, err := s.loadState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": map[string]any{"code": "storage_error", "message": "无法读取 eUICC 详情"},
		})
		return
	}
	items := buildEUICCDTOs(dbEUICCs, profilesByEID, readers, true)
	for _, it := range items {
		if strings.EqualFold(it.EID, eid) {
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusOK, it)
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]any{
		"error": map[string]any{"code": "euicc_not_found", "message": "未找到对应 eUICC 芯片档案"},
	})
}

func (s *V2Server) handleV2Events(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	var (
		rmCh    <-chan gateway.ReaderEvent
		rmUnsub = func() {}
	)
	if s.rm != nil {
		rmCh, rmUnsub = s.rm.Subscribe()
	}
	defer rmUnsub()

	hintCh := make(chan v2RefreshHint, 16)
	s.mu.Lock()
	s.statusSubs[hintCh] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.statusSubs, hintCh)
		s.mu.Unlock()
	}()

	writeHint := func(h v2RefreshHint) bool {
		b, err := json.Marshal(h)
		if err != nil {
			return true
		}
		if _, err := fmt.Fprintf(w, "event: refresh\ndata: %s\n\n", string(b)); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	if _, err := fmt.Fprintf(w, ": connected\n\n"); err != nil {
		return
	}
	flusher.Flush()

	heartbeat := time.NewTicker(25 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.closeCh:
			return
		case <-heartbeat.C:
			if _, err := fmt.Fprintf(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case h := <-hintCh:
			if !writeHint(h) {
				return
			}
		case ev, open := <-rmCh:
			if !open {
				return
			}
			// Never forward ev.Payload (could contain SMS/internal structs or secrets).
			kind := strings.TrimSpace(ev.Type)
			if kind == "" {
				kind = "snapshot"
			}
			h := v2RefreshHint{
				Seq:         s.hintSeq.Add(1),
				Type:        kind,
				ReaderID:    ev.ReaderID,
				SlotVersion: ev.SlotVersion,
				At:          time.Now().UTC(),
			}
			if !writeHint(h) {
				return
			}
		}
	}
}

func (s *V2Server) handleV2ListScenarios(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"current": s.cfg.Sim.CurrentScenario(),
		"items":   s.cfg.Sim.Scenarios(),
	})
}

func (s *V2Server) handleV2ApplyScenario(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID int `json:"id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_body", "message": "场景请求无效"},
		})
		return
	}
	if err := s.cfg.Sim.ApplyScenario(r.Context(), req.ID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "invalid_scenario", "message": "不支持的模拟场景"},
		})
		return
	}
	s.BroadcastRefresh("scenario", "", "")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"current": s.cfg.Sim.CurrentScenario(),
	})
}
