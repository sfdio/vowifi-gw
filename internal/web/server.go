// Package web serves the vowifid panel (embedded static page) and JSON API.
package web

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/notify"
	"github.com/sfdio/vowifi-gw/internal/pcm16"
	"github.com/sfdio/vowifi-gw/internal/sms"
	"github.com/sfdio/vowifi-gw/internal/store"
)

//go:embed static
var staticFiles embed.FS

// PCMFrameBytes is one 20 ms frame of 8 kHz mono s16le.
const PCMFrameBytes = pcm16.Narrow

// SIM is what the server needs from a gateway session.
type SIM interface {
	Status() json.RawMessage
	Start() error
	Stop() error
	CallAction(action, peer, digit string) (json.RawMessage, error)
	SendSMS(ctx context.Context, to, text string) (json.RawMessage, error)
	TestEgress(ctx context.Context) (json.RawMessage, error)
	AcquireAudio() (func(), bool)
	ReadCallPCM(epoch int64) ([]byte, error)
	WriteCallPCM(epoch int64, pcm []byte) error
}

// Notifications is the notification outbox as the API sees it.
type Notifications interface {
	List(ctx context.Context, status string, limit int) ([]notify.Item, error)
	Stats(ctx context.Context) (map[string]int, error)
	Retry(ctx context.Context, id int64) (int64, error)
}

// Server is the HTTP handler.
type Server struct {
	cfg    config.Web
	sims   map[string]SIM
	order  []string
	store  *store.Store
	notify Notifications
	log    *slog.Logger
	mux    *http.ServeMux
}

// WithNotifications enables the /api/notifications endpoints.
func (s *Server) WithNotifications(n Notifications) *Server {
	s.notify = n
	return s
}

// New builds the handler. order lists SIM ids in configuration order.
func New(cfg config.Web, sims map[string]SIM, order []string, st *store.Store, log *slog.Logger) *Server {
	s := &Server{cfg: cfg, sims: sims, order: order, store: st, log: log, mux: http.NewServeMux()}
	static, _ := fs.Sub(staticFiles, "static")
	s.mux.Handle("GET /", http.FileServerFS(static))
	s.mux.HandleFunc("GET /api/sims", s.auth(s.handleSIMs))
	s.mux.HandleFunc("GET /api/status", s.auth(s.handleStatus))
	s.mux.HandleFunc("POST /api/start", s.auth(s.handleStartStop(true)))
	s.mux.HandleFunc("POST /api/stop", s.auth(s.handleStartStop(false)))
	s.mux.HandleFunc("GET /api/sms", s.auth(s.handleListSMS))
	s.mux.HandleFunc("POST /api/sms", s.auth(s.handleSendSMS))
	s.mux.HandleFunc("GET /api/calls", s.auth(s.handleListCalls))
	s.mux.HandleFunc("POST /api/call", s.auth(s.handleCall))
	s.mux.HandleFunc("GET /api/audio", s.auth(s.handleAudio))
	s.mux.HandleFunc("POST /api/egress/test", s.auth(s.handleTestEgress))
	s.mux.HandleFunc("GET /api/notifications", s.auth(s.handleNotifications))
	s.mux.HandleFunc("POST /api/notifications/retry", s.auth(s.handleNotificationRetry))
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	s.mux.ServeHTTP(w, r)
}

// auth accepts a bearer token (header, or ?token= for WebSocket) or HTTP
// Basic credentials. With neither configured (loopback only, enforced by
// config validation) requests pass.
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.authorized(r) {
			next(w, r)
			return
		}
		if s.cfg.Username != "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="vowifid", charset="UTF-8"`)
		}
		writeError(w, http.StatusUnauthorized, errors.New("unauthorized"))
	}
}

func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *Server) authorized(r *http.Request) bool {
	if s.cfg.Token == "" && s.cfg.Username == "" {
		return true
	}
	if s.cfg.Token != "" {
		if bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && equal(bearer, s.cfg.Token) {
			return true
		}
		if q := r.URL.Query().Get("token"); q != "" && equal(q, s.cfg.Token) {
			return true
		}
	}
	if s.cfg.Username != "" {
		if user, pass, ok := r.BasicAuth(); ok && equal(user, s.cfg.Username) && equal(pass, s.cfg.Password) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func (s *Server) sim(r *http.Request) (string, SIM, error) {
	id := r.URL.Query().Get("sim")
	if id == "" && len(s.order) > 0 {
		id = s.order[0]
	}
	sim, ok := s.sims[id]
	if !ok {
		return "", nil, errors.New("unknown sim")
	}
	return id, sim, nil
}

func (s *Server) handleSIMs(w http.ResponseWriter, _ *http.Request) {
	out := make([]json.RawMessage, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, s.sims[id].Status())
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	_, sim, err := s.sim(r)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(sim.Status())
}

func (s *Server) handleStartStop(start bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, sim, err := s.sim(r)
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		if start {
			err = sim.Start()
		} else {
			err = sim.Stop()
		}
		if err != nil {
			writeError(w, http.StatusConflict, err)
			return
		}
		writeJSON(w, http.StatusOK, json.RawMessage(sim.Status()))
	}
}

// handleTestEgress runs a UDP health check through the SIM's egress now
// (bringing it up if needed) and returns the egress state.
func (s *Server) handleTestEgress(w http.ResponseWriter, r *http.Request) {
	_, sim, err := s.sim(r)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	out, err := sim.TestEgress(r.Context())
	if err != nil {
		writeError(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func limit(r *http.Request) int {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	return n
}

func (s *Server) handleListSMS(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListSMS(r.Context(), r.URL.Query().Get("sim"), limit(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleListCalls(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListCalls(r.Context(), r.URL.Query().Get("sim"), limit(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// handleNotifications lists the outbox (?status=pending|failed|sent) with
// per-status counts.
func (s *Server) handleNotifications(w http.ResponseWriter, r *http.Request) {
	if s.notify == nil {
		writeJSON(w, http.StatusOK, map[string]any{"stats": map[string]int{}, "items": []notify.Item{}})
		return
	}
	status := r.URL.Query().Get("status")
	switch status {
	case "", notify.StatusPending, notify.StatusFailed, notify.StatusSent:
	default:
		writeError(w, http.StatusBadRequest, errors.New("status must be pending, failed or sent"))
		return
	}
	items, err := s.notify.List(r.Context(), status, limit(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	stats, err := s.notify.Stats(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stats": stats, "items": items})
}

// handleNotificationRetry re-queues one row ({"id":N}) or every failed row
// ({"all":true}) now.
func (s *Server) handleNotificationRetry(w http.ResponseWriter, r *http.Request) {
	if s.notify == nil {
		writeError(w, http.StatusNotFound, errors.New("notifications are not configured"))
		return
	}
	var body struct {
		ID  int64 `json:"id"`
		All bool  `json:"all"`
	}
	if err := decodeBody(r, &body); err != nil || (body.ID <= 0) == !body.All {
		writeError(w, http.StatusBadRequest, errors.New(`send {"id":N} or {"all":true}`))
		return
	}
	moved, err := s.notify.Retry(r.Context(), body.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"requeued": moved})
}

func decodeBody(r *http.Request, into any) error {
	decoder := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	return decoder.Decode(into)
}

var submissionKey = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,128}$`)

func (s *Server) handleSendSMS(w http.ResponseWriter, r *http.Request) {
	id, sim, err := s.sim(r)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	var body struct {
		To   string `json:"to"`
		Text string `json:"text"`
	}
	if err := decodeBody(r, &body); err != nil || strings.TrimSpace(body.To) == "" || body.Text == "" {
		writeError(w, http.StatusBadRequest, errors.New("to and text are required"))
		return
	}
	to := strings.TrimSpace(body.To)
	key := r.Header.Get("Idempotency-Key")
	if keys := r.Header.Values("Idempotency-Key"); len(keys) > 0 {
		if len(keys) != 1 || !submissionKey.MatchString(key) {
			writeError(w, http.StatusBadRequest, errors.New("invalid Idempotency-Key"))
			return
		}
		if s.store == nil {
			writeError(w, http.StatusServiceUnavailable, errors.New("SMS store unavailable"))
			return
		}
		cached, err := s.store.ReserveSMS(r.Context(), id, key, to, body.Text)
		switch {
		case errors.Is(err, store.ErrSubmissionConflict), errors.Is(err, store.ErrSubmissionPending):
			writeError(w, http.StatusConflict, err)
			return
		case err != nil:
			writeError(w, http.StatusServiceUnavailable, errors.New("could not reserve SMS submission"))
			return
		case cached != nil:
			w.Header().Set("Idempotency-Replayed", "true")
			writeJSON(w, http.StatusOK, cached)
			return
		}
	}
	// IMS may have accepted the SMS even if the browser has disconnected.
	// Give the gateway time to persist its outgoing row and the receipt.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Minute)
	defer cancel()
	out, err := sim.SendSMS(ctx, to, body.Text)
	if err != nil {
		if sms.IsNotSubmitted(err) {
			if key != "" {
				if saveErr := s.store.AllowSMSRetry(ctx, id, key); saveErr != nil {
					s.log.Warn("could not mark SMS as retryable", "sim", id, "error", saveErr)
					writeError(w, http.StatusServiceUnavailable, errors.New("could not save SMS retry status"))
					return
				}
			}
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "submitted": false, "retryable": true})
			return
		}
		writeError(w, http.StatusBadGateway, err)
		return
	}
	if key != "" {
		if err := s.store.CompleteSMS(ctx, id, key, out); err != nil {
			// The original claim still prevents resubmission. Return the real
			// receipt instead of suggesting that the client should try again.
			s.log.Warn("could not save SMS submission receipt", "sim", id, "error", err)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCall(w http.ResponseWriter, r *http.Request) {
	_, sim, err := s.sim(r)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	var body struct {
		Action string `json:"action"`
		Peer   string `json:"peer"`
		Digit  string `json:"digit"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	out, err := sim.CallAction(body.Action, strings.TrimSpace(body.Peer), body.Digit)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// lockedWriter serializes WebSocket frame writes from the PCM pump and the
// control-frame handler.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// handleAudio bridges call audio over a WebSocket: binary messages in both
// directions are 20 ms mono s16le frames. The socket keeps its negotiated
// rate across remote codec changes. The legacy default is 8 kHz. Only one
// client may hold the audio bridge at a time.
func (s *Server) handleAudio(w http.ResponseWriter, r *http.Request) {
	_, sim, err := s.sim(r)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	var epoch int64
	if values, present := r.URL.Query()["epoch"]; present {
		epoch, err = strconv.ParseInt(values[0], 10, 64)
		if len(values) != 1 || err != nil || epoch <= 0 {
			writeError(w, http.StatusBadRequest, errors.New("invalid audio epoch"))
			return
		}
	}
	frameBytes := PCMFrameBytes
	if rates, ok := r.URL.Query()["rate"]; ok {
		if len(rates) != 1 || (rates[0] != "8000" && rates[0] != "16000") {
			writeError(w, http.StatusBadRequest, errors.New("audio rate must be 8000 or 16000"))
			return
		}
		if rates[0] == "16000" {
			frameBytes = pcm16.Wide
		}
	}
	release, ok := sim.AcquireAudio()
	if !ok {
		writeError(w, http.StatusConflict, errors.New("audio is in use by another client"))
		return
	}
	defer release()
	conn, _, _, err := ws.UpgradeHTTP(r, w)
	if err != nil {
		return
	}
	defer conn.Close()
	out := &lockedWriter{w: conn}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	go func() { // downlink: core -> browser
		defer conn.Close() // unblock an idle reader on hangup, including listen-only clients
		defer cancel()
		for ctx.Err() == nil {
			frame, err := sim.ReadCallPCM(epoch)
			if err != nil || ctx.Err() != nil {
				return
			}
			if frame = pcm16.Convert(frame, frameBytes); frame == nil {
				continue
			}
			out.mu.Lock()
			_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			err = wsutil.WriteServerMessage(conn, ws.OpBinary, frame)
			out.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()

	reader := &wsutil.Reader{Source: conn, State: ws.StateServerSide}
	control := wsutil.ControlFrameHandler(out, ws.StateServerSide)
	var pending []byte
	for ctx.Err() == nil {
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		header, err := reader.NextFrame()
		if err != nil {
			return
		}
		if header.OpCode.IsControl() {
			if err := control(header, reader); err != nil {
				return
			}
			continue
		}
		data, err := io.ReadAll(io.LimitReader(reader, 64<<10))
		if err != nil {
			return
		}
		if header.OpCode != ws.OpBinary && header.OpCode != ws.OpContinuation {
			continue
		}
		pending = append(pending, data...)
		for len(pending) >= frameBytes {
			// Legacy clients may pre-connect without a call. Bound clients
			// must disconnect as soon as their call becomes invalid.
			if err := sim.WriteCallPCM(epoch, append([]byte(nil), pending[:frameBytes]...)); err != nil && epoch != 0 {
				return
			}
			pending = pending[frameBytes:]
		}
	}
}

// ListenAndServe runs the server until ctx ends.
func ListenAndServe(ctx context.Context, cfg config.Web, handler http.Handler, log *slog.Logger) error {
	srv := &http.Server{Addr: cfg.Listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	scheme := "http"
	if cfg.TLSCert != "" {
		scheme = "https"
	}
	log.Info("web panel listening", "url", scheme+"://"+listener.Addr().String()+"/", "tls", cfg.TLSCert != "")
	if cfg.TLSCert != "" {
		err = srv.ServeTLS(listener, cfg.TLSCert, cfg.TLSKey)
	} else {
		err = srv.Serve(listener)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
