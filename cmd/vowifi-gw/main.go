package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/esim"
	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/pcsc"
	"github.com/sfdio/vowifi-gw/internal/proxy"
	"github.com/sfdio/vowifi-gw/internal/simdev"
	"github.com/sfdio/vowifi-gw/internal/sipbridge"
	"github.com/sfdio/vowifi-gw/internal/store"
	"github.com/sfdio/vowifi-gw/internal/v2runtime"
	"github.com/sfdio/vowifi-gw/internal/web"
)

func envStr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func parseBoolEnv(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

type startupConfig struct {
	Arch               string
	ListenAddr         string
	DataDir            string
	DBPath             string
	DBPathExplicit     bool
	AllowInitDB        bool
	AllowInsecureLocal bool
	SimSet             bool
	SimScenario        string
	SimSIPEnabled      bool
	SIPListenIP        string
	SIPPort            int
	SIPPortExplicit    bool
	SIPSMSEnabledEnv   bool
	SIPSMSEnabledSet   bool
	SIPAdvertiseEnv    string
	RTPStart           int
	RTPEnd             int
	SingBoxBin         string
	LPACBin            string
	AdminPassword      string
	Version            string
}

func parseStartupConfig(lookup func(string) (string, bool)) (startupConfig, error) {
	get := func(k, fallback string) string {
		if v, ok := lookup(k); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return fallback
	}
	getInt := func(k string, fallback int) int {
		if v, ok := lookup(k); ok && strings.TrimSpace(v) != "" {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return n
			}
		}
		return fallback
	}
	rawArch, _ := lookup("VOWIFI_ARCH")
	arch := strings.ToLower(strings.TrimSpace(rawArch))
	if arch == "" {
		arch = "v1"
	}
	if arch != "v1" && arch != "v2" {
		return startupConfig{}, fmt.Errorf("invalid VOWIFI_ARCH %q (allowed: v1, v2)", rawArch)
	}

	dataDir := get("VOWIFI_DATA_DIR", "/data")
	rawDB, dbSet := lookup("VOWIFI_DB_PATH")
	dbPath := strings.TrimSpace(rawDB)
	dbExplicit := dbSet && dbPath != ""
	if !dbExplicit {
		if arch == "v2" {
			dbPath = filepath.Join(dataDir, "vowifi-gw-v2.db")
		} else {
			dbPath = filepath.Join(dataDir, "vowifi-gw.db")
		}
	}

	rawSim, simSet := lookup("VOWIFI_V2_SIM_SCENARIO")
	var simScenario string
	if simSet {
		if arch != "v2" {
			return startupConfig{}, errors.New("VOWIFI_V2_SIM_SCENARIO is only valid when VOWIFI_ARCH=v2")
		}
		validated, err := simdev.ValidateScenario(rawSim)
		if err != nil {
			return startupConfig{}, err
		}
		simScenario = validated
	}

	rawSimSIP, _ := lookup("VOWIFI_V2_SIM_SIP_ENABLED")
	rawSIPSMSEn, sipSMSSet := lookup("VOWIFI_V2_SIP_SMS_ENABLED")
	rawSIPSMSEn = strings.TrimSpace(rawSIPSMSEn)
	sipSMSEnabledSet := sipSMSSet && rawSIPSMSEn != ""
	sipSMSEnabled := parseBoolEnv(rawSIPSMSEn)
	simSIPEnabled := parseBoolEnv(rawSimSIP) || (simSet && sipSMSEnabled)
	rawSIPListenIP, _ := lookup("VOWIFI_SIP_LISTEN_IP")
	sipListenIP := strings.TrimSpace(rawSIPListenIP)
	if simSet {
		if sipListenIP == "" {
			sipListenIP = "127.0.0.1"
		}
		ip := net.ParseIP(sipListenIP)
		if ip == nil || !ip.IsLoopback() {
			return startupConfig{}, fmt.Errorf("VOWIFI_SIP_LISTEN_IP must be a loopback address in simulation mode (got %q)", sipListenIP)
		}
	}
	rawSIPPort, sipPortSet := lookup("VOWIFI_SIP_PORT")
	sipPortExplicit := sipPortSet && strings.TrimSpace(rawSIPPort) != ""
	sipPort := getInt("VOWIFI_SIP_PORT", 5068)
	if simSet && simSIPEnabled && !sipPortExplicit {
		sipPort = 0
	}

	rawAllowInit, _ := lookup("VOWIFI_V2_ALLOW_INIT_DB")
	rawAllowInsecure, _ := lookup("VOWIFI_V2_ALLOW_INSECURE_LOCAL")
	adminPass, _ := lookup("VOWIFI_ADMIN_PASSWORD")
	sipAdv, _ := lookup("VOWIFI_SIP_ADVERTISE_IP")
	singBox, _ := lookup("VOWIFI_SING_BOX_BIN")
	lpac, _ := lookup("VOWIFI_LPAC_BIN")

	defaultListen := ":8090"
	if arch == "v2" && simSet {
		defaultListen = "127.0.0.1:8090"
	}

	return startupConfig{
		Arch:               arch,
		ListenAddr:         get("VOWIFI_LISTEN_ADDR", defaultListen),
		DataDir:            dataDir,
		DBPath:             dbPath,
		DBPathExplicit:     dbExplicit,
		AllowInitDB:        parseBoolEnv(rawAllowInit),
		AllowInsecureLocal: parseBoolEnv(rawAllowInsecure),
		SimSet:             simSet,
		SimScenario:        simScenario,
		SimSIPEnabled:      simSIPEnabled,
		SIPListenIP:        sipListenIP,
		SIPPort:            sipPort,
		SIPPortExplicit:    sipPortExplicit,
		SIPSMSEnabledEnv:   sipSMSEnabled,
		SIPSMSEnabledSet:   sipSMSEnabledSet,
		SIPAdvertiseEnv:    strings.TrimSpace(sipAdv),
		RTPStart:           getInt("VOWIFI_RTP_START", 20000),
		RTPEnd:             getInt("VOWIFI_RTP_END", 20099),
		SingBoxBin:         strings.TrimSpace(singBox),
		LPACBin:            strings.TrimSpace(lpac),
		AdminPassword:      adminPass,
		Version:            get("VOWIFI_VERSION", "0.2.0-stage3a"),
	}, nil
}

// validateV2Database verifies dbPath before calling store.OpenV2 so missing,
// empty, directory, or wrong-schema paths fail fast without modifying files.
func validateV2Database(ctx context.Context, dbPath string, allowInitDB bool) (isNew bool, err error) {
	if strings.TrimSpace(dbPath) == "" {
		return false, errors.New("v2 db path is empty")
	}
	info, statErr := os.Stat(dbPath)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			if !allowInitDB {
				return false, fmt.Errorf("v2 database %s does not exist (set VOWIFI_V2_ALLOW_INIT_DB=true to initialize a new database)", dbPath)
			}
			return true, nil
		}
		return false, fmt.Errorf("stat v2 database %s: %w", dbPath, statErr)
	}
	if info.IsDir() {
		return false, fmt.Errorf("v2 database path %s is a directory", dbPath)
	}
	insp, iErr := store.InspectDatabaseReadOnly(ctx, dbPath)
	if iErr != nil {
		return false, fmt.Errorf("inspect v2 database %s: %w", dbPath, iErr)
	}
	switch insp.Kind {
	case store.DBKindV2:
		return false, nil
	case store.DBKindEmpty:
		if !allowInitDB {
			return false, fmt.Errorf("v2 database %s is empty (set VOWIFI_V2_ALLOW_INIT_DB=true to initialize a new database)", dbPath)
		}
		return true, nil
	case store.DBKindLegacyVowifid, store.DBKindMixedLegacy:
		return false, fmt.Errorf("%w: %s (%s)", store.ErrLegacyVowifidDB, dbPath, insp.Kind)
	case store.DBKindV1Early, store.DBKindV1Full:
		return false, fmt.Errorf("%w: database %s is %s; run manual migration first", store.ErrUnsupportedSchemaVersion, dbPath, insp.Kind)
	default:
		return false, fmt.Errorf("%w: database %s is %s (%s)", store.ErrUnsupportedSchemaVersion, dbPath, insp.Kind, insp.Message)
	}
}

type v2Runtime struct {
	store           *store.V2Store
	rm              *gateway.ReaderManager
	obs             *v2runtime.Observer
	pxMgr           *proxy.Manager
	sipSrv          *sipbridge.Server
	sipSMS          *v2runtime.SIPSMSEngine
	webSrv          *web.V2Server
	sim             *simdev.Harness
	tempDir         string
	listenAddr      string
	watchCancel     context.CancelFunc
	observerDone    chan struct{}
	sipSMSDone      chan struct{}
	proxyWorkerDone chan struct{}
	unsubProxy      func()
	closeOnce       sync.Once
}

func startV2Runtime(cfg startupConfig, logger *slog.Logger) (*v2Runtime, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if err := web.ValidateV2AuthConfig(cfg.ListenAddr, cfg.AdminPassword, cfg.SimSet && cfg.AllowInsecureLocal); err != nil {
		return nil, err
	}

	var (
		dbPath      = cfg.DBPath
		allowInit   = cfg.AllowInitDB
		tempDir     string
		cleanupTemp = func() {}
	)
	if cfg.SimSet && !cfg.DBPathExplicit {
		dir, err := os.MkdirTemp("", "vowifi-gw-sim-*")
		if err != nil {
			return nil, fmt.Errorf("create temp dir for sim db: %w", err)
		}
		tempDir = dir
		dbPath = filepath.Join(dir, "vowifi-gw-sim.db")
		allowInit = true
		cleanupTemp = func() { _ = os.RemoveAll(dir) }
	}

	isNew, err := validateV2Database(context.Background(), dbPath, allowInit)
	if err != nil {
		cleanupTemp()
		return nil, err
	}
	// Inspect purpose before OpenV2 can write any schema or start a worker.
	if !isNew {
		if err := store.CheckV2Purpose(context.Background(), dbPath, cfg.SimSet); err != nil {
			cleanupTemp()
			return nil, err
		}
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		cleanupTemp()
		return nil, fmt.Errorf("create v2 db dir: %w", err)
	}
	store.SetConcatDecoder(mobilecore.DecodeConcatUserData)
	st, err := store.OpenV2(dbPath)
	if err != nil {
		cleanupTemp()
		return nil, fmt.Errorf("open v2 sqlite: %w", err)
	}

	var (
		pcscSvc *pcsc.Service
		pxMgr   *proxy.Manager
		esimEx  gateway.ESIMExecutor
		pxRes   gateway.CardProxyResolver
		factory gateway.EngineFactory
		simH    *simdev.Harness
		sipSrv  *sipbridge.Server
	)

	if cfg.SimSet {
		simH = simdev.NewHarness(st)
		if isNew {
			if err := st.MarkSimulationOnly(); err != nil {
				_ = st.Close()
				cleanupTemp()
				return nil, fmt.Errorf("mark simulation database: %w", err)
			}
			if err := simH.SeedDemoStore(); err != nil {
				_ = st.Close()
				cleanupTemp()
				return nil, fmt.Errorf("seed sim demo db: %w", err)
			}
		}
		pcscSvc = simH.PCSC
		esimEx = simH.ESIM
		pxRes = simH.Proxies
		factory = simH.EngineFactory()
	} else {
		if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
			_ = st.Close()
			return nil, fmt.Errorf("create data dir: %w", err)
		}
		pcscSvc = pcsc.New()
		pxMgr = proxy.NewManager(st, cfg.DataDir, cfg.SingBoxBin, logger)
		if err := pxMgr.Reload(); err != nil {
			logger.Warn("initial sing-box reload warning", "error", err)
		}
		pxRes = pxMgr
		// Stage 3A: pass lines=nil so eSIM never calls legacy line coordinator paths.
		esimEx = esim.NewManager(pcscSvc, pxMgr, nil, cfg.LPACBin, logger)
	}

	rm := gateway.NewReaderManager(st, pcscSvc, gateway.ReaderManagerOptions{
		EngineFactory: factory,
		ESIM:          esimEx,
		Proxies:       pxRes,
		Logger:        logger,
	})

	if !cfg.SimSet || cfg.SimSIPEnabled {
		sipAdvIP := cfg.SIPAdvertiseEnv
		if cfg.SimSet && sipAdvIP == "" {
			sipAdvIP = cfg.SIPListenIP
		}
		if savedAdv, _ := st.GetSetting("sip_advertise_ip"); savedAdv != "" && sipAdvIP == "" {
			sipAdvIP = savedAdv
		}
		var sErr error
		sipSrv, sErr = sipbridge.NewServer(sipbridge.Config{
			ListenIP:           cfg.SIPListenIP,
			ListenPort:         cfg.SIPPort,
			AllowEphemeralPort: cfg.SimSet && !cfg.SIPPortExplicit,
			AdvertiseIP:        sipAdvIP,
			RTPStart:           cfg.RTPStart,
			RTPEnd:             cfg.RTPEnd,
			UserAgent:          "vowifi-gw/" + cfg.Version,
		}, rm, logger)
		if sErr != nil {
			_ = rm.Close()
			if pxMgr != nil {
				_ = pxMgr.Close()
			}
			_ = st.Close()
			cleanupTemp()
			return nil, fmt.Errorf("create SIP server: %w", sErr)
		}
		if sErr = sipSrv.Start(); sErr != nil {
			_ = sipSrv.Close()
			_ = rm.Close()
			if pxMgr != nil {
				_ = pxMgr.Close()
			}
			_ = st.Close()
			cleanupTemp()
			return nil, fmt.Errorf("start SIP server: %w", sErr)
		}
		rm.SetIncomingSessionNotifier(sipSrv)
	}

	if cfg.SIPSMSEnabledSet {
		if _, err := st.SetSIPSMSConfig(&cfg.SIPSMSEnabledEnv, nil, nil, time.Now().UTC()); err != nil {
			if sipSrv != nil {
				_ = sipSrv.Close()
			}
			_ = rm.Close()
			if pxMgr != nil {
				_ = pxMgr.Close()
			}
			_ = st.Close()
			cleanupTemp()
			return nil, fmt.Errorf("apply VOWIFI_V2_SIP_SMS_ENABLED: %w", err)
		}
	}

	var webSrv *web.V2Server
	var sipTransport v2runtime.SIPMessageTransport
	if sipSrv != nil {
		sipTransport = sipSrv
	}
	smsBridge := v2runtime.NewSMSBridge(st, rm, nil, v2runtime.SMSBridgeOptions{Logger: logger})
	sipSMS := v2runtime.NewSIPSMSEngine(st, rm, smsBridge, sipTransport, v2runtime.SIPSMSEngineOptions{
		Logger: logger,
		OnStateChange: func(kind string) {
			if webSrv != nil {
				webSrv.BroadcastRefresh(kind, "", "")
			}
		},
	})
	if sipSrv != nil {
		sipSrv.SetMessageHandler(sipSMS)
		sipSrv.SetRegisterHook(sipSMS.OnExtensionRegistered)
	}

	obs := v2runtime.NewObserver(pcscSvc, rm, v2runtime.ObserverOptions{
		Logger: logger,
		OnStatusChange: func() {
			if webSrv != nil {
				webSrv.BroadcastRefresh("observer", "", "")
			}
		},
	})

	webSrv, err = web.NewV2Server(web.V2Config{
		ListenAddr:         cfg.ListenAddr,
		Version:            cfg.Version,
		AdminPassword:      cfg.AdminPassword,
		AllowInsecureLocal: cfg.AllowInsecureLocal,
		SimMode:            cfg.SimSet,
		Sim:                simH,
		Observer:           obs,
		SIPSMS:             sipSMS,
		Proxies:            pxMgr,
	}, st, rm, logger)
	if err != nil {
		if sipSrv != nil {
			_ = sipSrv.Close()
		}
		_ = rm.Close()
		if pxMgr != nil {
			_ = pxMgr.Close()
		}
		_ = st.Close()
		cleanupTemp()
		return nil, err
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		if sipSrv != nil {
			_ = sipSrv.Close()
		}
		_ = rm.Close()
		if pxMgr != nil {
			_ = pxMgr.Close()
		}
		_ = st.Close()
		cleanupTemp()
		return nil, fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}
	if err := webSrv.StartOnListener(ln); err != nil {
		_ = ln.Close()
		if sipSrv != nil {
			_ = sipSrv.Close()
		}
		_ = rm.Close()
		if pxMgr != nil {
			_ = pxMgr.Close()
		}
		_ = st.Close()
		cleanupTemp()
		return nil, err
	}

	if simH != nil {
		simH.BindManager(rm, func() {
			webSrv.BroadcastRefresh("scenario", "", "")
		})
	}

	watchCtx, watchCancel := context.WithCancel(context.Background())
	observerDone := make(chan struct{})
	go func() {
		defer close(observerDone)
		if rErr := obs.Run(watchCtx); rErr != nil && watchCtx.Err() == nil {
			logger.Error("v2 observer stopped unexpectedly", "error", rErr)
		}
	}()

	sipSMSDone := make(chan struct{})
	go func() {
		defer close(sipSMSDone)
		if rErr := sipSMS.Run(watchCtx); rErr != nil && watchCtx.Err() == nil {
			logger.Error("v2 sip sms engine stopped unexpectedly", "error", rErr)
		}
	}()

	proxyWorkerDone := make(chan struct{})
	unsubProxy := func() {}
	if pxMgr != nil {
		proxyCh := make(chan struct{}, 1)
		unsubProxy = pxMgr.AddReloadListener(func() {
			select {
			case proxyCh <- struct{}{}:
			default:
			}
		})
		go func() {
			defer close(proxyWorkerDone)
			for {
				select {
				case <-watchCtx.Done():
					return
				case <-proxyCh:
					rm.OnProxyConfigChanged(watchCtx)
					webSrv.BroadcastRefresh("proxy", "", "")
				}
			}
		}()
	} else {
		close(proxyWorkerDone)
	}

	logger.Info("vowifi-gw v2 ready",
		"listen", ln.Addr().String(),
		"sim_mode", cfg.SimSet,
		"db", dbPath,
	)

	return &v2Runtime{
		store:           st,
		rm:              rm,
		obs:             obs,
		pxMgr:           pxMgr,
		sipSrv:          sipSrv,
		sipSMS:          sipSMS,
		webSrv:          webSrv,
		sim:             simH,
		tempDir:         tempDir,
		listenAddr:      ln.Addr().String(),
		watchCancel:     watchCancel,
		observerDone:    observerDone,
		sipSMSDone:      sipSMSDone,
		proxyWorkerDone: proxyWorkerDone,
		unsubProxy:      unsubProxy,
	}, nil
}

// Close shuts down resources in strict reverse dependency order so SSE clients,
// watch loop, SIP/RTP, ReaderManager engines, sing-box, and SQLite never race.
func (r *v2Runtime) Close() {
	r.closeOnce.Do(func() {
		// 1-2. Stop HTTP server and immediately close active SSE streams.
		if r.webSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = r.webSrv.Close(ctx)
			cancel()
		}
		// 3. Cancel watch context and wait for single ordered observer & proxy worker.
		r.unsubProxy()
		if r.watchCancel != nil {
			r.watchCancel()
		}
		if r.observerDone != nil {
			<-r.observerDone
		}
		if r.sipSMSDone != nil {
			<-r.sipSMSDone
		}
		if r.proxyWorkerDone != nil {
			<-r.proxyWorkerDone
		}
		// 4. Close SIP/RTP bridge.
		if r.sipSrv != nil {
			_ = r.sipSrv.Close()
		}
		// 5. Stop ReaderManager engines and drain background work.
		if r.rm != nil {
			_ = r.rm.Close()
		}
		// 6. Stop sing-box child process.
		if r.pxMgr != nil {
			_ = r.pxMgr.Close()
		}
		// 7. Close SQLite last so teardown CDR writes complete cleanly.
		if r.store != nil {
			_ = r.store.Close()
		}
		if r.tempDir != "" {
			_ = os.RemoveAll(r.tempDir)
		}
	})
}

func runMigrateCLI(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: vowifi-gw migrate <preflight|dry-run|export-delta> [flags]")
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("migrate "+sub, flag.ContinueOnError)
	dbPath := fs.String("db", "", "path to SQLite database")
	workDir := fs.String("work-dir", "", "working directory for dry-run copy and backup")
	imageDigest := fs.String("image-digest", "", "current image digest to record in schema_meta")
	sinceStr := fs.String("since", "", "RFC3339 timestamp for export-delta")
	confirmLinesStr := fs.String("confirm-history-lines", "", "comma-separated legacy line IDs whose unverified history is explicitly confirmed")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if strings.TrimSpace(*dbPath) == "" {
		fmt.Fprintln(os.Stderr, "--db is required")
		return 2
	}
	var confirmLines []string
	for _, part := range strings.Split(*confirmLinesStr, ",") {
		if id := strings.TrimSpace(part); id != "" {
			confirmLines = append(confirmLines, id)
		}
	}
	pfOpts := store.PreflightOptions{
		CountryResolver:       proxy.MCCCountry,
		ConfirmedHistoryLines: confirmLines,
	}
	ctx := context.Background()
	var out any
	var err error
	switch sub {
	case "preflight":
		out, err = store.PreflightV1ToV2(ctx, *dbPath, pfOpts)
	case "dry-run":
		if strings.TrimSpace(*workDir) == "" {
			fmt.Fprintln(os.Stderr, "--work-dir is required for dry-run")
			return 2
		}
		out, err = store.DryRunMigrateOnCopy(ctx, *dbPath, *workDir, store.MigrateOptions{
			PreflightOptions: pfOpts,
			ImageDigest:      *imageDigest,
		})
	case "export-delta":
		since, pErr := time.Parse(time.RFC3339Nano, strings.TrimSpace(*sinceStr))
		if pErr != nil {
			fmt.Fprintf(os.Stderr, "invalid --since RFC3339 timestamp: %v\n", pErr)
			return 2
		}
		out, err = store.ExportDeltaSince(ctx, *dbPath, since)
	default:
		fmt.Fprintf(os.Stderr, "unknown migrate subcommand %q\n", sub)
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "migrate %s failed: %v\n", sub, err)
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
	return 0
}

func runV1(cfg startupConfig, logger *slog.Logger) {
	sipAdvIP := cfg.SIPAdvertiseEnv
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		logger.Error("create data dir failed", "dir", cfg.DataDir, "error", err)
		os.Exit(1)
	}
	if err := os.MkdirAll(filepath.Dir(cfg.DBPath), 0o750); err != nil {
		logger.Error("create db dir failed", "dir", filepath.Dir(cfg.DBPath), "error", err)
		os.Exit(1)
	}
	store.SetConcatDecoder(mobilecore.DecodeConcatUserData)
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		logger.Error("open sqlite failed", "path", cfg.DBPath, "error", err)
		os.Exit(1)
	}
	defer func() { _ = st.Close() }()

	if savedAdv, _ := st.GetSetting("sip_advertise_ip"); savedAdv != "" && sipAdvIP == "" {
		sipAdvIP = savedAdv
	}

	pcscSvc := pcsc.New()
	pxMgr := proxy.NewManager(st, cfg.DataDir, cfg.SingBoxBin, logger)
	if err := pxMgr.Reload(); err != nil {
		logger.Warn("initial sing-box reload warning", "error", err)
	}
	defer func() { _ = pxMgr.Close() }()

	gwMgr := gateway.NewManager(st, pcscSvc, pxMgr, logger)
	defer func() { _ = gwMgr.Close() }()

	esimMgr := esim.NewManager(pcscSvc, pxMgr, gwMgr, cfg.LPACBin, logger)

	sipSrv, err := sipbridge.NewServer(sipbridge.Config{
		ListenPort:  cfg.SIPPort,
		AdvertiseIP: sipAdvIP,
		RTPStart:    cfg.RTPStart,
		RTPEnd:      cfg.RTPEnd,
		UserAgent:   "vowifi-gw/" + cfg.Version,
		OnLog:       gwMgr.AddLog,
	}, gwMgr, logger)
	if err != nil {
		logger.Error("create SIP server failed", "error", err)
		os.Exit(1)
	}
	if err := sipSrv.Start(); err != nil {
		logger.Error("start SIP server failed", "error", err)
		os.Exit(1)
	}
	defer func() { _ = sipSrv.Close() }()
	gwMgr.SetInboundCallNotifier(sipSrv)

	webSrv := web.NewServer(web.Config{
		ListenAddr:      cfg.ListenAddr,
		Version:         cfg.Version,
		AdminPassword:   cfg.AdminPassword,
		SIPPort:         sipSrv.ListenPort(),
		SIPAdvertise:    sipAdvIP,
		SIPAdvertiseEnv: cfg.SIPAdvertiseEnv,
		RTPStart:        cfg.RTPStart,
		RTPEnd:          cfg.RTPEnd,
	}, st, pcscSvc, pxMgr, gwMgr, sipSrv, esimMgr, logger)
	if err := webSrv.Start(); err != nil {
		logger.Error("start web server failed", "error", err)
		os.Exit(1)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = webSrv.Close(ctx)
	}()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger.Info("vowifi-gw ready",
		"listen", cfg.ListenAddr,
		"sip_port", sipSrv.ListenPort(),
		"amr_nb", mobilecore.AMRNBAvailable(),
		"amr_wb", mobilecore.AMRWBAvailable(),
		"pcsc_available", pcscSvc.Available(),
		"sing_box", pxMgr.Status().Version,
		"lpac", esimMgr.Status().Version,
	)

	go gwMgr.StartEnabledLines(ctx)

	<-ctx.Done()
	logger.Info("shutting down vowifi-gw")
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "migrate" {
		os.Exit(runMigrateCLI(os.Args[2:]))
	}
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := parseStartupConfig(os.LookupEnv)
	if err != nil {
		logger.Error("invalid startup configuration", "error", err)
		os.Exit(1)
	}
	if cfg.Arch == "v2" {
		rt, err := startV2Runtime(cfg, logger)
		if err != nil {
			logger.Error("start v2 gateway failed", "error", err)
			os.Exit(1)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		<-ctx.Done()
		logger.Info("shutting down vowifi-gw v2")
		rt.Close()
		return
	}
	runV1(cfg, logger)
}
