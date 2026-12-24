package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/esim"
	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/pcsc"
	"github.com/sfdio/vowifi-gw/internal/proxy"
	"github.com/sfdio/vowifi-gw/internal/sipbridge"
	"github.com/sfdio/vowifi-gw/internal/store"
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

func main() {
	if len(os.Args) > 1 && os.Args[1] == "migrate" {
		os.Exit(runMigrateCLI(os.Args[2:]))
	}
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	listenAddr := envStr("VOWIFI_LISTEN_ADDR", ":8090")
	dataDir := envStr("VOWIFI_DATA_DIR", "/data")
	sipPort := envInt("VOWIFI_SIP_PORT", 5068)
	sipAdvEnv := strings.TrimSpace(os.Getenv("VOWIFI_SIP_ADVERTISE_IP"))
	sipAdvIP := sipAdvEnv
	rtpStart := envInt("VOWIFI_RTP_START", 20000)
	rtpEnd := envInt("VOWIFI_RTP_END", 20099)
	singBoxBin := envStr("VOWIFI_SING_BOX_BIN", "")
	lpacBin := envStr("VOWIFI_LPAC_BIN", "")
	adminPass := os.Getenv("VOWIFI_ADMIN_PASSWORD")
	version := envStr("VOWIFI_VERSION", "0.1.0")

	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		logger.Error("create data dir failed", "dir", dataDir, "error", err)
		os.Exit(1)
	}
	store.SetConcatDecoder(mobilecore.DecodeConcatUserData)
	dbPath := filepath.Join(dataDir, "vowifi-gw.db")
	st, err := store.Open(dbPath)
	if err != nil {
		logger.Error("open sqlite failed", "path", dbPath, "error", err)
		os.Exit(1)
	}
	defer func() { _ = st.Close() }()

	if savedAdv, _ := st.GetSetting("sip_advertise_ip"); savedAdv != "" && sipAdvIP == "" {
		sipAdvIP = savedAdv
	}

	pcscSvc := pcsc.New()
	pxMgr := proxy.NewManager(st, dataDir, singBoxBin, logger)
	if err := pxMgr.Reload(); err != nil {
		logger.Warn("initial sing-box reload warning", "error", err)
	}
	defer func() { _ = pxMgr.Close() }()

	gwMgr := gateway.NewManager(st, pcscSvc, pxMgr, logger)
	defer func() { _ = gwMgr.Close() }()

	esimMgr := esim.NewManager(pcscSvc, pxMgr, gwMgr, lpacBin, logger)

	sipSrv, err := sipbridge.NewServer(sipbridge.Config{
		ListenPort:  sipPort,
		AdvertiseIP: sipAdvIP,
		RTPStart:    rtpStart,
		RTPEnd:      rtpEnd,
		UserAgent:   "vowifi-gw/" + version,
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
		ListenAddr:      listenAddr,
		Version:         version,
		AdminPassword:   adminPass,
		SIPPort:         sipSrv.ListenPort(),
		SIPAdvertise:    sipAdvIP,
		SIPAdvertiseEnv: sipAdvEnv,
		RTPStart:        rtpStart,
		RTPEnd:          rtpEnd,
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
		"listen", listenAddr,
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
