package main

import (
	"context"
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

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	listenAddr := envStr("VOWIFI_LISTEN_ADDR", ":8090")
	dataDir := envStr("VOWIFI_DATA_DIR", "/data")
	sipPort := envInt("VOWIFI_SIP_PORT", 5068)
	sipAdvIP := envStr("VOWIFI_SIP_ADVERTISE_IP", "")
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
		ListenAddr:    listenAddr,
		Version:       version,
		AdminPassword: adminPass,
		SIPPort:       sipSrv.ListenPort(),
		SIPAdvertise:  sipAdvIP,
		RTPStart:      rtpStart,
		RTPEnd:        rtpEnd,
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
