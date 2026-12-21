// Command vowifid is a personal Linux VoWiFi gateway: it drives the
// NekokoLPA2-derived core with a SIM in a PC/SC reader or a Quectel modem and
// serves a small web panel / JSON API for SMS, calls and call audio.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/apdu"
	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/egress"
	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/notify"
	"github.com/sfdio/vowifi-gw/internal/sdnotify"
	"github.com/sfdio/vowifi-gw/internal/store"
	"github.com/sfdio/vowifi-gw/internal/web"
)

var version = "dev"

func main() {
	configPath := flag.String("config", "/etc/vowifid/config.yaml", "path to the YAML configuration")
	showVersion := flag.Bool("version", false, "print version and exit")
	check := flag.Bool("check", false, "validate the configuration and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("vowifid %s (pcsc=%v amr-nb=%v amr-wb=%v)\n", version, apdu.PCSCAvailable, mobilecore.AMRNBAvailable(), mobilecore.AMRWBEnabled())
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(*configPath, *check, log); err != nil {
		log.Error("vowifid stopped", "error", err)
		os.Exit(1)
	}
}

func run(configPath string, checkOnly bool, log *slog.Logger) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	for _, key := range cfg.SMS.DeprecatedKeys() {
		log.Warn("deprecated configuration key has no effect (multipart SMS now follow the Android reassembly model); remove it", "key", key)
	}
	for _, sim := range cfg.SIMs {
		if sim.Transport.Type == "pcsc" && !apdu.PCSCAvailable {
			return fmt.Errorf("sim %s uses pcsc but this binary was built without -tags pcsc", sim.ID)
		}
	}
	if err := egress.Validate(cfg); err != nil {
		return err
	}
	if checkOnly {
		fmt.Println("configuration OK")
		return nil
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "vowifid.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	notifier, err := notify.New(cfg.Notify, st.DB(), log)
	if err != nil {
		return err
	}
	defer notifier.Close()
	notifier.SetBodySource(gateway.BodySource(st))

	lib, err := egress.NewLibrary(cfg.Proxies, cfg.DataDir, log)
	if err != nil {
		return err
	}
	egressFor := func(sim config.SIM) gateway.Egress {
		if sim.Egress == nil {
			return nil
		}
		e, err := egress.New(sim, cfg, lib, log)
		if err != nil {
			// Validated above; unreachable short of a bug. Fail closed.
			panic(err)
		}
		return e
	}

	sims := map[string]web.SIM{}
	order := make([]string, 0, len(cfg.SIMs))
	sessions := make([]*gateway.Session, 0, len(cfg.SIMs))
	for _, simCfg := range cfg.SIMs {
		session := gateway.NewSession(simCfg, gateway.Deps{Store: st, Notify: notifier, Log: log, Egress: egressFor, ConcatTimeout: cfg.SMS.ConcatTimeout, Recovery: cfg.Recovery, Health: cfg.Health})
		sessions = append(sessions, session)
		sims[simCfg.ID] = session
		order = append(order, simCfg.ID)
	}
	defer func() {
		for _, session := range sessions {
			if err := session.Close(); err != nil {
				log.Warn("session stop", "sim", session.ID, "error", err)
			}
		}
	}()
	// Start in the background: bringing up an egress (sing-box, node
	// selection, health check) can take a while and must not delay the panel.
	for _, session := range sessions {
		if session.AutoStart() {
			go func() {
				if err := session.Start(); err != nil {
					log.Warn("session start failed", "sim", session.ID, "error", err)
				}
			}()
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if !cfg.Backup.Disabled {
		go st.RunBackups(ctx, filepath.Join(cfg.DataDir, "backups"), cfg.Backup.Interval, cfg.Backup.Keep, log)
	}
	// systemd Type=notify / WatchdogSec: no-ops outside systemd. The watchdog
	// ping is withheld while the database does not answer.
	go sdnotify.Watchdog(ctx, st.Ping, func(err error) { log.Warn("watchdog health check failed", "error", err) })
	if _, err := sdnotify.Notify("READY=1"); err != nil {
		log.Warn("sd_notify READY failed", "error", err)
	}
	defer func() { _, _ = sdnotify.Notify("STOPPING=1") }()
	if cfg.Web.TLSCert == "" && cfg.Web.TLSEnabled() {
		certPath, keyPath, fp, err := web.EnsureSelfSigned(filepath.Join(cfg.DataDir, "tls"), cfg.Web.Listen)
		if err != nil {
			return fmt.Errorf("web: self-signed certificate: %w", err)
		}
		cfg.Web.TLSCert, cfg.Web.TLSKey = certPath, keyPath
		log.Info("web panel uses a self-signed certificate; check this fingerprint when the browser warns", "sha256", fp)
	}
	handler := web.New(cfg.Web, sims, order, st, log).WithNotifications(notifier)
	err = web.ListenAndServe(ctx, cfg.Web, handler, log)
	if err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}
