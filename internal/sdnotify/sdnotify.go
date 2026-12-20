// Package sdnotify implements the systemd notify protocol (sd_notify(3))
// without cgo or libsystemd: READY=1, STOPPING=1 and WATCHDOG=1 datagrams to
// $NOTIFY_SOCKET. Outside systemd (no NOTIFY_SOCKET) every call is a no-op.
package sdnotify

import (
	"context"
	"net"
	"os"
	"strconv"
	"time"
)

// Notify sends state (e.g. "READY=1") to the service manager. It reports
// false, nil when not running under a notify-capable manager.
func Notify(state string) (bool, error) {
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return false, nil
	}
	if socket[0] == '@' { // abstract namespace
		socket = "\x00" + socket[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(state)); err != nil {
		return false, err
	}
	return true, nil
}

// WatchdogInterval returns the WatchdogSec= period systemd set for this
// process (WATCHDOG_USEC, honouring WATCHDOG_PID), or 0 when disabled.
func WatchdogInterval() time.Duration {
	usec, err := strconv.ParseInt(os.Getenv("WATCHDOG_USEC"), 10, 64)
	if err != nil || usec <= 0 {
		return 0
	}
	if pid := os.Getenv("WATCHDOG_PID"); pid != "" && pid != strconv.Itoa(os.Getpid()) {
		return 0
	}
	return time.Duration(usec) * time.Microsecond
}

// Watchdog pings WATCHDOG=1 every half interval while healthy reports nil,
// until ctx ends. A failing health check withholds the ping, so systemd
// restarts a wedged daemon (Restart=on-failure / on-watchdog). It returns at
// once when the watchdog is not enabled.
func Watchdog(ctx context.Context, healthy func(context.Context) error, onError func(error)) {
	interval := WatchdogInterval()
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval / 2)
	defer ticker.Stop()
	for {
		check, cancel := context.WithTimeout(ctx, interval/4)
		err := healthy(check)
		cancel()
		if err == nil {
			_, err = Notify("WATCHDOG=1")
		}
		if err != nil && onError != nil {
			onError(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
