package sdnotify

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func listen(t *testing.T) (*net.UnixConn, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "notify.sock")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, path
}

func read(t *testing.T, conn *net.UnixConn) string {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return string(buf[:n])
}

func TestNotifyWithoutSystemdIsNoop(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	if sent, err := Notify("READY=1"); sent || err != nil {
		t.Fatalf("sent=%v err=%v", sent, err)
	}
}

func TestNotifyAndWatchdog(t *testing.T) {
	conn, path := listen(t)
	t.Setenv("NOTIFY_SOCKET", path)
	if sent, err := Notify("READY=1"); !sent || err != nil {
		t.Fatalf("sent=%v err=%v", sent, err)
	}
	if got := read(t, conn); got != "READY=1" {
		t.Fatalf("got %q", got)
	}
	t.Setenv("WATCHDOG_USEC", "40000") // 40ms
	t.Setenv("WATCHDOG_PID", strconv.Itoa(os.Getpid()))
	if WatchdogInterval() != 40*time.Millisecond {
		t.Fatalf("interval %v", WatchdogInterval())
	}
	ctx, cancel := context.WithCancel(context.Background())
	healthy := make(chan error, 100)
	go Watchdog(ctx, func(context.Context) error {
		select {
		case err := <-healthy:
			return err
		default:
			return nil
		}
	}, nil)
	if got := read(t, conn); got != "WATCHDOG=1" {
		t.Fatalf("got %q", got)
	}
	cancel()
	// Unhealthy: the ping is withheld and the error reported.
	conn2, path2 := listen(t)
	t.Setenv("NOTIFY_SOCKET", path2)
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	var failures atomic.Int32
	go Watchdog(ctx, func(context.Context) error { return errors.New("db wedged") }, func(error) { failures.Add(1) })
	_ = conn2.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	if n, err := conn2.Read(make([]byte, 64)); err == nil {
		t.Fatalf("unhealthy daemon pinged the watchdog (%d bytes)", n)
	}
	if failures.Load() == 0 {
		t.Fatal("health failure not reported")
	}
	t.Setenv("WATCHDOG_PID", "1")
	if WatchdogInterval() != 0 {
		t.Fatal("watchdog meant for another pid")
	}
}
