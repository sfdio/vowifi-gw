package egress

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// tailBuffer keeps the last bytes a child wrote, for error messages.
type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = append([]byte(nil), t.buf[len(t.buf)-t.max:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.buf))
}

// child supervises one proxy-core process. It restarts the process with
// exponential backoff when it exits unexpectedly, until Stop is called.
type child struct {
	name    string // "sing-box" or "xray", for logs
	bin     string
	args    []string
	port    int // local port the child must open
	log     *slog.Logger
	onExit  func(error) // called (without locks held) after each unexpected exit
	backoff func(attempt int) time.Duration

	mu       sync.Mutex
	cmd      *exec.Cmd
	exited   chan struct{}
	stopped  bool
	restarts int
	tail     *tailBuffer
	done     chan struct{}
}

// restartBackoff is the delay before restart attempt n (tests shorten it).
var restartBackoff = defaultBackoff

func defaultBackoff(attempt int) time.Duration {
	d := time.Second << min(attempt, 6) // 1s .. 64s
	return min(d, time.Minute)
}

// start launches the process and waits until its port accepts connections.
func (c *child) start(ctx context.Context) error {
	c.mu.Lock()
	if c.done == nil {
		c.done = make(chan struct{})
	}
	if c.backoff == nil {
		c.backoff = restartBackoff
	}
	c.mu.Unlock()
	if err := c.spawn(); err != nil {
		return err
	}
	if err := c.waitReady(ctx, 10*time.Second); err != nil {
		c.stop()
		return err
	}
	go c.supervise()
	return nil
}

func (c *child) spawn() error {
	cmd := exec.Command(c.bin, c.args...)
	tail := &tailBuffer{max: 2048}
	cmd.Stdout, cmd.Stderr = tail, tail
	cmd.SysProcAttr = childSysProcAttr()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", c.name, err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		_ = cmd.Process.Kill()
		<-exited
		return errors.New("stopped")
	}
	c.cmd, c.exited, c.tail = cmd, exited, tail
	c.mu.Unlock()
	return nil
}

func (c *child) waitReady(ctx context.Context, timeout time.Duration) error {
	c.mu.Lock()
	exited, tail := c.exited, c.tail
	c.mu.Unlock()
	deadline := time.Now().Add(timeout)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(c.port))
	for {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		select {
		case <-exited:
			return fmt.Errorf("%s exited before opening 127.0.0.1:%d: %s", c.name, c.port, firstLine(tail.String(), "no output"))
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not open 127.0.0.1:%d within %s", c.name, c.port, timeout)
		}
	}
}

func firstLine(text, fallback string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return fallback
	}
	lines := strings.Split(text, "\n")
	// The last line is usually the fatal one.
	line := strings.TrimSpace(lines[len(lines)-1])
	if len(line) > 300 {
		line = line[:300]
	}
	return line
}

func (c *child) supervise() {
	attempt := 0
	for {
		c.mu.Lock()
		exited, done := c.exited, c.done
		c.mu.Unlock()
		startedAt := time.Now()
		select {
		case <-done:
			return
		case <-exited:
		}
		c.mu.Lock()
		if c.stopped {
			c.mu.Unlock()
			return
		}
		c.restarts++
		detail := firstLine(c.tail.String(), "no output")
		c.mu.Unlock()
		if time.Since(startedAt) > 2*time.Minute {
			attempt = 0
		}
		err := fmt.Errorf("%s exited: %s", c.name, detail)
		c.log.Warn("proxy core exited; restarting", "core", c.name, "detail", detail, "attempt", attempt+1)
		if c.onExit != nil {
			c.onExit(err)
		}
		for {
			select {
			case <-done:
				return
			case <-time.After(c.backoff(attempt)):
			}
			attempt++
			if err := c.spawn(); err != nil {
				c.log.Warn("proxy core restart failed", "core", c.name, "error", err)
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			err := c.waitReady(ctx, 10*time.Second)
			cancel()
			if err != nil {
				c.log.Warn("proxy core restart failed", "core", c.name, "error", err)
				c.kill()
				continue
			}
			c.log.Info("proxy core restarted", "core", c.name)
			if c.onExit != nil {
				c.onExit(nil) // back up
			}
			break
		}
	}
}

func (c *child) kill() {
	c.mu.Lock()
	cmd, exited := c.cmd, c.exited
	c.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		<-exited
	}
}

// stop terminates the child and its supervision for good.
func (c *child) stop() {
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return
	}
	c.stopped = true
	if c.done != nil {
		close(c.done)
	}
	c.mu.Unlock()
	c.kill()
}

func (c *child) running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.exited == nil || c.stopped {
		return false
	}
	select {
	case <-c.exited:
		return false
	default:
		return true
	}
}

func (c *child) restartCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.restarts
}

// freeLoopbackPort asks the kernel for a free 127.0.0.1 port that is free
// for both TCP and UDP (the SOCKS inbound uses both).
func freeLoopbackPort() (int, error) {
	for range 20 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := l.Addr().(*net.TCPAddr).Port
		u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		_ = l.Close()
		if err == nil {
			_ = u.Close()
			return port, nil
		}
	}
	return 0, errors.New("no free loopback port")
}
