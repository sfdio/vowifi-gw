package apdu

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ATTransport exchanges APDUs through a modem AT port with AT+CSIM
// (3GPP TS 27.007 8.17), e.g. Quectel EC20/EC25 on /dev/ttyUSB2.
type ATTransport struct {
	port    io.ReadWriteCloser
	timeout time.Duration
	// StripLe removes the Le byte of case-4 APDUs for modems that pass
	// commands to a T=0 card verbatim.
	StripLe bool

	mu     sync.Mutex
	lines  chan string
	done   chan struct{}
	closed bool
	rerr   error
}

// NewATTransport starts reading port and disables command echo.
func NewATTransport(ctx context.Context, port io.ReadWriteCloser, timeout time.Duration) (*ATTransport, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	t := &ATTransport{port: port, timeout: timeout, lines: make(chan string, 64), done: make(chan struct{})}
	go t.readLoop()
	if _, err := t.command(ctx, "ATE0"); err != nil {
		_ = t.Close()
		return nil, fmt.Errorf("apdu: modem did not answer ATE0: %w", err)
	}
	return t, nil
}

func (t *ATTransport) readLoop() {
	defer close(t.done)
	scanner := bufio.NewScanner(t.port)
	scanner.Buffer(make([]byte, 4096), 64*1024)
	scanner.Split(splitATLines)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		select {
		case t.lines <- line:
		default: // nobody is waiting; drop unsolicited output
		}
	}
	t.mu.Lock()
	t.rerr = scanner.Err()
	if t.rerr == nil {
		t.rerr = io.EOF
	}
	t.mu.Unlock()
}

// splitATLines splits on CR or LF.
func splitATLines(data []byte, atEOF bool) (int, []byte, error) {
	for i, b := range data {
		if b == '\r' || b == '\n' {
			return i + 1, data[:i], nil
		}
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

func (t *ATTransport) drain() {
	for {
		select {
		case <-t.lines:
		default:
			return
		}
	}
}

// command writes one AT command and returns the information lines before the
// final result code. Unsolicited result codes and command echo are skipped.
func (t *ATTransport) command(ctx context.Context, cmd string) ([]string, error) {
	t.mu.Lock()
	closed := t.closed
	t.mu.Unlock()
	if closed {
		return nil, errors.New("apdu: AT port closed")
	}
	t.drain()
	if _, err := io.WriteString(t.port, cmd+"\r"); err != nil {
		return nil, fmt.Errorf("apdu: write AT port: %w", err)
	}
	timer := time.NewTimer(t.timeout)
	defer timer.Stop()
	var info []string
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			return nil, errors.New("apdu: AT command timed out")
		case <-t.done:
			t.mu.Lock()
			err := t.rerr
			t.mu.Unlock()
			return nil, fmt.Errorf("apdu: AT port closed: %w", err)
		case line := <-t.lines:
			switch {
			case line == "OK":
				return info, nil
			case line == "ERROR":
				return nil, errors.New("apdu: modem returned ERROR")
			case strings.HasPrefix(line, "+CME ERROR:"):
				return nil, fmt.Errorf("apdu: modem returned %s", line)
			case line == cmd, strings.HasPrefix(line, "AT"):
				// command echo
			default:
				info = append(info, line)
			}
		}
	}
}

// FormatCSIM builds the AT+CSIM command for an APDU.
func FormatCSIM(command []byte) string {
	h := strings.ToUpper(hex.EncodeToString(command))
	return fmt.Sprintf("AT+CSIM=%d,\"%s\"", len(h), h)
}

// ParseCSIM decodes a "+CSIM: <length>,\"<response>\"" line.
func ParseCSIM(line string) ([]byte, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(line), "+CSIM:")
	if !ok {
		return nil, errors.New("apdu: not a +CSIM response")
	}
	lengthText, value, ok := strings.Cut(strings.TrimSpace(rest), ",")
	if !ok {
		return nil, errors.New("apdu: malformed +CSIM response")
	}
	length, err := strconv.Atoi(strings.TrimSpace(lengthText))
	if err != nil {
		return nil, errors.New("apdu: malformed +CSIM length")
	}
	value = strings.Trim(strings.TrimSpace(value), `"`)
	if length != len(value) {
		return nil, errors.New("apdu: +CSIM length does not match response")
	}
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) < 2 {
		return nil, errors.New("apdu: +CSIM response is not a status-terminated APDU")
	}
	return raw, nil
}

func (t *ATTransport) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	if t.StripLe {
		command = StripCase4Le(command)
	}
	info, err := t.command(ctx, FormatCSIM(command))
	if err != nil {
		return nil, err
	}
	for _, line := range info {
		if strings.HasPrefix(line, "+CSIM:") {
			return ParseCSIM(line)
		}
	}
	return nil, errors.New("apdu: modem returned no +CSIM response")
}

func (t *ATTransport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	t.mu.Unlock()
	return t.port.Close()
}
