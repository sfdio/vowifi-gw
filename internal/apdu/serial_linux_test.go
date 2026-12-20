//go:build linux

package apdu

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestOpenSerialOnPTY runs the AT transport over a real pseudo-terminal so the
// raw termios configuration is exercised, with the test acting as the modem.
func TestOpenSerialOnPTY(t *testing.T) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no /dev/ptmx: %v", err)
	}
	defer master.Close()
	fd := int(master.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Skipf("unlockpt: %v", err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Skipf("ptsname: %v", err)
	}
	port, err := OpenSerial(fmt.Sprintf("/dev/pts/%d", n), 115200)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 256)
		pending := ""
		for {
			k, err := master.Read(buf)
			if err != nil {
				return
			}
			pending += string(buf[:k])
			for {
				i := strings.IndexByte(pending, '\r')
				if i < 0 {
					break
				}
				cmd := pending[:i]
				pending = pending[i+1:]
				switch cmd {
				case "ATE0":
					_, _ = master.WriteString("\r\nOK\r\n")
				case `AT+CSIM=10,"00B0000002"`:
					_, _ = master.WriteString("\r\n+CSIM: 8,\"12349000\"\r\n\r\nOK\r\n")
				default:
					_, _ = master.WriteString("\r\nERROR\r\n")
				}
			}
		}
	}()
	at, err := NewATTransport(context.Background(), port, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer at.Close()
	response, err := Exchange(context.Background(), at, []byte{0x00, 0xb0, 0x00, 0x00, 0x02})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%X", response) != "12349000" {
		t.Fatalf("response=%X", response)
	}
}
