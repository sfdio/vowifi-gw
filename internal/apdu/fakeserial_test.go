package apdu

import (
	"io"
	"strings"
	"sync"
)

// fakeSerial is an in-memory AT port: every CR-terminated command written
// by the host is passed to handle, whose reply is queued for reading.
type fakeSerial struct {
	handle func(cmd string) string
	mu     sync.Mutex
	buf    strings.Builder
	pr     *io.PipeReader
	pw     *io.PipeWriter
}

func newFakeSerial(handle func(cmd string) string) *fakeSerial {
	pr, pw := io.Pipe()
	return &fakeSerial{handle: handle, pr: pr, pw: pw}
}

func (f *fakeSerial) Read(p []byte) (int, error) { return f.pr.Read(p) }

func (f *fakeSerial) Write(p []byte) (int, error) {
	f.mu.Lock()
	f.buf.Write(p)
	pending := f.buf.String()
	var commands []string
	for {
		i := strings.IndexByte(pending, '\r')
		if i < 0 {
			break
		}
		commands = append(commands, pending[:i])
		pending = pending[i+1:]
	}
	f.buf.Reset()
	f.buf.WriteString(pending)
	f.mu.Unlock()
	for _, cmd := range commands {
		if reply := f.handle(cmd); reply != "" {
			go func(reply string) { _, _ = f.pw.Write([]byte(reply)) }(reply)
		}
	}
	return len(p), nil
}

func (f *fakeSerial) Close() error {
	_ = f.pw.Close()
	return f.pr.Close()
}
