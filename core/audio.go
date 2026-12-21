package mobilecore

import (
	"errors"
	"net"
	"time"

	"github.com/sfdio/vowifi-gw/core/internal/vowifi/imscore"
	"github.com/sfdio/vowifi-gw/internal/pcm16"
)

var errAudioCallChanged = errors.New("audio call ended or changed")

func (e *Engine) closeAudioLocked() {
	e.audioCallID = ""
	e.closeAudioSocketLocked()
}

func (e *Engine) closeAudioSocketLocked() {
	if e.audio != nil {
		_ = e.audio.Close()
	}
	e.audio = nil
	e.audioPort = 0
	e.audioToken = ""
}

func (e *Engine) syncAudio(call imscore.CallState) {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch call.State {
	case "incoming", "outgoing", "early", "connecting", "active":
	default:
		e.closeAudioLocked()
		return
	}
	// A SIP dialog can change media ports. Keep its binding across those
	// changes, but invalidate it even if a later call reuses the same port.
	if call.CallID != e.audioCallID {
		e.closeAudioLocked()
		e.audioCallID = call.CallID
		e.audioEpoch++
	}
	if call.AudioPort == 0 || call.AudioToken == "" {
		e.closeAudioSocketLocked()
		return
	}
	if e.audioPort == call.AudioPort && e.audioToken == call.AudioToken && e.audio != nil {
		return
	}
	e.closeAudioSocketLocked()
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: call.AudioPort})
	if err != nil {
		return
	}
	e.audio, e.audioPort, e.audioToken = conn, call.AudioPort, call.AudioToken
	// Establish the return address even during receive-only early media.
	frame := append([]byte(call.AudioToken+"\x00"), make([]byte, 320)...)
	_, _ = conn.Write(frame)
}

// WritePCM accepts exactly one 20 ms little-endian signed16 mono 8 kHz frame.
func (e *Engine) WritePCM(pcm []byte) error {
	if len(pcm) != pcm16.Narrow {
		return errors.New("PCM frame must contain 160 signed16 samples")
	}
	return e.WriteCallPCM(0, pcm)
}

// WriteCallPCM pins the socket and call together under mu. Epoch zero keeps
// the original unbound PCM API for native hosts and legacy WebSocket clients.
func (e *Engine) WriteCallPCM(epoch int64, pcm []byte) error {
	if len(pcm) != pcm16.Narrow && len(pcm) != pcm16.Wide {
		return errors.New("PCM frame must contain 160 or 320 signed16 samples")
	}
	e.mu.Lock()
	if epoch != 0 && (epoch != e.audioEpoch || e.audioCallID == "") {
		e.mu.Unlock()
		return errAudioCallChanged
	}
	conn, token := e.audio, e.audioToken
	e.mu.Unlock()
	if conn == nil {
		if epoch != 0 {
			return nil // still ringing or waiting for media, never queue these samples
		}
		return errors.New("call audio is not ready")
	}
	_, err := conn.Write(append([]byte(token+"\x00"), pcm...))
	return err
}

// ReadPCM returns one 320-byte PCM frame, or nil after 500 ms / teardown.
// The host calls this on a dedicated worker, never its audio callback.
func (e *Engine) ReadPCM() []byte {
	pcm, _ := e.ReadCallPCM(0)
	return pcm16.Convert(pcm, pcm16.Narrow)
}

// ReadCallPCM stops a bound client before it can read another call's media.
func (e *Engine) ReadCallPCM(epoch int64) ([]byte, error) {
	e.audioReadMu.Lock()
	defer e.audioReadMu.Unlock()
	e.mu.Lock()
	if epoch != 0 && (epoch != e.audioEpoch || e.audioCallID == "") {
		e.mu.Unlock()
		return nil, errAudioCallChanged
	}
	conn, token := e.audio, e.audioToken
	e.mu.Unlock()
	if conn == nil {
		time.Sleep(20 * time.Millisecond)
		return nil, nil
	}
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buffer := make([]byte, 1024)
	n, err := conn.Read(buffer)
	if err != nil {
		return nil, nil
	}
	prefix := token + "\x00"
	size := n - len(prefix)
	if (size != pcm16.Narrow && size != pcm16.Wide) || string(buffer[:len(prefix)]) != prefix {
		return nil, nil
	}
	return append([]byte(nil), buffer[len(prefix):n]...), nil
}
