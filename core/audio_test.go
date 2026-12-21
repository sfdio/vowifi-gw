package mobilecore

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/core/internal/vowifi/imscore"
)

func TestAudioBindingDoesNotCrossCalls(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	e := &Engine{}
	defer e.closeAudioLocked()
	call := imscore.CallState{State: "incoming", CallID: "call-1"}
	e.syncAudio(call)
	first := e.audioEpoch
	frame := make([]byte, 320)
	if first == 0 || e.WriteCallPCM(first, frame) != nil {
		t.Fatal("binding unavailable during ringing")
	}
	call.State, call.AudioPort, call.AudioToken = "active", peer.LocalAddr().(*net.UDPAddr).Port, "example"
	e.syncAudio(call)
	if e.audioEpoch != first {
		t.Fatal("answer changed audio binding")
	}
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	if _, _, err := peer.ReadFromUDP(buf); err != nil {
		t.Fatal(err)
	}
	frame[319] = 42
	if err := e.WriteCallPCM(first, frame); err != nil {
		t.Fatal(err)
	}
	if n, _, err := peer.ReadFromUDP(buf); err != nil || n != len("example")+1+320 || buf[n-1] != 42 {
		t.Fatalf("missing live audio: n=%d err=%v", n, err)
	}
	call.State = "ended"
	e.syncAudio(call)
	if !errors.Is(e.WriteCallPCM(first, frame), errAudioCallChanged) {
		t.Fatal("ended call still accepts frames")
	}
	call.State = "active" // even a reused SIP ID and port must get a new binding
	e.syncAudio(call)
	if e.audioEpoch == first || !errors.Is(e.WriteCallPCM(first, frame), errAudioCallChanged) {
		t.Fatal("old uplink was inherited")
	}
	if _, err := e.ReadCallPCM(first); !errors.Is(err, errAudioCallChanged) {
		t.Fatal("old downlink was inherited")
	}
	second := e.audioEpoch
	call.CallID = "call-2" // an end event need not have been observed
	e.syncAudio(call)
	if second == e.audioEpoch || !errors.Is(e.WriteCallPCM(second, frame), errAudioCallChanged) {
		t.Fatal("new call reused a previous binding")
	}
}
