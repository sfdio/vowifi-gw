package imscore

import (
	"net"
	"strings"
	"testing"
)

// TestOfferAdvertisesAMRExactlyWhenBuilt mirrors how the engine configures
// the service (DisableAMR: !AMRNBAvailable()): AMR is offered after the
// preferred PCMA only when the codec is compiled in.
func TestOfferAdvertisesAMRExactlyWhenBuilt(t *testing.T) {
	runtime := newCallRuntime(&Service{cfg: Config{LocalIP: net.ParseIP("192.0.2.1"), DisableAMR: !AMRNBAvailable()}})
	runtime.state.Direction = "outgoing"
	sdp := string(runtime.localSDP(12345))
	if got := strings.Contains(sdp, "AMR/8000"); got != AMRNBAvailable() {
		t.Fatalf("AMR offered=%v, codec built=%v\n%s", got, AMRNBAvailable(), sdp)
	}
	if AMRNBAvailable() && !strings.Contains(sdp, "RTP/AVP 8 97 101") {
		t.Fatalf("PCMA must stay preferred ahead of AMR: %s", sdp)
	}
}
