package imscore

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/emiago/sipgo/sip"
	"github.com/icholy/digest"
	"github.com/sfdio/vowifi-gw/core/internal/vowifi/sim"
)

func TestAKAResultFromChallengeAcceptsReferenceBase64Nonce(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	provider := &recordingAKAProvider{}
	_, err := akaResultFromChallenge(provider, &digest.Challenge{
		Nonce: base64.StdEncoding.EncodeToString(raw), Algorithm: "AKAv1-MD5",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(provider.rand, raw[:16]) || !bytes.Equal(provider.autn, raw[16:]) {
		t.Fatal("RAND/AUTN were not split from the Base64 nonce")
	}
}

type recordingAKAProvider struct{ rand, autn []byte }

func (p *recordingAKAProvider) CalculateAKA(rand, autn []byte) (sim.AKAResult, error) {
	p.rand = append([]byte(nil), rand...)
	p.autn = append([]byte(nil), autn...)
	return sim.AKAResult{RES: []byte{1}, CK: make([]byte, 16), IK: make([]byte, 16)}, nil
}

func TestComputeAKAAuthRejectsOrdinaryMD5LikeReference(t *testing.T) {
	req := sip.NewRequest(sip.REGISTER, sip.Uri{Scheme: "sip", Host: "ims.mnc033.mcc234.3gppnetwork.org"})
	chal := &digest.Challenge{
		Realm:     "ims.mnc030.mcc234.3gppnetwork.org",
		Nonce:     "DDE7E3ACFD6B8C6A000000004D3F2B1A",
		Algorithm: "MD5",
		QOP:       []string{"auth"},
	}
	_, _, err := computeAKAAuth(Config{
		IMSI:      "234330000000000",
		PrivateID: "234330000000000@ims.mnc033.mcc234.3gppnetwork.org",
	}, chal, req)
	if err == nil || !strings.Contains(err.Error(), "ordinary MD5") {
		t.Fatalf("computeAKAAuth() error = %v", err)
	}
}

type fakeISIMAKAProvider struct {
	isimCalled bool
	usimCalled bool
	isimErr    error
	isimRes    sim.AKAResult
	usimRes    sim.AKAResult
}

func (f *fakeISIMAKAProvider) CalculateAKA(_, _ []byte) (sim.AKAResult, error) {
	f.usimCalled = true
	return f.usimRes, nil
}

func (f *fakeISIMAKAProvider) CalculateISIMAKA(_, _ []byte) (sim.AKAResult, error) {
	f.isimCalled = true
	return f.isimRes, f.isimErr
}

func TestAKAResultFromChallengePrefersISIMWithUSIMFallback(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	chal := &digest.Challenge{
		Nonce:     base64.StdEncoding.EncodeToString(raw),
		Algorithm: "AKAv1-MD5",
	}
	isimOK := sim.AKAResult{RES: []byte{0xAA}, CK: make([]byte, 16), IK: make([]byte, 16)}
	usimOK := sim.AKAResult{RES: []byte{0xBB}, CK: make([]byte, 16), IK: make([]byte, 16)}
	autsRes := sim.AKAResult{AUTS: bytes.Repeat([]byte{0xCC}, 14)}

	t.Run("isim_success", func(t *testing.T) {
		p := &fakeISIMAKAProvider{isimRes: isimOK, usimRes: usimOK}
		res, err := akaResultFromChallenge(p, chal)
		if err != nil || !p.isimCalled || p.usimCalled || !bytes.Equal(res.RES, []byte{0xAA}) {
			t.Fatalf("got res=%v err=%v isim=%v usim=%v", res, err, p.isimCalled, p.usimCalled)
		}
	})

	t.Run("isim_unavailable_falls_back_to_usim", func(t *testing.T) {
		p := &fakeISIMAKAProvider{isimErr: sim.ErrISIMUnavailable, usimRes: usimOK}
		res, err := akaResultFromChallenge(p, chal)
		if err != nil || !p.isimCalled || !p.usimCalled || !bytes.Equal(res.RES, []byte{0xBB}) {
			t.Fatalf("got res=%v err=%v isim=%v usim=%v", res, err, p.isimCalled, p.usimCalled)
		}
	})

	t.Run("isim_9862_falls_back_to_usim", func(t *testing.T) {
		p := &fakeISIMAKAProvider{isimErr: errors.New("SIM status 9862"), usimRes: usimOK}
		res, err := akaResultFromChallenge(p, chal)
		if err != nil || !p.isimCalled || !p.usimCalled || !bytes.Equal(res.RES, []byte{0xBB}) {
			t.Fatalf("got res=%v err=%v isim=%v usim=%v", res, err, p.isimCalled, p.usimCalled)
		}
	})

	t.Run("isim_sync_failure_no_fallback", func(t *testing.T) {
		p := &fakeISIMAKAProvider{isimRes: autsRes, isimErr: sim.ErrSyncFailure, usimRes: usimOK}
		res, err := akaResultFromChallenge(p, chal)
		if !errors.Is(err, sim.ErrSyncFailure) || !p.isimCalled || p.usimCalled || len(res.AUTS) != 14 {
			t.Fatalf("got res=%v err=%v isim=%v usim=%v", res, err, p.isimCalled, p.usimCalled)
		}
	})
}
