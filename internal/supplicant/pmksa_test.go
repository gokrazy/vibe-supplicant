package supplicant

import (
	"bytes"
	"encoding/hex"
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
)

// The values are from Python's hmac module.
func TestPMKID(t *testing.T) {
	pmk := make([]byte, pmkLen)
	for i := range pmk {
		pmk[i] = byte(i)
	}
	aa, spa := net.HardwareAddr{2, 0, 0, 0, 0, 0}, net.HardwareAddr{2, 0, 0, 0, 1, 0}
	for _, tt := range []struct {
		akm  *akm
		want string
	}{
		{akm8021X, "b617f9795933cb57e1dfa5a4e35980be"},
		{akm8021XSHA256, "101f50b954acbc60c51f8ae8f4b549ef"},
	} {
		got := pmkid(tt.akm, pmk, aa, spa)
		if diff := cmp.Diff(tt.want, hex.EncodeToString(got[:])); diff != "" {
			t.Errorf("pmkid(%s) mismatch (-want +got):\n%s", tt.akm.name, diff)
		}
	}
}

func TestWithPMKID(t *testing.T) {
	id := [pmkidLen]byte(bytes.Repeat([]byte{0xa5}, pmkidLen))
	other := []byte{elemRSNX, 1, 0x20}
	for _, tt := range []struct {
		name string
		ri   rsnInfo
	}{
		{"without a management cipher", rsnInfo{group: cipherCCMP, pairwise: []uint32{cipherCCMP}, akms: []uint32{akm8021X.suite}}},
		// The PMKIDs come before it.
		{"with a management cipher", rsnInfo{group: cipherCCMP, pairwise: []uint32{cipherCCMP}, akms: []uint32{akm8021XSHA256.suite}, capabilities: rsnCapMFPCapable | rsnCapMFPRequired, mgmt: cipherBIPCMAC}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rsne := marshalRSNE(&tt.ri)
			got := withPMKID(append(rsne, other...), id)
			n := 2 + int(got[1])
			// version, group, one pairwise cipher, one AKM, capabilities
			const fixed = 2 + 2 + 4 + 2 + 4 + 2 + 4 + 2
			want := append([]byte{1, 0}, id[:]...)
			if diff := cmp.Diff(want, got[fixed:fixed+len(want)]); diff != "" {
				t.Errorf("PMKID list mismatch (-want +got):\n%s", diff)
			}
			ri, err := parseRSNE(got[:n])
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(&tt.ri, ri, cmp.AllowUnexported(rsnInfo{})); diff != "" {
				t.Errorf("the rest of the RSN element changed (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(other, got[n:]); diff != "" {
				t.Errorf("the elements after it changed (-want +got):\n%s", diff)
			}
		})
	}
}

func TestOfferPMK(t *testing.T) {
	own := net.HardwareAddr{2, 0, 0, 0, 1, 0}
	bssid := net.HardwareAddr{2, 0, 0, 0, 0, 2}
	rsne := func(a *akm) []byte {
		return marshalRSNE(&rsnInfo{group: cipherCCMP, pairwise: []uint32{cipherCCMP}, akms: []uint32{a.suite}})
	}
	for _, tt := range []struct {
		name   string
		cached bool
		akm    *akm
		labor  labor
		wait   time.Duration
		want   bool
	}{
		// To another AP of the network than the one we authenticated through:
		// with OKC, it has the PMK, too.
		{name: "the last authentication's", cached: true, akm: akm8021X, want: true},
		{name: "none yet", akm: akm8021X},
		// The AP keeps a PMK for the AKM it was made with.
		{name: "the network now takes the other AKM", cached: true, akm: akm8021XSHA256},
		{name: "the network has a passphrase", cached: true, akm: akms[len(akms)-1]},
		{name: "too old", cached: true, akm: akm8021X, wait: pmksaLifetime},
		// It builds its own association request.
		{name: "the firmware joins", cached: true, akm: akm8021X, labor: labor{firmwareJoins: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := &conn{network: &network{}, logf: t.Logf}
				if tt.cached {
					c.pmksa = &pmksa{
						pmk:     bytes.Repeat([]byte{0x4d}, pmkLen),
						akm:     akm8021X,
						aa:      net.HardwareAddr{2, 0, 0, 0, 0, 1},
						expires: time.Now().Add(pmksaLifetime),
					}
				}
				time.Sleep(tt.wait)
				n := &negotiation{akm: tt.akm, own: rsne(tt.akm)}
				ap := &candidate{bss: &bss{bssid: bssid}, n: n}
				got := c.offerPMK(ap, own, tt.labor)
				if !tt.want {
					if got != nil || !bytes.Equal(ap.n.own, rsne(tt.akm)) {
						t.Errorf("offerPMK() = %v, our elements %x, want no offer", got, ap.n.own)
					}
					return
				}
				if got != c.pmksa {
					t.Errorf("offerPMK() = %v, want the cached PMK", got)
				}
				// The name is for the AP that we ask, not the one of then.
				if want := withPMKID(rsne(tt.akm), pmkid(tt.akm, c.pmksa.pmk, bssid, own)); !bytes.Equal(ap.n.own, want) {
					t.Errorf("our elements %x, want %x", ap.n.own, want)
				}
				// The next attempt starts from the elements without it.
				if !bytes.Equal(n.own, rsne(tt.akm)) {
					t.Errorf("the negotiation's elements changed: %x", n.own)
				}
			})
		})
	}
}

// startCached runs a session that offered the AP a cached PMK.
func startCached(t *testing.T, cached []byte) *eapTest {
	et := newEAPTest(t)
	et.s.cached = &pmksa{pmk: cached, akm: akm8021X, aa: et.ap.addr, expires: time.Now().Add(time.Hour)}
	et.s.hs.pmk = cached
	et.start(t.Context())
	et.connected()
	return et
}

// An AP that has the PMK we named starts the 4-way handshake right away.
func TestSessionPMKSA(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cached := bytes.Repeat([]byte{0x43}, pmkLen)
		et := startCached(t, cached)
		et.ap.pmk = cached
		et.handshake2()
		// We do not ask the AP to start EAP, which would start over.
		time.Sleep(time.Minute)
		et.wantCalls()
		if got := et.s.pmksa(); got != et.s.cached {
			t.Errorf("pmksa() = %+v, want the cached one, with the time it had left", got)
		}
		et.leave()
	})
}

// An AP that does not have the PMK starts EAP, as if we had named none.
func TestSessionPMKSAUnknown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		et := startCached(t, bytes.Repeat([]byte{0x43}, pmkLen))
		et.authenticate()
		eapAt := time.Now()
		et.frame(et.ap.message1())
		et.ap.receiveMessage2(et.lastSent())
		et.frame(et.ap.message3())
		et.wantCalls("send in clear", "send in clear", "send in clear", "send in clear", "pairwise key", "group key 1", "authorize")
		time.Sleep(time.Minute)

		got := et.s.pmksa()
		want := &pmksa{pmk: et.peer.msk[:pmkLen], akm: akm8021X, aa: et.ap.addr, expires: eapAt.Add(pmksaLifetime)}
		if diff := cmp.Diff(want, got, cmp.AllowUnexported(pmksa{}), cmp.Comparer(func(a, b *akm) bool { return a == b })); diff != "" {
			t.Errorf("pmksa() mismatch (-want +got):\n%s", diff)
		}
		et.enc = frameEncrypted
		et.leave()
	})
}

// message1Naming is the AP's message 1/4 with a PMKID KDE,
// as hostapd sends it with 802.1X.
func message1Naming(ap *testAP, pmk []byte) []byte {
	id := pmkid(ap.akm, pmk, ap.addr, ap.sta)
	m := ap.message(infoPairwise)
	m.Nonce = ap.anonce
	m.data = slices.Concat([]byte{elemVendor, byte(len(kdePMKID) + pmkidLen)}, kdePMKID, id[:])
	return m.marshal()
}

// An AP that starts EAP no longer has the PMK that we named.
// A message 1/4 then is not the AP's, unless it names that PMK:
// anyone can send an EAP packet, too.
func TestSessionPMKSAStale(t *testing.T) {
	cached := bytes.Repeat([]byte{0x43}, pmkLen)
	t.Run("the AP has it after all", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			et := startCached(t, cached)
			et.ap.pmk = cached
			et.request("garbage")
			et.wantCalls()

			et.frame(et.ap.message1())
			et.wantCalls()

			et.frame(message1Naming(et.ap, cached))
			et.ap.receiveMessage2(et.lastSent())
			et.frame(et.ap.message3())
			et.wantCalls("send in clear", "send in clear", "pairwise key", "group key 1", "authorize")
			et.enc = frameEncrypted

			// It need not name the PMK when it renews the pairwise key.
			et.ap.renewing = true
			et.frame(et.ap.message1())
			et.wantCalls("send")
			et.leave()
		})
	})
	t.Run("the AP authenticates us again", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			et := startCached(t, cached)
			et.request("identity?")
			et.request("our method")
			et.wantCalls("send in clear", "send in clear")
			et.frame(et.ap.message1())
			et.wantCalls()

			// Once EAP succeeded, its PMK answers, whatever message 1/4 names.
			et.request("success")
			et.frame(message1Naming(et.ap, cached))
			et.ap.receiveMessage2(et.lastSent())
			et.frame(et.ap.message3())
			et.wantCalls("send in clear", "send in clear", "pairwise key", "group key 1", "authorize")
			et.enc = frameEncrypted
			et.leave()
		})
	})
}

func TestSessionPMKSATimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		et := startCached(t, bytes.Repeat([]byte{0x43}, pmkLen))
		time.Sleep(eapHandshakeTimeout)
		et.wantExit("the 4-way handshake with the cached PMK did not complete in time", causeAP)
		// The AP may have waited for us to start EAP.
		synctest.Wait()
		want := []string{"send in clear", "send in clear", "send in clear", "disconnect 15"}
		if diff := cmp.Diff(want, et.drv.calls); diff != "" {
			t.Errorf("calls mismatch (-want +got):\n%s", diff)
		}
	})
}

// The PMK of an authentication whose certificate did not hold
// once the clock was right must not be offered again.
func TestSessionPMKSAExpiredCert(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		cert := testCert(t, now.Add(-time.Hour), now.Add(30*time.Minute))
		et := newEAPTest(t)
		et.peer.recheck = certRecheck(cert, now.Add(time.Hour))
		et.start(t.Context())
		et.connected()
		et.authenticate()
		et.frame(et.ap.message1())
		et.ap.receiveMessage2(et.lastSent())
		et.frame(et.ap.message3())
		time.Sleep(2 * time.Hour)
		et.wantExit("the RADIUS server's certificate, accepted while it was not, is not valid", causeAP)
		if got := et.s.pmksa(); got != nil {
			t.Errorf("pmksa() = %+v, want none", got)
		}
	})
}

func TestFinishedPMKSA(t *testing.T) {
	first, second := &pmksa{pmk: []byte{1}}, &pmksa{pmk: []byte{2}}
	for _, tt := range []struct {
		name string
		res  result
		want *pmksa
	}{
		{name: "a new authentication", res: result{authorized: true, pmksa: second}, want: second},
		{name: "the AP took the cached PMK", res: result{authorized: true, offeredPMK: true, pmksa: first}, want: first},
		// Whatever went wrong, the next attempt authenticates afresh.
		{name: "the attempt with the cached PMK failed", res: result{offeredPMK: true}, want: nil},
		{name: "no AP found", res: result{cause: causeNoAP}, want: first},
		{name: "an attempt without it failed", res: result{cause: causeAP}, want: first},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &conn{network: &network{pmksa: first}, avoids: make(map[string]time.Time), logf: t.Logf}
			c.finished(tt.res)
			if c.pmksa != tt.want {
				t.Errorf("cached PMK %+v, want %+v", c.pmksa, tt.want)
			}
		})
	}
}

// A PMK is as good as the certificate of the server that we got it from:
// once the clock is right and the certificate is not valid, we stop offering it.
func TestPMKSARecheck(t *testing.T) {
	now := time.Now()
	valid := testCert(t, now.Add(-time.Hour), now.Add(time.Hour))
	expired := testCert(t, now.Add(-2*time.Hour), now.Add(-time.Hour))
	for _, tt := range []struct {
		name    string
		recheck func() *pmksa
		want    bool
	}{
		{name: "accepted with the clock right", recheck: func() *pmksa { return &pmksa{} }, want: true},
		{name: "valid now", recheck: func() *pmksa { return &pmksa{recheck: certRecheck(valid, now.Add(-time.Minute))} }, want: true},
		{name: "the clock is still wrong", recheck: func() *pmksa { return &pmksa{recheck: certRecheck(expired, now.Add(time.Minute))} }, want: true},
		{name: "not valid now", recheck: func() *pmksa { return &pmksa{recheck: certRecheck(expired, now.Add(-time.Minute))} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := tt.recheck()
			p.akm, p.expires = akm8021X, now.Add(time.Hour)
			if got := p.usable(akm8021X, now); got != tt.want {
				t.Errorf("usable() = %v, want %v", got, tt.want)
			}
		})
	}
}
