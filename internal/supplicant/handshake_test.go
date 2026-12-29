package supplicant

import (
	"bytes"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// testAP is a minimal authenticator.
// It shares derivePTK and the frame code with the handshake;
// that those agree with hostapd and wpa_supplicant
// is what the recorded handshake checks (crypto_test.go).
// The tests here cover what a cooperative AP never does.
type testAP struct {
	t        testing.TB
	akm      *akm
	pmk      []byte
	addr     net.HardwareAddr
	sta      net.HardwareAddr
	counter  uint64
	anonce   [nonceLen]byte
	ptk      *ptk
	gtk      groupKey
	tkLen    int  // of the pairwise cipher
	renewing bool // sent a message 3/4 before
	secure   bool // the last message 2/4 had the Secure bit
	station  *handshake
}

// The tests use CCMP and BIP-CMAC-128 unless they say otherwise.
const tkLen = 16

var (
	ccmp    = cipherSuites{pairwise: cipherCCMP, group: cipherCCMP, mgmt: cipherBIPCMAC}
	withBIP = []uint32{cipherBIPCMAC}
)

// PBKDF2 takes thousands of times longer
// than everything else a test or a fuzz iteration does.
var testPMK = sync.OnceValue(func() []byte {
	pmk, err := pmkFromPassphrase("correct-horse-battery", "test")
	if err != nil {
		panic(err)
	}
	return pmk
})

func newTestPair(t testing.TB) (*testAP, *handshake) { return newTestPairWith(t, akmPSK) }

func newTestPairWith(t testing.TB, akm *akm) (*testAP, *handshake) {
	ap := &testAP{
		t:      t,
		akm:    akm,
		pmk:    testPMK(),
		addr:   net.HardwareAddr{2, 0, 0, 0, 0, 0},
		sta:    net.HardwareAddr{2, 0, 0, 0, 1, 0},
		anonce: [nonceLen]byte{0xa},
		gtk:    groupKey{index: 1, key: bytes.Repeat([]byte{0x47}, tkLen), rsc: [6]byte{0x2a}},
		tkLen:  tkLen,
	}
	return ap, &handshake{akm: akm, ciphers: ccmp, pmk: ap.pmk, aa: ap.addr, spa: ap.sta, rsne: ownRSNE, apLink: apLink{apRSNE: apRSNE}}
}

func (ap *testAP) message(info uint16) *keyFrame {
	ap.counter++
	return &keyFrame{keyHeader: keyHeader{
		Version:       2,
		Type:          eapolKey,
		Descriptor:    descriptorRSN,
		Info:          ap.akm.version | infoAck | info,
		ReplayCounter: ap.counter,
	}}
}

func (ap *testAP) message1() []byte {
	info := uint16(infoPairwise)
	if ap.renewing {
		info |= infoSecure // like hostapd
	}
	m := ap.message(info)
	m.Nonce = ap.anonce
	return m.marshal()
}

// receiveMessage2 checks message 2/4 like an AP would, and derives the PTK.
func (ap *testAP) receiveMessage2(frame []byte) {
	ap.t.Helper()
	m, err := parseKeyFrame(frame)
	if err != nil {
		ap.t.Fatal(err)
	}
	// Secure: the station renews the pairwise key (see TestPTKRekey).
	ap.secure = m.Info&infoSecure != 0
	if want := ap.akm.version | infoPairwise | infoMIC; m.Info&^infoSecure != want {
		ap.t.Fatalf("message 2/4: key info %#04x, want %#04x", m.Info, want)
	}
	if m.ReplayCounter != ap.counter {
		ap.t.Fatalf("message 2/4: replay counter %d, want %d", m.ReplayCounter, ap.counter)
	}
	if !bytes.Equal(m.data, ownRSNE) {
		ap.t.Fatalf("message 2/4: key data %x, want our RSN element", m.data)
	}
	ap.ptk = derivePTK(ap.akm, ap.pmk, ap.addr, ap.sta, ap.anonce, m.Nonce, ap.tkLen)
	if !ap.ptk.verifies(m) {
		ap.t.Fatal("message 2/4: invalid MIC")
	}
}

func (ap *testAP) message3() []byte { return ap.message3With(apRSNE, ap.gtkKDE()) }

// message3With returns message 3/4 with the given elements as key data.
func (ap *testAP) message3With(elems ...[]byte) []byte {
	m := ap.message(infoPairwise | infoInstall | infoMIC | infoSecure | infoEncrypted)
	m.KeyLength = uint16(ap.tkLen)
	m.Nonce = ap.anonce
	copy(m.RSC[:], ap.gtk.rsc[:])
	m.data = ap.wrap(elems...)
	ap.renewing = true
	return ap.ptk.sign(m)
}

func (ap *testAP) groupMessage1() []byte { return ap.groupMessage1With(ap.gtkKDE()) }

func (ap *testAP) groupMessage1With(elems ...[]byte) []byte {
	m := ap.message(infoMIC | infoSecure | infoEncrypted)
	copy(m.RSC[:], ap.gtk.rsc[:])
	m.data = ap.wrap(elems...)
	return ap.ptk.sign(m)
}

func gtkKDE(index byte, key []byte) []byte {
	return append([]byte{0xdd, byte(6 + len(key)), 0x00, 0x0f, 0xac, 1, index, 0}, key...)
}

func (ap *testAP) gtkKDE() []byte { return gtkKDE(ap.gtk.index, ap.gtk.key) }

// wrap pads the elements to a multiple of 8 bytes (at least 16)
// and encrypts them, like an AP does.
func (ap *testAP) wrap(elems ...[]byte) []byte {
	plain := bytes.Join(elems, nil)
	if len(plain)%8 != 0 || len(plain) < 16 {
		plain = append(plain, 0xdd)
		for len(plain)%8 != 0 || len(plain) < 16 {
			plain = append(plain, 0)
		}
	}
	return aesKeyWrap(ap.ptk.kek, plain)
}

// complete runs a 4-way handshake and returns the response to message 3/4.
func (ap *testAP) complete(sta *handshake) *response {
	ap.t.Helper()
	ap.receiveMessage2(mustHandle(ap.t, sta, ap.message1()).reply)
	return mustHandle(ap.t, sta, ap.message3())
}

func mustHandle(t testing.TB, sta *handshake, frame []byte) *response {
	t.Helper()
	resp, err := sta.handle(frame, encryptionUnknown)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func wantIgnored(t *testing.T, sta *handshake, frame []byte, substr string) {
	t.Helper()
	_, err := sta.handle(frame, encryptionUnknown)
	if _, fatal := errors.AsType[*fatalError](err); err == nil || fatal || !strings.Contains(err.Error(), substr) {
		t.Fatalf("handle() = %v, want a non-fatal error containing %q", err, substr)
	}
}

func wantFatal(t *testing.T, sta *handshake, frame []byte, substr string) {
	t.Helper()
	_, err := sta.handle(frame, encryptionUnknown)
	if _, fatal := errors.AsType[*fatalError](err); !fatal || !strings.Contains(err.Error(), substr) {
		t.Fatalf("handle() = %v, want a fatal error containing %q", err, substr)
	}
}

var cmpResponse = cmp.AllowUnexported(response{}, groupKey{})

func TestHandshakes(t *testing.T) {
	for _, akm := range slices.Concat(akms, akmsEAP) {
		t.Run(akm.name, func(t *testing.T) { testHandshakes(t, akm) })
	}
}

func testHandshakes(t *testing.T, akm *akm) {
	ap, sta := newTestPairWith(t, akm)

	resp := mustHandle(t, sta, ap.message1())
	if diff := cmp.Diff(&response{reply: resp.reply, replyInClear: true}, resp, cmpResponse); diff != "" {
		t.Fatalf("response to message 1/4 mismatch (-want +got):\n%s", diff)
	}
	ap.receiveMessage2(resp.reply)

	resp = mustHandle(t, sta, ap.message3())
	want := &response{reply: resp.reply, replyInClear: true, pairwiseKey: ap.ptk.tk, groupKeys: []*groupKey{&ap.gtk}, authorize: true}
	if diff := cmp.Diff(want, resp, cmpResponse); diff != "" {
		t.Fatalf("response to message 3/4 mismatch (-want +got):\n%s", diff)
	}
	m4, err := parseKeyFrame(resp.reply)
	if err != nil {
		t.Fatal(err)
	}
	if want := akm.version | infoPairwise | infoMIC | infoSecure; m4.Info != want {
		t.Errorf("message 4/4: key info %#04x, want %#04x", m4.Info, want)
	}
	if m4.ReplayCounter != ap.counter || !ap.ptk.verifies(m4) || m4.Nonce != [nonceLen]byte{} || len(m4.data) != 0 {
		t.Error("message 4/4: wrong replay counter, invalid MIC, or unexpected nonce or key data")
	}

	ap.gtk = groupKey{index: 2, key: bytes.Repeat([]byte{0x48}, 16), rsc: [6]byte{1, 2, 3, 4, 5, 6}}
	g1 := ap.groupMessage1()
	resp = mustHandle(t, sta, g1)
	if diff := cmp.Diff(&response{reply: resp.reply, groupKeys: []*groupKey{&ap.gtk}, renewed: true}, resp, cmpResponse); diff != "" {
		t.Fatalf("response to group message 1/2 mismatch (-want +got):\n%s", diff)
	}
	g2, err := parseKeyFrame(resp.reply)
	if err != nil {
		t.Fatal(err)
	}
	if want := akm.version | infoMIC | infoSecure; g2.Info != want || g2.ReplayCounter != ap.counter || !ap.ptk.verifies(g2) {
		t.Errorf("group message 2/2: key info %#04x (want %#04x), wrong replay counter or invalid MIC", g2.Info, want)
	}

	wantIgnored(t, sta, g1, "replayed")
}

func TestPTKRekey(t *testing.T) {
	ap, sta := newTestPair(t)
	first := ap.complete(sta)
	if ap.secure {
		t.Error("the first message 2/4 has the Secure bit")
	}

	ap.anonce = [nonceLen]byte{0xb}
	resp := ap.complete(sta)
	if bytes.Equal(resp.pairwiseKey, first.pairwiseKey) {
		t.Error("the same pairwise key after renewing it")
	}
	// Like wpa_supplicant's.
	if !ap.secure {
		t.Error("message 2/4 of the renewal lacks the Secure bit")
	}
	// The group key is still the same one.
	want := &response{reply: resp.reply, pairwiseKey: ap.ptk.tk}
	if diff := cmp.Diff(want, resp, cmpResponse); diff != "" {
		t.Errorf("response to the second message 3/4 mismatch (-want +got):\n%s", diff)
	}
	// The group key handshake uses the new keys.
	mustHandle(t, sta, ap.groupMessage1())
}

// Most drivers cannot replace the pairwise key of a connection safely.
func TestNoPTKRekey(t *testing.T) {
	ap, sta := newTestPair(t)
	sta.noPTKRekey = true
	ap.complete(sta)
	// A retransmission renews nothing.
	mustHandle(t, sta, ap.message3())

	ap.anonce = [nonceLen]byte{0xb}
	ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
	wantFatal(t, sta, ap.message3(), "the AP renews the pairwise key")
}

// The key reinstallation attacks (KRACK) replay message 3/4 or group message 1/2,
// e.g. by keeping our reply from the AP, which then retransmits.
// Installing a key again resets its packet number.
func TestKeyReinstallation(t *testing.T) {
	ap, sta := newTestPair(t)
	ap.complete(sta)
	noKeys := func(what string, resp *response) {
		t.Helper()
		if diff := cmp.Diff(&response{reply: resp.reply}, resp, cmpResponse); diff != "" {
			t.Errorf("response to %s mismatch (-want +got):\n%s", what, diff)
		}
	}

	noKeys("a retransmitted message 3/4", mustHandle(t, sta, ap.message3()))
	noKeys("a retransmitted group message 1/2", mustHandle(t, sta, ap.groupMessage1()))

	// A new group key under the index of the old one is a new key.
	ap.gtk.key = bytes.Repeat([]byte{0x49}, 16)
	resp := mustHandle(t, sta, ap.groupMessage1())
	if diff := cmp.Diff(&response{reply: resp.reply, groupKeys: []*groupKey{&ap.gtk}, renewed: true}, resp, cmpResponse); diff != "" {
		t.Errorf("response to group message 1/2 with a new key mismatch (-want +got):\n%s", diff)
	}
	noKeys("its retransmission", mustHandle(t, sta, ap.groupMessage1()))

	// The same key under another index must be installed, too:
	// the AP will use that index.
	ap.gtk.index = 2
	resp = mustHandle(t, sta, ap.groupMessage1())
	if diff := cmp.Diff(&response{reply: resp.reply, groupKeys: []*groupKey{&ap.gtk}, renewed: true}, resp, cmpResponse); diff != "" {
		t.Errorf("response to group message 1/2 with a new index mismatch (-want +got):\n%s", diff)
	}
}

// An attacker who changes what we see of the AP's beacon
// (e.g. removes WPA3 from a network that offers WPA2 and WPA3)
// can make us choose weaker security.
// Message 3/4 repeats the RSN element, authenticated.
func TestDowngrade(t *testing.T) {
	transition := unhex(t, "30180100000fac040100000fac040200000fac02000fac088c00")
	assign := func(cipher byte) []byte {
		return []byte{elemRSN, 18, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, cipher, 1, 0, 0x00, 0x0f, 0xac, 2}
	}
	for _, tt := range []struct {
		name   string
		rsnes  [][]byte
		want   string // empty: accepted
		reason uint16
	}{
		{name: "the beacon's", rsnes: [][]byte{apRSNE}},
		{name: "another one", rsnes: [][]byte{transition}, want: "differs from the beacon's", reason: reasonIEIn4WayDiffers},
		{name: "ours", rsnes: [][]byte{ownRSNE}, want: "differs from the beacon's", reason: reasonIEIn4WayDiffers},
		{name: "none", want: "0 RSN elements", reason: reasonIEIn4WayDiffers},
		{name: "the beacon's second", rsnes: [][]byte{transition, apRSNE}, want: "differs from the beacon's", reason: reasonIEIn4WayDiffers},
		{name: "CCMP assigned", rsnes: [][]byte{apRSNE, assign(4)}},
		{name: "TKIP assigned", rsnes: [][]byte{apRSNE, assign(2)}, want: "assigns pairwise ciphers", reason: reasonInvalidPairwise},
		{name: "garbage assigned", rsnes: [][]byte{apRSNE, {elemRSN, 1, 1}}, want: "second RSN element", reason: reasonIEIn4WayDiffers},
		{name: "three", rsnes: [][]byte{apRSNE, assign(4), assign(4)}, want: "3 RSN elements", reason: reasonIEIn4WayDiffers},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ap, sta := newTestPair(t)
			ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
			resp, err := sta.handle(ap.message3With(append(tt.rsnes, ap.gtkKDE())...), encryptionUnknown)
			if tt.want == "" {
				if err != nil || resp.pairwiseKey == nil {
					t.Fatalf("handle() = %+v, %v, want keys", resp, err)
				}
				return
			}
			fatal, ok := errors.AsType[*fatalError](err)
			if !ok || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("handle() = %v, want a fatal error containing %q", err, tt.want)
			}
			if fatal.reason != tt.reason {
				t.Errorf("reason code %d, want %d", fatal.reason, tt.reason)
			}
		})
	}
}

// Message 1/4 has no MIC: anyone can send one.
// The RSN extension element says whether the AP can do SAE with hash to element.
// An attacker who strips it from the beacon makes us hunt and peck,
// which leaks more about the password (the "Dragonblood" attacks).
func TestRSNXEDowngrade(t *testing.T) {
	h2e := []byte{elemRSNX, 1, rsnxCapH2E}
	for _, tt := range []struct {
		name   string
		beacon []byte
		elems  [][]byte // of message 3/4
		want   string   // empty: accepted
	}{
		{name: "none"},
		{name: "the beacon's", beacon: h2e, elems: [][]byte{h2e}},
		{name: "stripped from the beacon", elems: [][]byte{h2e}, want: "RSN extension element f40120 differs from the beacon's  (downgrade attack?)"},
		{name: "only in the beacon", beacon: h2e, want: "differs from the beacon's"},
		{name: "another one", beacon: h2e, elems: [][]byte{{elemRSNX, 1, 0}}, want: "differs from the beacon's"},
		{name: "two", beacon: h2e, elems: [][]byte{h2e, h2e}, want: "2 RSN extension elements"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ap, sta := newTestPair(t)
			sta.apRSNXE = tt.beacon
			ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
			elems := append([][]byte{apRSNE}, tt.elems...)
			resp, err := sta.handle(ap.message3With(append(elems, ap.gtkKDE())...), encryptionUnknown)
			if tt.want == "" {
				if err != nil || resp.pairwiseKey == nil {
					t.Fatalf("handle() = %+v, %v, want keys", resp, err)
				}
				return
			}
			fatal, ok := errors.AsType[*fatalError](err)
			if !ok || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("handle() = %v, want a fatal error containing %q", err, tt.want)
			}
			if fatal.reason != reasonIEIn4WayDiffers {
				t.Errorf("reason code %d, want %d", fatal.reason, reasonIEIn4WayDiffers)
			}
		})
	}
}

func TestTransitionDisable(t *testing.T) {
	kde := func(bitmap ...byte) []byte {
		return append([]byte{elemVendor, byte(4 + len(bitmap)), 0x50, 0x6f, 0x9a, 0x20}, bitmap...)
	}
	for _, tt := range []struct {
		name string
		akm  *akm
		kde  []byte
		want bool
	}{
		{name: "SAE", akm: akmSAE, kde: kde(transitionDisableWPA3Personal), want: true},
		{name: "SAE, more transition modes", akm: akmSAE, kde: kde(0x0f, 0), want: true},
		{name: "SAE, another transition mode", akm: akmSAE, kde: kde(1 << 2)},
		{name: "SAE, empty", akm: akmSAE, kde: kde()},
		// Whoever knows the passphrase could send it.
		{name: "PSK", akm: akmPSK, kde: kde(transitionDisableWPA3Personal)},
		{name: "PSK-SHA256", akm: akmPSKSHA256, kde: kde(transitionDisableWPA3Personal)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ap, sta := newTestPairWith(t, tt.akm)
			ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
			resp := mustHandle(t, sta, ap.message3With(apRSNE, ap.gtkKDE(), tt.kde))
			if resp.saeOnly != tt.want {
				t.Errorf("saeOnly = %v, want %v", resp.saeOnly, tt.want)
			}
			// The group key handshake has no say.
			ap.gtk.index = 2
			if resp := mustHandle(t, sta, ap.groupMessage1With(ap.gtkKDE(), kde(transitionDisableWPA3Personal))); resp.saeOnly {
				t.Error("saeOnly from a group key handshake")
			}
		})
	}
}

// Until SAE has given us a PMK, there is nothing to derive keys from.
func TestMessage1WithoutPMK(t *testing.T) {
	ap, sta := newTestPairWith(t, akmSAE)
	sta.pmk = nil
	wantIgnored(t, sta, ap.message1(), "before the authentication")
	// Nor is there a handshake that a message 3/4 could complete,
	// with keys from what everyone knows.
	ap.ptk = derivePTK(ap.akm, nil, ap.addr, ap.sta, ap.anonce, sta.snonce, tkLen)
	wantIgnored(t, sta, ap.message3(), "without message 1/4")
}

func TestForgedMessage1(t *testing.T) {
	ap, sta := newTestPair(t)
	forged := func() []byte {
		m := ap.message(infoPairwise)
		ap.counter-- // not the AP's
		m.ReplayCounter = 1 << 40
		m.Nonce = [nonceLen]byte{0xba, 0xd}
		return m.marshal()
	}

	// During a handshake, the AP's message 3/4 must still verify:
	// the AP does not start over, it retransmits message 3/4 and gives up.
	ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
	mustHandle(t, sta, forged())
	resp := mustHandle(t, sta, ap.message3())
	if !bytes.Equal(resp.pairwiseKey, ap.ptk.tk) || !resp.authorize {
		t.Fatalf("response to message 3/4 after a forged message 1/4: %+v, want the AP's keys", resp)
	}

	// After it, the keys in use stay.
	mustHandle(t, sta, forged())
	ap.gtk.index = 2
	if resp := mustHandle(t, sta, ap.groupMessage1()); resp.groupKeys == nil {
		t.Error("no group key from the group key handshake after a forged message 1/4")
	}
	// Our message 4/4 got lost: the AP retransmits message 3/4,
	// and gets its reply, under the keys in use.
	resp = mustHandle(t, sta, ap.message3())
	m4, err := parseKeyFrame(resp.reply)
	if err != nil || !ap.ptk.verifies(m4) || resp.pairwiseKey != nil || resp.groupKeys != nil {
		t.Errorf("response to a retransmitted message 3/4 after a forged message 1/4: %+v (%v), want a message 4/4 and no keys", resp, err)
	}
	// And the AP can still renew the pairwise key.
	if resp := ap.complete(sta); resp.pairwiseKey == nil {
		t.Error("no pairwise key from the AP's next 4-way handshake")
	}
}

// Each 4-way handshake gets its own SNonce, and with it a fresh PTK,
// even if the AP uses its ANonce again.
// Within a handshake, the SNonce stays:
// the AP may have received any of our replies to its retransmissions.
func TestSNonce(t *testing.T) {
	ap, sta := newTestPair(t)
	snonce := func() [nonceLen]byte {
		t.Helper()
		reply := mustHandle(t, sta, ap.message1()).reply
		ap.receiveMessage2(reply)
		m, err := parseKeyFrame(reply)
		if err != nil {
			t.Fatal(err)
		}
		return m.Nonce
	}
	first := snonce()
	if first == [nonceLen]byte{} {
		t.Fatal("SNonce is zero")
	}
	if retransmitted := snonce(); retransmitted != first {
		t.Error("another SNonce in the reply to a retransmitted message 1/4")
	}
	tk := mustHandle(t, sta, ap.message3()).pairwiseKey

	if second := snonce(); second == first {
		t.Error("the same SNonce in the next 4-way handshake")
	}
	resp := mustHandle(t, sta, ap.message3())
	if resp.pairwiseKey == nil || bytes.Equal(resp.pairwiseKey, tk) {
		t.Error("the next 4-way handshake, with the same ANonce, did not bring a new pairwise key")
	}
}

// With EAPOL frames over nl80211, the kernel says whether one was encrypted.
func TestFrameEncryption(t *testing.T) {
	ap, sta := newTestPair(t)
	handle := func(frame []byte, enc frameEncryption, wantInClear bool) {
		t.Helper()
		resp, err := sta.handle(frame, enc)
		if err != nil {
			t.Fatal(err)
		}
		if resp.replyInClear != wantInClear {
			t.Errorf("reply in clear: %v, want %v", resp.replyInClear, wantInClear)
		}
	}
	m1 := ap.message1()
	handle(m1, frameUnencrypted, true)
	ap.receiveMessage2(mustHandle(t, sta, m1).reply)
	handle(ap.message3(), frameUnencrypted, true)
	// Our message 4/4 got lost: the AP has no pairwise key yet.
	handle(ap.message3(), frameUnencrypted, true)
	handle(ap.groupMessage1(), frameEncrypted, false)

	// Anyone can send an unencrypted message 1/4.
	if _, err := sta.handle(ap.message1(), frameUnencrypted); err == nil || !strings.Contains(err.Error(), "unencrypted message 1/4") {
		t.Errorf("handle(unencrypted message 1/4 with a pairwise key installed) = %v, want it ignored", err)
	}
	// The AP renews the pairwise key under the current one.
	m1 = ap.message1()
	resp, err := sta.handle(m1, frameEncrypted)
	if err != nil {
		t.Fatal(err)
	}
	ap.receiveMessage2(resp.reply)
	handle(ap.message3(), frameEncrypted, false)

	// A transport that does not tell:
	// in the clear until the first 4-way handshake completed.
	ap, sta = newTestPair(t)
	m1 = ap.message1()
	handle(m1, encryptionUnknown, true)
	ap.receiveMessage2(mustHandle(t, sta, m1).reply)
	handle(ap.message3(), encryptionUnknown, true)
	handle(ap.message3(), encryptionUnknown, false)
	handle(ap.message1(), encryptionUnknown, false)
}

func igtkKDE(index uint16, pn [6]byte, key []byte) []byte {
	b := []byte{elemVendor, byte(4 + 2 + 6 + len(key)), 0x00, 0x0f, 0xac, 9, byte(index), byte(index >> 8)}
	return append(append(b, pn[:]...), key...)
}

// With management frame protection,
// the AP signs its broadcast management frames with the IGTK,
// which comes with the group key.
func TestIGTK(t *testing.T) {
	ap, sta := newTestPair(t)
	sta.mfp = true
	igtk := &groupKey{index: 4, key: bytes.Repeat([]byte{0x49}, tkLen), rsc: [6]byte{7}}
	kde := func() []byte { return igtkKDE(uint16(igtk.index), igtk.rsc, igtk.key) }

	ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
	resp := mustHandle(t, sta, ap.message3With(apRSNE, ap.gtkKDE(), kde()))
	want := &response{reply: resp.reply, replyInClear: true, pairwiseKey: ap.ptk.tk, groupKeys: []*groupKey{&ap.gtk, igtk}, authorize: true}
	if diff := cmp.Diff(want, resp, cmpResponse); diff != "" {
		t.Fatalf("response to message 3/4 mismatch (-want +got):\n%s", diff)
	}

	// Installing it again would let an attacker replay
	// the AP's earlier management frames.
	resp = mustHandle(t, sta, ap.message3With(apRSNE, ap.gtkKDE(), kde()))
	if diff := cmp.Diff(&response{reply: resp.reply}, resp, cmpResponse); diff != "" {
		t.Errorf("response to a retransmitted message 3/4 mismatch (-want +got):\n%s", diff)
	}

	// A group key handshake without an IGTK: we keep the one we have.
	ap.gtk.index = 2
	resp = mustHandle(t, sta, ap.groupMessage1())
	if diff := cmp.Diff(&response{reply: resp.reply, groupKeys: []*groupKey{&ap.gtk}, renewed: true}, resp, cmpResponse); diff != "" {
		t.Errorf("response to group message 1/2 mismatch (-want +got):\n%s", diff)
	}
	// And one that renews only the IGTK.
	igtk = &groupKey{index: 5, key: bytes.Repeat([]byte{0x4a}, tkLen), rsc: [6]byte{8}}
	resp = mustHandle(t, sta, ap.groupMessage1With(ap.gtkKDE(), kde()))
	if diff := cmp.Diff(&response{reply: resp.reply, groupKeys: []*groupKey{igtk}}, resp, cmpResponse); diff != "" {
		t.Errorf("response to group message 1/2 with a new IGTK mismatch (-want +got):\n%s", diff)
	}

	// Without management frame protection, an IGTK is not for us.
	ap, sta = newTestPair(t)
	ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
	resp = mustHandle(t, sta, ap.message3With(apRSNE, ap.gtkKDE(), kde()))
	if len(resp.groupKeys) != 1 || !resp.groupKeys[0].isGTK() {
		t.Errorf("group keys without management frame protection: %v, want only the GTK", resp.groupKeys)
	}
}

func bigtkKDE(index uint16, pn [6]byte, key []byte) []byte {
	b := []byte{elemVendor, byte(4 + 2 + 6 + len(key)), 0x00, 0x0f, 0xac, 14, byte(index), byte(index >> 8)}
	return append(append(b, pn[:]...), key...)
}

// With beacon protection,
// the AP signs its beacons with the BIGTK,
// which comes with the IGTK.
func TestBIGTK(t *testing.T) {
	igtk := &groupKey{index: 4, key: bytes.Repeat([]byte{0x49}, tkLen), rsc: [6]byte{7}}
	bigtk := &groupKey{index: 6, key: bytes.Repeat([]byte{0x42}, tkLen), rsc: [6]byte{9}}
	igtkElem := igtkKDE(uint16(igtk.index), igtk.rsc, igtk.key)
	kde := func() []byte { return bigtkKDE(uint16(bigtk.index), bigtk.rsc, bigtk.key) }
	newPair := func(beaconProt bool) (*testAP, *handshake) {
		ap, sta := newTestPair(t)
		sta.mfp, sta.beaconProt = true, beaconProt
		ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
		return ap, sta
	}

	ap, sta := newPair(true)
	resp := mustHandle(t, sta, ap.message3With(apRSNE, ap.gtkKDE(), igtkElem, kde()))
	want := &response{reply: resp.reply, replyInClear: true, pairwiseKey: ap.ptk.tk, groupKeys: []*groupKey{&ap.gtk, igtk, bigtk}, authorize: true}
	if diff := cmp.Diff(want, resp, cmpResponse); diff != "" {
		t.Fatalf("response to message 3/4 mismatch (-want +got):\n%s", diff)
	}

	// Installing it again would let an attacker replay the AP's earlier beacons.
	resp = mustHandle(t, sta, ap.message3With(apRSNE, ap.gtkKDE(), igtkElem, kde()))
	if diff := cmp.Diff(&response{reply: resp.reply}, resp, cmpResponse); diff != "" {
		t.Errorf("response to a retransmitted message 3/4 mismatch (-want +got):\n%s", diff)
	}

	// A group key handshake that renews only the BIGTK.
	bigtk = &groupKey{index: 7, key: bytes.Repeat([]byte{0x43}, tkLen), rsc: [6]byte{10}}
	resp = mustHandle(t, sta, ap.groupMessage1With(ap.gtkKDE(), igtkElem, kde()))
	if diff := cmp.Diff(&response{reply: resp.reply, groupKeys: []*groupKey{bigtk}}, resp, cmpResponse); diff != "" {
		t.Errorf("response to group message 1/2 with a new BIGTK mismatch (-want +got):\n%s", diff)
	}

	// Where the kernel cannot check beacons (or without management frame
	// protection), we ignore the BIGTK, however malformed.
	for _, mfp := range []bool{true, false} {
		ap, sta = newTestPair(t)
		sta.mfp, sta.beaconProt = mfp, !mfp
		ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
		resp = mustHandle(t, sta, ap.message3With(apRSNE, ap.gtkKDE(), igtkElem, bigtkKDE(1, [6]byte{}, make([]byte, 3))))
		if slices.ContainsFunc(resp.groupKeys, func(g *groupKey) bool { return g.index >= 6 }) {
			t.Errorf("management frame protection %v, beacon protection %v: group keys %v, want no BIGTK", sta.mfp, sta.beaconProt, resp.groupKeys)
		}
	}

	// One we would install must be well-formed.
	for _, tt := range []struct {
		name, wantErr string
		kde           []byte
	}{
		{name: "index 4", kde: bigtkKDE(4, bigtk.rsc, bigtk.key), wantErr: "BIGTK with index 4, want 6 or 7"},
		{name: "bytes swapped", kde: bigtkKDE(0x0700, bigtk.rsc, bigtk.key)},
		{name: "truncated", kde: []byte{elemVendor, 4 + 7, 0x00, 0x0f, 0xac, 14, 6, 0, 1, 2, 3, 4, 5}, wantErr: "truncated BIGTK"},
		{name: "all zeros", kde: bigtkKDE(6, bigtk.rsc, make([]byte, tkLen)), wantErr: "BIGTK of all zeros"},
		{name: "for BIP-GMAC-256 with BIP-CMAC-128", kde: bigtkKDE(6, bigtk.rsc, bytes.Repeat([]byte{0x42}, 32)), wantErr: "BIGTK of 32 bytes, want 16 (BIP-CMAC-128)"},
		{name: "twice", kde: append(kde(), kde()...), wantErr: "more than one BIGTK"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ap, sta := newPair(true)
			m3 := ap.message3With(apRSNE, ap.gtkKDE(), igtkElem, tt.kde)
			if tt.wantErr != "" {
				wantFatal(t, sta, m3, tt.wantErr)
				return
			}
			if resp := mustHandle(t, sta, m3); len(resp.groupKeys) != 3 || resp.groupKeys[2].index != 7 {
				t.Errorf("group keys %v, want a BIGTK with index 7", resp.groupKeys)
			}
		})
	}
}

// An AP in Wi-Fi 7 compatibility mode offers WPA2 in its RSN element
// and WPA3 in RSN override elements.
// An attacker who strips those from the beacon gets us to use WPA2,
// and with message 2/4 what it takes to guess the passphrase offline.
func TestOverrideDowngrade(t *testing.T) {
	weaker := overrides{rsne: wifi7.rsne, rsnxe: wifi7.rsnxe}
	for _, tt := range []struct {
		name          string
		beacon, elems overrides // elems: of message 3/4
		notSupported  bool
		want          string // empty: accepted
	}{
		{name: "none"},
		{name: "the beacon's", beacon: wifi7, elems: wifi7},
		{name: "stripped from the beacon", elems: wifi7, want: "RSN Override element dd18506f9a29"},
		{name: "one stripped from the beacon", beacon: weaker, elems: wifi7, want: "RSN Override 2 element dd18506f9a2a0100000fac040100000fac090100000fac18cc00 differs from the beacon's  (downgrade attack?)"},
		{name: "only in the beacon", beacon: wifi7, want: "RSN Override element  differs from the beacon's dd18506f9a29"},
		{name: "another extension", beacon: wifi7, elems: overrides{rsne: wifi7.rsne, rsne2: wifi7.rsne2, rsnxe: mustHex("dd05506f9a2b00")}, want: "RSNX Override element dd05506f9a2b00 differs"},
		// Where the firmware joins, we use the RSN element whatever else there is.
		{name: "we do not use them", elems: wifi7, notSupported: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ap, sta := newTestPair(t)
			sta.rsnOverriding, sta.apOverrides = !tt.notSupported, tt.beacon
			ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
			elems := [][]byte{apRSNE, ap.gtkKDE()}
			for _, e := range [][]byte{tt.elems.rsne, tt.elems.rsne2, tt.elems.rsnxe} {
				if e != nil {
					elems = append(elems, e)
				}
			}
			m3 := ap.message3With(elems...)
			if tt.want != "" {
				wantFatal(t, sta, m3, tt.want)
				return
			}
			if resp := mustHandle(t, sta, m3); resp.pairwiseKey == nil {
				t.Errorf("handle() = %+v, want keys", resp)
			}
		})
	}

	// Which of the two would we compare?
	ap, sta := newTestPair(t)
	sta.rsnOverriding, sta.apOverrides = true, wifi7
	ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
	wantFatal(t, sta, ap.message3With(apRSNE, ap.gtkKDE(), wifi7.rsne, wifi7.rsne2, wifi7.rsnxe, wifi7.rsne2), "more than one RSN override element 506f9a2a")
}

// A station that knows RSN overriding
// ends its SNonce with a cookie.
func TestSNonceCookie(t *testing.T) {
	for _, overriding := range []bool{false, true} {
		ap, sta := newTestPair(t)
		sta.rsnOverriding = overriding
		m2, err := parseKeyFrame(mustHandle(t, sta, ap.message1()).reply)
		if err != nil {
			t.Fatal(err)
		}
		if got := bytes.HasSuffix(m2.Nonce[:], snonceCookie); got != overriding {
			t.Errorf("RSN overriding %v: SNonce %x has the cookie: %v", overriding, m2.Nonce, got)
		}
		// 26 random bytes remain.
		if isZero(m2.Nonce[:nonceLen-len(snonceCookie)]) {
			t.Errorf("SNonce %x is not random", m2.Nonce)
		}
	}
}

// The keys the AP hands us must fit the ciphers we agreed on.
// (The parser takes any length.)
func TestKeyLengths(t *testing.T) {
	gcmp256 := cipherSuites{pairwise: cipherGCMP256, group: cipherGCMP256, mgmt: cipherBIPGMAC256}
	long, short := bytes.Repeat([]byte{0x47}, 32), bytes.Repeat([]byte{0x47}, 16)
	for _, tt := range []struct {
		name      string
		ciphers   cipherSuites
		gtk, igtk []byte
		wantErr   string
	}{
		{name: "CCMP", ciphers: ccmp, gtk: short, igtk: short},
		{name: "GCMP-256", ciphers: gcmp256, gtk: long, igtk: long},
		{name: "a GTK for GCMP-256 with CCMP", ciphers: ccmp, gtk: long, igtk: short, wantErr: "GTK of 32 bytes, want 16 (CCMP)"},
		{name: "a GTK for CCMP with GCMP-256", ciphers: gcmp256, gtk: short, igtk: long, wantErr: "GTK of 16 bytes, want 32 (GCMP-256)"},
		{name: "an IGTK for BIP-GMAC-256 with BIP-CMAC-128", ciphers: ccmp, gtk: short, igtk: long, wantErr: "IGTK of 32 bytes, want 16 (BIP-CMAC-128)"},
		{name: "an IGTK for BIP-CMAC-128 with BIP-GMAC-256", ciphers: gcmp256, gtk: long, igtk: short, wantErr: "IGTK of 16 bytes, want 32 (BIP-GMAC-256)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ap, sta := newTestPair(t)
			sta.mfp, sta.ciphers = true, tt.ciphers
			ap.tkLen, ap.gtk.key = cipherOf(tt.ciphers.pairwise).keyLen, tt.gtk
			ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
			m3 := ap.message3With(apRSNE, ap.gtkKDE(), igtkKDE(4, [6]byte{7}, tt.igtk))
			if tt.wantErr != "" {
				wantFatal(t, sta, m3, tt.wantErr)
				return
			}
			resp := mustHandle(t, sta, m3)
			if len(resp.pairwiseKey) != ap.tkLen || len(resp.groupKeys) != 2 {
				t.Errorf("response: pairwise key of %d bytes, %d group keys, want %d and 2", len(resp.pairwiseKey), len(resp.groupKeys), ap.tkLen)
			}
		})
	}
}

func TestParseIGTK(t *testing.T) {
	key := bytes.Repeat([]byte{0x49}, tkLen)
	pn := [6]byte{1, 2, 3, 4, 5, 6}
	for _, tt := range []struct {
		name    string
		kde     []byte
		want    uint8
		wantErr string
	}{
		{name: "index 4", kde: igtkKDE(4, pn, key), want: 4},
		{name: "index 5", kde: igtkKDE(5, pn, key), want: 5},
		{name: "junk in the high byte", kde: igtkKDE(0xab04, pn, key), want: 4},
		{name: "bytes swapped", kde: igtkKDE(0x0500, pn, key), want: 5},
		{name: "index 1", kde: igtkKDE(1, pn, key), wantErr: "index 1, want 4 or 5"},
		{name: "index 6", kde: igtkKDE(6, pn, key), wantErr: "index 6"},
		{name: "index 6, bytes swapped", kde: igtkKDE(0x0600, pn, key), wantErr: "index 1536"},
		{name: "truncated", kde: []byte{elemVendor, 4 + 7, 0x00, 0x0f, 0xac, 9, 4, 0, 1, 2, 3, 4, 5}, wantErr: "truncated IGTK"},
		{name: "all zeros", kde: igtkKDE(4, pn, make([]byte, tkLen)), wantErr: "IGTK of all zeros"},
		{name: "twice", kde: append(igtkKDE(4, pn, key), igtkKDE(5, pn, key)...), wantErr: "more than one IGTK"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			kd, err := parseKeyData(tt.kde)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parseKeyData() = %v, want an error containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(&groupKey{index: tt.want, key: key, rsc: pn}, kd.igtk, cmpResponse); diff != "" {
				t.Errorf("IGTK mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestReplayCounter(t *testing.T) {
	ap, sta := newTestPair(t)
	m1 := ap.message1()
	ap.receiveMessage2(mustHandle(t, sta, m1).reply)
	// Message 1/4 has no MIC, so its counter does not count yet:
	// the AP may retransmit it.
	mustHandle(t, sta, m1)

	// A forged message with a large counter must not move ours,
	// or we would ignore the AP from then on.
	// It has to get as far as the MIC check:
	// message 3/4 does during a handshake, a group message after it.
	forged := func(info uint16) []byte {
		m := ap.message(info)
		ap.counter-- // not the AP's
		m.ReplayCounter = 1 << 40
		m.data = make([]byte, 24)
		return m.marshal()
	}
	wantIgnored(t, sta, forged(infoPairwise|infoInstall|infoMIC|infoSecure|infoEncrypted), "message 3/4: invalid MIC")

	m3 := ap.message3()
	mustHandle(t, sta, m3)
	wantIgnored(t, sta, m3, "replayed")
	wantIgnored(t, sta, m1, "replayed")
	wantIgnored(t, sta, forged(infoMIC|infoSecure|infoEncrypted), "group message 1/2: invalid MIC")
	mustHandle(t, sta, ap.groupMessage1())
}

func TestIgnored(t *testing.T) {
	// Another AP, which does not know the passphrase.
	rogue, _ := newTestPair(t)
	rogue.pmk = bytes.Repeat([]byte{1}, pmkLen)

	for _, tt := range []struct {
		name  string
		frame func(ap *testAP, sta *handshake) []byte
		want  string
	}{
		{"truncated", func(ap *testAP, _ *handshake) []byte { return ap.message1()[:keyHeaderLen-1] }, "too short"},
		{"not EAPOL-Key", func(ap *testAP, _ *handshake) []byte {
			b := ap.message1()
			b[1] = 0 // EAP-Packet
			return b
		}, "not an EAPOL-Key frame"},
		{"WPA1 descriptor", func(ap *testAP, _ *handshake) []byte {
			b := ap.message1()
			b[4] = 254
			return b
		}, "not an EAPOL-Key frame"},
		{"EAPOL version 0", func(ap *testAP, _ *handshake) []byte {
			b := ap.message1()
			b[0] = 0
			return b
		}, "unsupported EAPOL version 0"},
		{"EAPOL version 4", func(ap *testAP, _ *handshake) []byte {
			b := ap.message1()
			b[0] = 4
			return b
		}, "unsupported EAPOL version 4"},
		{"key data beyond the frame", func(ap *testAP, _ *handshake) []byte {
			b := ap.message1()
			b[keyHeaderLen-1] = 1
			return b
		}, "inconsistent lengths"},
		{"length that does not cover the key data", func(ap *testAP, _ *handshake) []byte {
			b := append(ap.message1(), 0)
			b[keyHeaderLen-1] = 1
			return b
		}, "inconsistent lengths"},
		{"length beyond the key data", func(ap *testAP, _ *handshake) []byte {
			b := append(ap.message1(), 0)
			b[3]++
			return b
		}, "inconsistent lengths"},
		{"message 1/4 with a MIC", func(ap *testAP, _ *handshake) []byte {
			m := ap.message(infoPairwise)
			m.Nonce = ap.anonce
			m.MIC[3] = 1
			return m.marshal()
		}, "MIC field is not zero"},
		// An attacker must not choose the weaker MIC.
		{"another key descriptor version", func(ap *testAP, _ *handshake) []byte {
			ap.akm = akmPSKSHA256
			return ap.message1()
		}, "key descriptor version 3, want 2 for PSK"},
		{"key descriptor version 0", func(ap *testAP, _ *handshake) []byte {
			m := ap.message(infoPairwise)
			m.Info &^= infoVersion
			return m.marshal()
		}, "key descriptor version 0"},
		{"message 1/4 with a key index", func(ap *testAP, _ *handshake) []byte {
			m := ap.message(infoPairwise | 1<<4)
			return m.marshal()
		}, "unexpected message"},
		{"request bit", func(ap *testAP, _ *handshake) []byte {
			m := ap.message(infoPairwise | 1<<11)
			return m.marshal()
		}, "unexpected message"},
		{"message 3/4 first", func(ap *testAP, _ *handshake) []byte {
			ap.ptk = derivePTK(ap.akm, ap.pmk, ap.addr, ap.sta, ap.anonce, [nonceLen]byte{}, tkLen)
			return ap.message3()
		}, "without message 1/4"},
		{"group message 1/2 first", func(ap *testAP, _ *handshake) []byte {
			ap.ptk = derivePTK(ap.akm, ap.pmk, ap.addr, ap.sta, ap.anonce, [nonceLen]byte{}, tkLen)
			return ap.groupMessage1()
		}, "invalid MIC"},
		{"message 3/4 from an AP with another PMK", func(_ *testAP, sta *handshake) []byte {
			rogue.receiveMessage2Unchecked(mustHandle(t, sta, rogue.message1()).reply)
			return rogue.message3()
		}, "invalid MIC"},
		{"message 3/4 with a flipped bit", func(ap *testAP, sta *handshake) []byte {
			ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
			b := ap.message3()
			b[len(b)-1] ^= 1
			return b
		}, "invalid MIC"},
		// All of the MIC counts.
		{"message 3/4 with a flipped bit at the end of the MIC", func(ap *testAP, sta *handshake) []byte {
			ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
			b := ap.message3()
			b[micOffset+micLen-1] ^= 1
			return b
		}, "invalid MIC"},
		// The PTK is that of the ANonce in message 3/4.
		{"message 3/4 with another ANonce than its MIC's", func(ap *testAP, sta *handshake) []byte {
			ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
			ap.anonce[0]++
			return ap.message3()
		}, "invalid MIC"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ap, sta := newTestPair(t)
			wantIgnored(t, sta, tt.frame(ap, sta), tt.want)
		})
	}
}

// receiveMessage2Unchecked derives the PTK from message 2/4
// without verifying its MIC.
func (ap *testAP) receiveMessage2Unchecked(frame []byte) {
	m, err := parseKeyFrame(frame)
	if err != nil {
		ap.t.Fatal(err)
	}
	ap.ptk = derivePTK(ap.akm, ap.pmk, ap.addr, ap.sta, ap.anonce, m.Nonce, ap.tkLen)
}

func TestFatal(t *testing.T) {
	for _, tt := range []struct {
		name  string
		frame func(ap *testAP) []byte
		want  string
	}{
		{"message 3/4 without a group key", func(ap *testAP) []byte { return ap.message3With(apRSNE) }, "no group key"},
		{"message 3/4 with a group key of another length", func(ap *testAP) []byte {
			return ap.message3With(apRSNE, gtkKDE(1, bytes.Repeat([]byte{1}, 32)))
		}, "GTK of 32 bytes"},
		{"message 3/4 with an empty GTK KDE", func(ap *testAP) []byte {
			return ap.message3With(apRSNE, []byte{elemVendor, 4, 0x00, 0x0f, 0xac, 1})
		}, "truncated GTK"},
		{"message 3/4 with a group key for the pairwise key's slot", func(ap *testAP) []byte {
			return ap.message3With(apRSNE, gtkKDE(0, ap.gtk.key))
		}, "index 0"},
		{"message 3/4 with a group key of all zeros", func(ap *testAP) []byte {
			return ap.message3With(apRSNE, gtkKDE(1, make([]byte, tkLen)))
		}, "all zeros"},
		{"message 3/4 with two group keys", func(ap *testAP) []byte {
			return ap.message3With(apRSNE, ap.gtkKDE(), gtkKDE(2, ap.gtk.key))
		}, "more than one GTK"},
		{"message 3/4 with a truncated element", func(ap *testAP) []byte {
			return ap.message3With(apRSNE, ap.gtkKDE(), []byte{elemRSN, 200, 1, 0, 0, 0})
		}, "truncated element"},
		{"message 3/4 with data in the padding", func(ap *testAP) []byte {
			return ap.message3With(apRSNE, ap.gtkKDE(), []byte{elemVendor, 0, 0, 7})
		}, "invalid padding"},
		{"message 3/4 for a key of another length", func(ap *testAP) []byte {
			m := ap.message(infoPairwise | infoInstall | infoMIC | infoSecure | infoEncrypted)
			m.KeyLength = 32
			m.Nonce = ap.anonce
			m.data = ap.wrap(apRSNE, ap.gtkKDE())
			return ap.ptk.sign(m)
		}, "key length 32"},
		{"group message 1/2 for a key of another length", func(ap *testAP) []byte {
			mustHandle(ap.t, ap.station, ap.message3())
			m := ap.message(infoMIC | infoSecure | infoEncrypted)
			m.KeyLength = 32
			m.data = ap.wrap(ap.gtkKDE())
			return ap.ptk.sign(m)
		}, "key length 32"},
		{"message 3/4 without an IGTK, with management frame protection", func(ap *testAP) []byte {
			ap.station.mfp = true
			return ap.message3()
		}, "no IGTK"},
		{"message 3/4 retransmitted with another ANonce", func(ap *testAP) []byte {
			mustHandle(ap.t, ap.station, ap.message3())
			ap.anonce[0]++
			return ap.message3()
		}, "ANonce differs"},
		{"message 3/4 with key data that does not unwrap", func(ap *testAP) []byte {
			m := ap.message(infoPairwise | infoInstall | infoMIC | infoSecure | infoEncrypted)
			m.KeyLength = uint16(ap.tkLen)
			m.Nonce = ap.anonce
			m.data = make([]byte, 24)
			return ap.ptk.sign(m)
		}, "integrity check failed"},
		{"group message 1/2 without a group key", func(ap *testAP) []byte {
			mustHandle(ap.t, ap.station, ap.message3())
			return ap.groupMessage1With(ownRSNE)
		}, "no group key"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ap, sta := newTestPair(t)
			ap.station = sta
			ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
			wantFatal(t, sta, tt.frame(ap), tt.want)
		})
	}
}

// What we accept although it is unusual.
func TestTolerated(t *testing.T) {
	ap, sta := newTestPair(t)
	ap.complete(sta)

	// The key index of WPA1 in the reserved bits, and the group key's length.
	ap.gtk.index = 2
	m := ap.message(infoMIC | infoSecure | infoEncrypted | 2<<4)
	m.KeyLength = uint16(ap.tkLen)
	m.data = ap.wrap(ap.gtkKDE())
	if resp := mustHandle(t, sta, ap.ptk.sign(m)); resp.groupKeys == nil {
		t.Error("no group key from a group message 1/2 with a key index and a key length")
	}

	// Elements we do not know, and padding of one byte.
	ap.gtk.index = 1
	unknown := []byte{elemVendor, 5, 0x00, 0x0f, 0xac, 99, 1}
	resp := mustHandle(t, sta, ap.groupMessage1With(unknown, ap.gtkKDE(), []byte{7, 6, 1, 2, 3, 4, 5, 6}))
	if resp.groupKeys == nil {
		t.Error("no group key from key data with elements we do not know")
	}
}
