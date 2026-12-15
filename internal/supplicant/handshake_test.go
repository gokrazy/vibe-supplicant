package supplicant

import (
	"bytes"
	"errors"
	"net"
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
	pmk      []byte
	addr     net.HardwareAddr
	sta      net.HardwareAddr
	counter  uint64
	anonce   [nonceLen]byte
	ptk      *ptk
	gtk      groupKey
	renewing bool // sent a message 3/4 before
	station  *handshake
}

// PBKDF2 takes thousands of times longer
// than everything else a test or a fuzz iteration does.
var testPMK = sync.OnceValue(func() []byte {
	pmk, err := pmkFromPassphrase("correct-horse-battery", "test")
	if err != nil {
		panic(err)
	}
	return pmk
})

func newTestPair(t testing.TB) (*testAP, *handshake) {
	ap := &testAP{
		t:      t,
		pmk:    testPMK(),
		addr:   net.HardwareAddr{2, 0, 0, 0, 0, 0},
		sta:    net.HardwareAddr{2, 0, 0, 0, 1, 0},
		anonce: [nonceLen]byte{0xa},
		gtk:    groupKey{index: 1, key: bytes.Repeat([]byte{0x47}, 16), rsc: [6]byte{0x2a}},
	}
	return ap, newHandshake(ap.pmk, ap.addr, ap.sta, ownRSNE, apRSNE)
}

func (ap *testAP) message(info uint16) *keyFrame {
	ap.counter++
	return &keyFrame{keyHeader: keyHeader{
		Version:       2,
		Type:          eapolKey,
		Descriptor:    descriptorRSN,
		Info:          infoHMACSHA1 | infoAck | info,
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
	if want := uint16(infoHMACSHA1 | infoPairwise | infoMIC); m.Info != want {
		ap.t.Fatalf("message 2/4: key info %#04x, want %#04x", m.Info, want)
	}
	if m.ReplayCounter != ap.counter {
		ap.t.Fatalf("message 2/4: replay counter %d, want %d", m.ReplayCounter, ap.counter)
	}
	if !bytes.Equal(m.data, ownRSNE) {
		ap.t.Fatalf("message 2/4: key data %x, want our RSN element", m.data)
	}
	ap.ptk = derivePTK(ap.pmk, ap.addr, ap.sta, ap.anonce, m.Nonce)
	if !ap.ptk.verifies(m) {
		ap.t.Fatal("message 2/4: invalid MIC")
	}
}

func (ap *testAP) message3() []byte { return ap.message3With(apRSNE, ap.gtkKDE()) }

// message3With returns message 3/4 with the given elements as key data.
func (ap *testAP) message3With(elems ...[]byte) []byte {
	m := ap.message(infoPairwise | infoInstall | infoMIC | infoSecure | infoEncrypted)
	m.KeyLength = tkLen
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
	resp, err := sta.handle(frame)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func wantIgnored(t *testing.T, sta *handshake, frame []byte, substr string) {
	t.Helper()
	_, err := sta.handle(frame)
	if _, fatal := errors.AsType[*fatalError](err); err == nil || fatal || !strings.Contains(err.Error(), substr) {
		t.Fatalf("handle() = %v, want a non-fatal error containing %q", err, substr)
	}
}

func wantFatal(t *testing.T, sta *handshake, frame []byte, substr string) {
	t.Helper()
	_, err := sta.handle(frame)
	if _, fatal := errors.AsType[*fatalError](err); !fatal || !strings.Contains(err.Error(), substr) {
		t.Fatalf("handle() = %v, want a fatal error containing %q", err, substr)
	}
}

var cmpResponse = cmp.AllowUnexported(response{}, groupKey{})

func TestHandshakes(t *testing.T) {
	ap, sta := newTestPair(t)

	resp := mustHandle(t, sta, ap.message1())
	if diff := cmp.Diff(&response{reply: resp.reply}, resp, cmpResponse); diff != "" {
		t.Fatalf("response to message 1/4 mismatch (-want +got):\n%s", diff)
	}
	ap.receiveMessage2(resp.reply)

	resp = mustHandle(t, sta, ap.message3())
	want := &response{reply: resp.reply, pairwiseKey: ap.ptk.tk, groupKey: &ap.gtk, authorize: true}
	if diff := cmp.Diff(want, resp, cmpResponse); diff != "" {
		t.Fatalf("response to message 3/4 mismatch (-want +got):\n%s", diff)
	}
	m4, err := parseKeyFrame(resp.reply)
	if err != nil {
		t.Fatal(err)
	}
	if want := uint16(infoHMACSHA1 | infoPairwise | infoMIC | infoSecure); m4.Info != want {
		t.Errorf("message 4/4: key info %#04x, want %#04x", m4.Info, want)
	}
	if m4.ReplayCounter != ap.counter || !ap.ptk.verifies(m4) || m4.Nonce != [nonceLen]byte{} || len(m4.data) != 0 {
		t.Error("message 4/4: wrong replay counter, invalid MIC, or unexpected nonce or key data")
	}

	ap.gtk = groupKey{index: 2, key: bytes.Repeat([]byte{0x48}, 16), rsc: [6]byte{1, 2, 3, 4, 5, 6}}
	g1 := ap.groupMessage1()
	resp = mustHandle(t, sta, g1)
	if diff := cmp.Diff(&response{reply: resp.reply, groupKey: &ap.gtk}, resp, cmpResponse); diff != "" {
		t.Fatalf("response to group message 1/2 mismatch (-want +got):\n%s", diff)
	}
	g2, err := parseKeyFrame(resp.reply)
	if err != nil {
		t.Fatal(err)
	}
	if want := uint16(infoHMACSHA1 | infoMIC | infoSecure); g2.Info != want || g2.ReplayCounter != ap.counter || !ap.ptk.verifies(g2) {
		t.Errorf("group message 2/2: key info %#04x (want %#04x), wrong replay counter or invalid MIC", g2.Info, want)
	}

	wantIgnored(t, sta, g1, "replayed")
}

func TestPTKRekey(t *testing.T) {
	ap, sta := newTestPair(t)
	first := ap.complete(sta)

	ap.anonce = [nonceLen]byte{0xb}
	resp := ap.complete(sta)
	if bytes.Equal(resp.pairwiseKey, first.pairwiseKey) {
		t.Error("the same pairwise key after renewing it")
	}
	// The group key is still the same one.
	want := &response{reply: resp.reply, pairwiseKey: ap.ptk.tk}
	if diff := cmp.Diff(want, resp, cmpResponse); diff != "" {
		t.Errorf("response to the second message 3/4 mismatch (-want +got):\n%s", diff)
	}
	// The group key handshake uses the new keys.
	mustHandle(t, sta, ap.groupMessage1())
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
	// The 4-way handshake once more, with the same nonces.
	noKeys("message 3/4 after a retransmitted message 1/4", ap.complete(sta))

	// A new group key under the index of the old one is a new key.
	ap.gtk.key = bytes.Repeat([]byte{0x49}, 16)
	resp := mustHandle(t, sta, ap.groupMessage1())
	if diff := cmp.Diff(&response{reply: resp.reply, groupKey: &ap.gtk}, resp, cmpResponse); diff != "" {
		t.Errorf("response to group message 1/2 with a new key mismatch (-want +got):\n%s", diff)
	}
	noKeys("its retransmission", mustHandle(t, sta, ap.groupMessage1()))

	// The same key under another index must be installed, too:
	// the AP will use that index.
	ap.gtk.index = 2
	resp = mustHandle(t, sta, ap.groupMessage1())
	if diff := cmp.Diff(&response{reply: resp.reply, groupKey: &ap.gtk}, resp, cmpResponse); diff != "" {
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
			resp, err := sta.handle(ap.message3With(append(tt.rsnes, ap.gtkKDE())...))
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
		{"key data beyond the frame", func(ap *testAP, _ *handshake) []byte {
			b := ap.message1()
			b[keyHeaderLen-1] = 1
			return b
		}, "shorter than its key data"},
		{"request bit", func(ap *testAP, _ *handshake) []byte {
			m := ap.message(infoPairwise | 1<<11)
			return m.marshal()
		}, "unexpected message"},
		{"message 3/4 first", func(ap *testAP, _ *handshake) []byte {
			ap.ptk = derivePTK(ap.pmk, ap.addr, ap.sta, ap.anonce, [nonceLen]byte{})
			return ap.message3()
		}, "invalid MIC"},
		{"group message 1/2 first", func(ap *testAP, _ *handshake) []byte {
			ap.ptk = derivePTK(ap.pmk, ap.addr, ap.sta, ap.anonce, [nonceLen]byte{})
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
	ap.ptk = derivePTK(ap.pmk, ap.addr, ap.sta, ap.anonce, m.Nonce)
}

func TestFatal(t *testing.T) {
	for _, tt := range []struct {
		name  string
		frame func(ap *testAP) []byte
		want  string
	}{
		{"message 3/4 without a group key", func(ap *testAP) []byte { return ap.message3With(ownRSNE) }, "no group key"},
		{"message 3/4 with a group key of another length", func(ap *testAP) []byte {
			return ap.message3With(gtkKDE(1, make([]byte, 5)))
		}, "no group key"},
		{"message 3/4 with key data that does not unwrap", func(ap *testAP) []byte {
			m := ap.message(infoPairwise | infoInstall | infoMIC | infoSecure | infoEncrypted)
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
