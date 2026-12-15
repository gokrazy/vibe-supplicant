package supplicant

import (
	"bytes"
	"encoding/hex"
	"net"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// IEEE 802.11-2020, J.4.2.
func TestPMKFromPassphrase(t *testing.T) {
	for _, tt := range []struct {
		passphrase, ssid, want string
	}{
		{"password", "IEEE", "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"},
		{"ThisIsAPassword", "ThisIsASSID", "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af"},
		{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ", "becb93866bb8c3832cb777c2f559807c8c59afcb6eae734885001300a981cc62"},
	} {
		got, err := pmkFromPassphrase(tt.passphrase, tt.ssid)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(unhex(t, tt.want), got); diff != "" {
			t.Errorf("pmkFromPassphrase(%q, %q) mismatch (-want +got):\n%s", tt.passphrase, tt.ssid, diff)
		}
	}
}

// IEEE 802.11-2020, J.3.
func TestPRF(t *testing.T) {
	for _, tt := range []struct {
		key, data []byte
		want      string
	}{
		{
			bytes.Repeat([]byte{0x0b}, 20),
			[]byte("Hi There"),
			"bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee" +
				"75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a",
		},
		{
			[]byte("Jefe"),
			[]byte("what do ya want for nothing?"),
			"51f4de5b33f249adf81aeb713a3c20f4fe631446fabdfa58244759ae58ef9009" +
				"a99abf4eac2ca5fa87e692c440eb40023e7babb206d61de7b92f41529092b8fc",
		},
		{
			bytes.Repeat([]byte{0xaa}, 20),
			bytes.Repeat([]byte{0xdd}, 50),
			"e1ac546ec4cb636f9976487be5c86be17a0252ca5d8d8df12cfb0473525249ce" +
				"9dd8d177ead710bc9b590547239107aef7b4abd43d87f0a68f1cbd9e2b6f7607",
		},
	} {
		if diff := cmp.Diff(unhex(t, tt.want), prf(tt.key, "prefix", tt.data, 64)); diff != "" {
			t.Errorf("prf(%x) mismatch (-want +got):\n%s", tt.key, diff)
		}
	}
}

// TestDerivePTK checks the order of addresses and nonces
// with an AP whose address and nonce are the larger ones
// (in the recording below, the AP's address is the smaller one).
// The inputs are those of IEEE 802.11-2024, J.13;
// the expected keys were computed with Python's hmac module.
func TestDerivePTK(t *testing.T) {
	pmk := unhex(t, "def43e5567e01ca6649265f19a290eeff8bd888f6c1d9cc9d10f04bd378f3cad")
	aa := net.HardwareAddr(unhex(t, "c0ffd4a8dbc1"))
	spa := net.HardwareAddr(unhex(t, "00904c01c107"))
	anonce := [nonceLen]byte(unhex(t, "be7a1ca284347b5bd67dbd2dfdb4d99f1afae0b88ba18e008718417e4b27ef5f"))
	snonce := [nonceLen]byte(unhex(t, "404b012ffb43ed0fb43ea1f287c91f2506d21b4a92d74b5ea50c943350ce8671"))
	want := &ptk{
		kck: unhex(t, "c5f09e930ec8c0b15e02a9bb08d1d07c"),
		kek: unhex(t, "b4ad15f6067969a8372d0118689da13e"),
		tk:  unhex(t, "168c2d4397b22a825e93070d197b143d"),
	}
	opt := cmp.AllowUnexported(ptk{})
	if diff := cmp.Diff(want, derivePTK(pmk, aa, spa, anonce, snonce), opt); diff != "" {
		t.Errorf("derivePTK mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(want, derivePTK(pmk, spa, aa, snonce, anonce), opt); diff != "" {
		t.Errorf("derivePTK with the roles swapped mismatch (-want +got):\n%s", diff)
	}
}

// recording is a 4-way handshake between hostapd and wpa_supplicant,
// captured in _hwsim (STATION=wpa_supplicant CAPTURE=1 SSID=gokrazy-hwsim).
// Both log the keys they derive when started with -dd -K.
// Neither shares code with us.
var recording = struct {
	passphrase, ssid       string
	aa, spa                net.HardwareAddr
	msg1, msg2, msg3, msg4 string // hostapd sent 1 and 3
	pmk, kck, kek, tk, gtk string // the GTK has index 1
}{
	passphrase: "correct-horse-battery",
	ssid:       "gokrazy-hwsim",
	aa:         net.HardwareAddr{0x02, 0, 0, 0, 0, 0},
	spa:        net.HardwareAddr{0x02, 0, 0, 0, 1, 0},
	msg1: "0203005f02008a00100000000000000001564e5b4d2b061974e722c82a319377" +
		"0795f8cdd560f04bbb49954692e21140ff000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		"000000",
	msg2: "0103007502010a000000000000000000019cf64fb340bd8aa32c694f9017d182" +
		"dbea4ba39d8967584cc3cef854c8d011ec000000000000000000000000000000" +
		"000000000000000000000000000000000053d51941024e06915cda1ae3d35e17" +
		"9a001630140100000fac040100000fac040100000fac020000",
	msg3: "020300970213ca00100000000000000002564e5b4d2b061974e722c82a319377" +
		"0795f8cdd560f04bbb49954692e21140ff000000000000000000000000000000" +
		"00000000000000000000000000000000001f35250924900932eb4511e235a700" +
		"5f00388a69a2f5ace5ffb0b9913b34022917f694564da0204cd5d9cb2630536e" +
		"ded926f831cb121810b118f759a7d6b5322f7b12df4a0e36d46294",
	msg4: "0103005f02030a00000000000000000002000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		"0000000000000000000000000000000000521d7eb17b11b67103da17c3be0b6d" +
		"930000",
	pmk: "b4f3413a23811b8dcf53131c4fb01bd1a9b7076e823e3b768a8c24306e237cb6",
	kck: "e69ad04f76d5a0e3ded4b3389bdb3d0c",
	kek: "de24e11d72bc8757924e4eda8929520f",
	tk:  "471a633c6e1b312cb7823a488ac158a9",
	gtk: "ee430eef973a301d3bd34911c922f931",
}

func recorded(t *testing.T, s string) *keyFrame {
	t.Helper()
	f, err := parseKeyFrame(unhex(t, s))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// TestRecordedKeys checks that we derive the keys
// that hostapd and wpa_supplicant derived,
// and that we agree with them on the MICs.
func TestRecordedKeys(t *testing.T) {
	r := recording
	pmk, err := pmkFromPassphrase(r.passphrase, r.ssid)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(unhex(t, r.pmk), pmk); diff != "" {
		t.Fatalf("PMK mismatch (-want +got):\n%s", diff)
	}
	p := derivePTK(pmk, r.aa, r.spa, recorded(t, r.msg1).Nonce, recorded(t, r.msg2).Nonce)
	want := &ptk{kck: unhex(t, r.kck), kek: unhex(t, r.kek), tk: unhex(t, r.tk)}
	if diff := cmp.Diff(want, p, cmp.AllowUnexported(ptk{})); diff != "" {
		t.Fatalf("PTK mismatch (-want +got):\n%s", diff)
	}
	for name, msg := range map[string]string{"2/4": r.msg2, "3/4": r.msg3, "4/4": r.msg4} {
		if !p.verifies(recorded(t, msg)) {
			t.Errorf("message %s: MIC does not verify", name)
		}
	}
	keyData, err := aesKeyUnwrap(p.kek, recorded(t, r.msg3).data)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := parseKeyData(keyData)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(&groupKey{index: 1, key: unhex(t, r.gtk)}, kd.gtk, cmp.AllowUnexported(groupKey{})); diff != "" {
		t.Errorf("GTK mismatch (-want +got):\n%s", diff)
	}
}

// TestRecordedHandshake answers hostapd's messages with wpa_supplicant's SNonce
// and expects wpa_supplicant's replies,
// except for the EAPOL version (wpa_supplicant sends 1, we echo the AP's 2)
// and hence the MIC.
func TestRecordedHandshake(t *testing.T) {
	r := recording
	// On mac80211_hwsim, hostapd's RSN element is the same as ours.
	h := &handshake{pmk: unhex(t, r.pmk), aa: r.aa, spa: r.spa, rsne: ownRSNE, apRSNE: ownRSNE}
	h.snonce, h.haveSNonce = recorded(t, r.msg2).Nonce, true
	kck := &ptk{kck: unhex(t, r.kck)}
	check := func(name string, got []byte, wantHex string) {
		t.Helper()
		f, err := parseKeyFrame(got)
		if err != nil {
			t.Fatal(err)
		}
		if !kck.verifies(f) {
			t.Errorf("message %s: MIC does not verify with the recorded KCK", name)
		}
		want := unhex(t, wantHex)
		want[0] = 2
		copy(want[micOffset:micOffset+micLen], got[micOffset:])
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("message %s mismatch (-want +got):\n%s", name, diff)
		}
	}

	resp, err := h.handle(unhex(t, r.msg1), frameUnencrypted)
	if err != nil {
		t.Fatal(err)
	}
	check("2/4", resp.reply, r.msg2)

	resp, err = h.handle(unhex(t, r.msg3), frameUnencrypted)
	if err != nil {
		t.Fatal(err)
	}
	check("4/4", resp.reply, r.msg4)
	want := &response{
		replyInClear: true,
		reply:        resp.reply,
		pairwiseKey:  unhex(t, r.tk),
		groupKeys:    []*groupKey{{index: 1, key: unhex(t, r.gtk)}},
		authorize:    true,
	}
	if diff := cmp.Diff(want, resp, cmp.AllowUnexported(response{}, groupKey{})); diff != "" {
		t.Errorf("response to message 3/4 mismatch (-want +got):\n%s", diff)
	}
}

func TestParseKeyFrame(t *testing.T) {
	m1 := unhex(t, recording.msg1)
	// Short frames are padded to the minimum size of an Ethernet frame.
	f, err := parseKeyFrame(append(bytes.Clone(m1), 0, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(m1, f.raw); diff != "" {
		t.Errorf("raw frame mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(m1, f.marshal()); diff != "" {
		t.Errorf("marshal(parse) mismatch (-want +got):\n%s", diff)
	}
}
