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

func TestPassphrases(t *testing.T) {
	psk := strings.Repeat("0123456789abcDEF", 4)
	for _, tt := range []struct {
		name, passphrase string
		want             string // hexadecimal; empty: any
		wantErr          string
	}{
		{name: "8 characters", passphrase: "password"},
		{name: "63 characters", passphrase: strings.Repeat("x", 63)},
		{name: "7 characters", passphrase: "passwor", wantErr: "passphrase of 7 bytes"},
		{name: "empty", passphrase: "", wantErr: "passphrase of 0 bytes"},
		{name: "65 characters", passphrase: strings.Repeat("x", 65), wantErr: "passphrase of 65 bytes"},
		// 32 characters of 2 bytes each.
		{name: "too long in UTF-8", passphrase: strings.Repeat("ä", 32), wantErr: "64 characters that are not a PSK"},
		{name: "the PSK", passphrase: psk, want: strings.ToLower(psk)},
		{name: "64 characters, not hexadecimal", passphrase: strings.Repeat("x", 64), wantErr: "not a PSK in hexadecimal"},
		{name: "a PSK of all zeros", passphrase: strings.Repeat("0", 64), wantErr: "all zeros"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := pmkFromPassphrase(tt.passphrase, "ssid")
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("pmkFromPassphrase() = %x, %v, want an error containing %q", got, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != pmkLen || tt.want != "" && hex.EncodeToString(got) != tt.want {
				t.Errorf("pmkFromPassphrase() = %x, want %s", got, tt.want)
			}
		})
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
		akm: akmPSK,
		kck: unhex(t, "c5f09e930ec8c0b15e02a9bb08d1d07c"),
		kek: unhex(t, "b4ad15f6067969a8372d0118689da13e"),
		tk:  unhex(t, "168c2d4397b22a825e93070d197b143d"),
	}
	opt := cmpPTK
	if diff := cmp.Diff(want, derivePTK(akmPSK, pmk, aa, spa, anonce, snonce, 16), opt); diff != "" {
		t.Errorf("derivePTK mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(want, derivePTK(akmPSK, pmk, spa, aa, snonce, anonce, 16), opt); diff != "" {
		t.Errorf("derivePTK with the roles swapped mismatch (-want +got):\n%s", diff)
	}
}

// IEEE 802.11-2024, J.13: the PTK for AKM SAE,
// whose last 32 bytes are a key for features we do not implement.
// All bytes depend on the output length, so we derive 80 like J.13.
func TestKDFSHA256(t *testing.T) {
	aa := unhex(t, "c0ffd4a8dbc1")
	spa := unhex(t, "00904c01c107")
	anonce := unhex(t, "be7a1ca284347b5bd67dbd2dfdb4d99f1afae0b88ba18e008718417e4b27ef5f")
	snonce := unhex(t, "404b012ffb43ed0fb43ea1f287c91f2506d21b4a92d74b5ea50c943350ce8671")
	data := append(minMax(aa, spa), minMax(anonce, snonce)...)
	got := kdfSHA256(unhex(t, "def43e5567e01ca6649265f19a290eeff8bd888f6c1d9cc9d10f04bd378f3cad"), "Pairwise key expansion", data, 80)
	want := unhex(t, "cd7b9e7555362df0b63568484a8112f5"+ // KCK
		"99cad3588da0f1e63fd190191039bb4b"+ // KEK
		"9e2e9377e7532e737a1bc250fe194a03"+ // TK
		"6c7fb97ceb55b01acff00f070942bdf5291feb4bee38e0365b25a250bb2ac9ff")
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("kdfSHA256 mismatch (-want +got):\n%s", diff)
	}
}

// recording is a 4-way handshake between hostapd and wpa_supplicant,
// captured in _hwsim (STATION=wpa_supplicant CAPTURE=1 SSID=gokrazy-hwsim).
// Both log the keys they derive when started with -dd -K.
// Neither shares code with us.
type recording struct {
	name                   string
	akm                    *akm
	passphrase, ssid       string
	aa, spa                net.HardwareAddr
	beaconRSNE             string
	msg1, msg2, msg3, msg4 string // hostapd sent 1 and 3
	pmk, kck, kek, tk      string
	gtk, igtk              string // the GTK has index 1, the IGTK 4
}

var recordings = []recording{
	{
		name:       "PSK",
		akm:        akmPSK,
		passphrase: "correct-horse-battery",
		ssid:       "gokrazy-hwsim",
		aa:         net.HardwareAddr{0x02, 0, 0, 0, 0, 0},
		spa:        net.HardwareAddr{0x02, 0, 0, 0, 1, 0},
		beaconRSNE: "30140100000fac040100000fac040100000fac020000",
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
	},
	{
		// HOSTAPD_EXTRA='wpa_key_mgmt=WPA-PSK-SHA256 ieee80211w=2'
		name:       "PSK-SHA256 with management frame protection",
		akm:        akmPSKSHA256,
		passphrase: "correct-horse-battery",
		ssid:       "gokrazy-hwsim",
		aa:         net.HardwareAddr{0x02, 0, 0, 0, 0, 0},
		spa:        net.HardwareAddr{0x02, 0, 0, 0, 1, 0},
		beaconRSNE: "30140100000fac040100000fac040100000fac06c000",
		msg1: "0203005f02008b0010000000000000000144968fb53de367756019145b73028c" +
			"bfe1e70ff72ae592c36834bcfa9a735d4f000000000000000000000000000000" +
			"0000000000000000000000000000000000000000000000000000000000000000" +
			"000000",
		msg2: "0103007b02010b000000000000000000011cf1652f31879a6ad70c9fc004fd45" +
			"7487416e5824661f6f5af89c05eec795c0000000000000000000000000000000" +
			"0000000000000000000000000000000000e614457c3ccc6ded6cd01f0bb4184f" +
			"cd001c301a0100000fac040100000fac040100000fac06c0000000000fac06",
		msg3: "020300b70213cb0010000000000000000244968fb53de367756019145b73028c" +
			"bfe1e70ff72ae592c36834bcfa9a735d4f000000000000000000000000000000" +
			"0000000000000000000000000000000000565f536f9fbe5f423cf21714182d9e" +
			"d500585331c08a52dc10c2caffb83c77af8a1bd8af22778d1620d9a66050d48f" +
			"f1a358c2c3720d1e69f529a1a0b0db836e14bd27760dde40ea7fd211cc9366a9" +
			"9e3fdb90108f7822a6ba72b25bab4fd1ebadfa9d13324715e33693",
		msg4: "0103005f02030b00000000000000000002000000000000000000000000000000" +
			"0000000000000000000000000000000000000000000000000000000000000000" +
			"0000000000000000000000000000000000f24489815e4d151a3bbd64b7546e35" +
			"6e0000",
		pmk:  "b4f3413a23811b8dcf53131c4fb01bd1a9b7076e823e3b768a8c24306e237cb6",
		kck:  "b477d6171c584cae8e476ed21e8fb059",
		kek:  "f126289888a306e77559ba4118d7e593",
		tk:   "e270115c24b1026c110c6c1f12b433c7",
		gtk:  "e202fe131cadc941587896b13f5dc567",
		igtk: "3f9db77a7c26dd21c05ecc9200605d78",
	},
}

// groupKeys returns the keys of message 3/4.
func (r *recording) groupKeys(t *testing.T) []*groupKey {
	keys := []*groupKey{{index: 1, key: unhex(t, r.gtk)}}
	if r.igtk != "" {
		keys = append(keys, &groupKey{index: 4, key: unhex(t, r.igtk)})
	}
	return keys
}

// The AKMs are compared by identity.
var cmpPTK = cmp.Options{cmp.AllowUnexported(ptk{}), cmp.Comparer(func(a, b *akm) bool { return a == b })}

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
	for _, r := range recordings {
		t.Run(r.name, func(t *testing.T) {
			pmk, err := pmkFromPassphrase(r.passphrase, r.ssid)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(unhex(t, r.pmk), pmk); diff != "" {
				t.Fatalf("PMK mismatch (-want +got):\n%s", diff)
			}
			p := derivePTK(r.akm, pmk, r.aa, r.spa, recorded(t, r.msg1).Nonce, recorded(t, r.msg2).Nonce, 16)
			want := &ptk{akm: r.akm, kck: unhex(t, r.kck), kek: unhex(t, r.kek), tk: unhex(t, r.tk)}
			if diff := cmp.Diff(want, p, cmpPTK); diff != "" {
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
			got := []*groupKey{kd.gtk}
			if kd.igtk != nil {
				got = append(got, kd.igtk)
			}
			if diff := cmp.Diff(r.groupKeys(t), got, cmp.AllowUnexported(groupKey{})); diff != "" {
				t.Errorf("group keys mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// TestRecordedHandshake answers hostapd's messages with wpa_supplicant's SNonce
// and expects wpa_supplicant's replies,
// except for the EAPOL version (wpa_supplicant sends 1, we echo the AP's 2)
// and hence the MIC.
// Message 2/4 carries the RSN element:
// ours for the AP's is the one wpa_supplicant chose.
func TestRecordedHandshake(t *testing.T) {
	for _, r := range recordings {
		t.Run(r.name, func(t *testing.T) {
			apRSNE := unhex(t, r.beaconRSNE)
			ri, err := parseRSNE(apRSNE)
			if err != nil {
				t.Fatal(err)
			}
			n, err := negotiate(ri, nil, capabilities{ciphers: withBIP, mfpOptional: true, psk: true})
			if err != nil {
				t.Fatal(err)
			}
			h := &handshake{akm: n.akm, ciphers: n.ciphers, pmk: unhex(t, r.pmk), aa: r.aa, spa: r.spa, rsne: n.own, apLink: apLink{apRSNE: apRSNE}, mfp: n.mfp}
			h.snonce, h.haveSNonce = recorded(t, r.msg2).Nonce, true
			kck := &ptk{akm: r.akm, kck: unhex(t, r.kck)}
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
				groupKeys:    r.groupKeys(t),
				authorize:    true,
			}
			if diff := cmp.Diff(want, resp, cmp.AllowUnexported(response{}, groupKey{})); diff != "" {
				t.Errorf("response to message 3/4 mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestParseKeyFrame(t *testing.T) {
	m1 := unhex(t, recordings[0].msg1)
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
