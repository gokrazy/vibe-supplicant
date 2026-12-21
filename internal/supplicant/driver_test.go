package supplicant

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// wiphyWith returns what a driver with the given commands
// and extended features reports, as the kernel encodes it.
func wiphyWith(t *testing.T, commands []uint32, features ...int) *wiphyInfo {
	t.Helper()
	ae := netlink.NewAttributeEncoder()
	ae.Nested(unix.NL80211_ATTR_SUPPORTED_COMMANDS, func(ae *netlink.AttributeEncoder) error {
		for i, c := range commands {
			ae.Uint32(uint16(i+1), c)
		}
		return nil
	})
	ae.Uint8(unix.NL80211_ATTR_MAX_NUM_SCAN_SSIDS, 4)
	ae.Bytes(unix.NL80211_ATTR_EXT_CAPA, []byte{4, 0, 0, 0, 0, 0, 0, 0x40}) // like mac80211's
	ext := make([]byte, 8)
	for _, f := range features {
		ext[f/8] |= 1 << (f % 8)
	}
	ae.Bytes(unix.NL80211_ATTR_EXT_FEATURES, ext)
	b, err := ae.Encode()
	if err != nil {
		t.Fatal(err)
	}
	a, err := parseAttrs(b)
	if err != nil {
		t.Fatal(err)
	}
	var w wiphyInfo
	if err := w.add(a); err != nil {
		t.Fatal(err)
	}
	return &w
}

func TestLabor(t *testing.T) {
	mac80211 := []uint32{unix.NL80211_CMD_CONNECT, unix.NL80211_CMD_AUTHENTICATE, unix.NL80211_CMD_ASSOCIATE}
	fullMAC := []uint32{unix.NL80211_CMD_CONNECT}
	refused := errors.New("operation not supported")
	withMFP := func(w *wiphyInfo) *wiphyInfo {
		w.ciphers = append(w.ciphers, cipherCCMP, cipherBIPCMAC)
		return w
	}
	withSAE := func(w *wiphyInfo) *wiphyInfo {
		w.flags |= unix.NL80211_FEATURE_SAE
		return w
	}
	for _, tt := range []struct {
		name        string
		w           *wiphyInfo
		saQueryErr  error
		saeFrames   error
		btm         error
		cfg         Config
		want        labor
		mfpOptional bool
		asksSAQuery bool
	}{
		{
			name:        "mac80211",
			w:           withSAE(wiphyWith(t, mac80211, unix.NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211, unix.NL80211_EXT_FEATURE_CAN_REPLACE_PTK0)),
			want:        labor{eapolOverNL80211: true, sae: saeByUs},
			mfpOptional: true,
			asksSAQuery: true,
		},
		{
			name:        "mac80211, no SA Query responses",
			w:           wiphyWith(t, mac80211, unix.NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211),
			saQueryErr:  refused,
			want:        labor{eapolOverNL80211: true, noPTKRekey: true, saQueryErr: refused, noSAE: "the driver does not support it"},
			mfpOptional: true,
		},
		{
			name:        "mac80211, no BTM requests",
			w:           withSAE(wiphyWith(t, mac80211, unix.NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211, unix.NL80211_EXT_FEATURE_CAN_REPLACE_PTK0)),
			btm:         refused,
			want:        labor{eapolOverNL80211: true, btmErr: refused, sae: saeByUs},
			mfpOptional: true,
			asksSAQuery: true,
		},
		{
			name: "brcmfmac",
			w:    withSAE(wiphyWith(t, fullMAC, unix.NL80211_EXT_FEATURE_4WAY_HANDSHAKE_STA_PSK)),
			want: labor{firmwareJoins: true, noPTKRekey: true, noSAE: "the driver authenticates in its firmware, which neither does SAE nor lets us do it"},
		},
		{
			name: "brcmfmac, the firmware does SAE",
			w:    withMFP(wiphyWith(t, fullMAC, unix.NL80211_EXT_FEATURE_4WAY_HANDSHAKE_STA_PSK, unix.NL80211_EXT_FEATURE_SAE_OFFLOAD)),
			want: labor{firmwareJoins: true, noPTKRekey: true, sae: saeInFirmware},
		},
		{
			// SAE requires management frame protection.
			name: "brcmfmac, the firmware does SAE, but no BIP",
			w:    wiphyWith(t, fullMAC, unix.NL80211_EXT_FEATURE_4WAY_HANDSHAKE_STA_PSK, unix.NL80211_EXT_FEATURE_SAE_OFFLOAD),
			want: labor{firmwareJoins: true, noPTKRekey: true, noSAE: "the driver authenticates in its firmware, which neither does SAE nor lets us do it"},
		},
		{
			name: "brcmfmac, the firmware has us do SAE",
			w:    withMFP(withSAE(wiphyWith(t, fullMAC, unix.NL80211_EXT_FEATURE_4WAY_HANDSHAKE_STA_PSK))),
			want: labor{firmwareJoins: true, noPTKRekey: true, sae: saeForFirmware},
		},
		{
			name:      "brcmfmac, the firmware has us do SAE, but the AP's frames do not reach us",
			w:         withMFP(withSAE(wiphyWith(t, fullMAC, unix.NL80211_EXT_FEATURE_4WAY_HANDSHAKE_STA_PSK))),
			saeFrames: refused,
			want:      labor{firmwareJoins: true, noPTKRekey: true, noSAE: "the driver lets us do SAE for its firmware, but does not pass us the AP's SAE frames: operation not supported"},
		},
		{
			// A firmware that does SAE itself comes first.
			name: "brcmfmac, the firmware does SAE and would let us",
			w:    withMFP(withSAE(wiphyWith(t, fullMAC, unix.NL80211_EXT_FEATURE_4WAY_HANDSHAKE_STA_PSK, unix.NL80211_EXT_FEATURE_SAE_OFFLOAD))),
			want: labor{firmwareJoins: true, noPTKRekey: true, sae: saeInFirmware},
		},
		{
			name:        "mac80211, told to use a packet socket",
			w:           withSAE(wiphyWith(t, mac80211, unix.NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211, unix.NL80211_EXT_FEATURE_CAN_REPLACE_PTK0)),
			cfg:         Config{EAPOLTransport: "packet"},
			want:        labor{sae: saeByUs},
			mfpOptional: true,
			asksSAQuery: true,
		},
		{
			name:        "mac80211 with beacon protection",
			w:           withSAE(wiphyWith(t, mac80211, unix.NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211, unix.NL80211_EXT_FEATURE_CAN_REPLACE_PTK0, unix.NL80211_EXT_FEATURE_BEACON_PROTECTION_CLIENT)),
			want:        labor{eapolOverNL80211: true, beaconProt: true, sae: saeByUs},
			mfpOptional: true,
			asksSAQuery: true,
		},
		{
			// It reads the feature of APs as well, like the kernel.
			name:        "mac80211 with beacon protection for APs",
			w:           withSAE(wiphyWith(t, mac80211, unix.NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211, unix.NL80211_EXT_FEATURE_CAN_REPLACE_PTK0, unix.NL80211_EXT_FEATURE_BEACON_PROTECTION)),
			want:        labor{eapolOverNL80211: true, beaconProt: true, sae: saeByUs},
			mfpOptional: true,
			asksSAQuery: true,
		},
		{
			name:        "mac80211 with beacon protection, told not to use it",
			w:           withSAE(wiphyWith(t, mac80211, unix.NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211, unix.NL80211_EXT_FEATURE_CAN_REPLACE_PTK0, unix.NL80211_EXT_FEATURE_BEACON_PROTECTION_CLIENT)),
			cfg:         Config{NoBeaconProtection: true},
			want:        labor{eapolOverNL80211: true, sae: saeByUs},
			mfpOptional: true,
			asksSAQuery: true,
		},
		{
			name:        "mac80211, told not to renew the pairwise key",
			w:           withSAE(wiphyWith(t, mac80211, unix.NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211, unix.NL80211_EXT_FEATURE_CAN_REPLACE_PTK0)),
			cfg:         Config{NoPTKRekey: true},
			want:        labor{eapolOverNL80211: true, noPTKRekey: true, sae: saeByUs},
			mfpOptional: true,
			asksSAQuery: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := newLabor(tt.w, &nl80211{saQueryErr: tt.saQueryErr, saeFramesErr: tt.saeFrames, btmErr: tt.btm}, tt.cfg)
			if diff := cmp.Diff(tt.want, got, cmp.AllowUnexported(labor{}), cmp.Comparer(func(a, b error) bool { return a == b })); diff != "" {
				t.Errorf("newLabor() mismatch (-want +got):\n%s", diff)
			}
			if got.mfpOptional() != tt.mfpOptional || got.asksSAQuery() != tt.asksSAQuery {
				t.Errorf("mfpOptional() = %v, asksSAQuery() = %v, want %v, %v", got.mfpOptional(), got.asksSAQuery(), tt.mfpOptional, tt.asksSAQuery)
			}
			// All are what we do unless the firmware joins.
			if got.rsnOverriding() != tt.mfpOptional || got.cachesPMKs() != tt.mfpOptional || got.roams() != tt.mfpOptional {
				t.Errorf("rsnOverriding() = %v, cachesPMKs() = %v, roams() = %v, want %v", got.rsnOverriding(), got.cachesPMKs(), got.roams(), tt.mfpOptional)
			}
			if want := tt.mfpOptional && tt.btm == nil; got.answersBTM() != want {
				t.Errorf("answersBTM() = %v, want %v", got.answersBTM(), want)
			}
		})
	}
}

func TestEAPOLOnPacketSocket(t *testing.T) {
	psk, inFirmware := &negotiation{akm: akmPSK}, &negotiation{akm: akmSAE, offload: true}
	withMFP := &negotiation{akm: akmPSKSHA256, mfp: true}
	for _, tt := range []struct {
		name         string
		l            labor
		n            *negotiation
		want, probes bool
	}{
		// mac80211 probes the AP itself.
		{"via nl80211", labor{eapolOverNL80211: true}, psk, false, false},
		{"mac80211, told to use a packet socket", labor{}, psk, true, true},
		{"brcmfmac", labor{firmwareJoins: true}, psk, true, true},
		{"brcmfmac, MFP", labor{firmwareJoins: true}, withMFP, true, true},
		// The firmware does the key handshakes: no EAPOL frame is for us.
		{"brcmfmac, SAE in firmware", labor{firmwareJoins: true, sae: saeInFirmware}, inFirmware, false, true},
	} {
		if got := tt.l.eapolOnPacketSocket(tt.n); got != tt.want {
			t.Errorf("%s: eapolOnPacketSocket() = %v, want %v", tt.name, got, tt.want)
		}
		if got := tt.l.probesAP(); got != tt.probes {
			t.Errorf("%s: probesAP() = %v, want %v", tt.name, got, tt.probes)
		}
	}
}

func TestStationAssociated(t *testing.T) {
	const assoc = 1 << unix.NL80211_STA_FLAG_ASSOCIATED
	const authorized = 1 << unix.NL80211_STA_FLAG_AUTHORIZED
	reply := func(flags []byte) []byte {
		ae := netlink.NewAttributeEncoder()
		ae.Uint32(unix.NL80211_ATTR_IFINDEX, 3)
		ae.Bytes(unix.NL80211_ATTR_MAC, []byte{2, 0, 0, 0, 0, 1})
		ae.Nested(unix.NL80211_ATTR_STA_INFO, func(nae *netlink.AttributeEncoder) error {
			nae.Uint32(unix.NL80211_STA_INFO_INACTIVE_TIME, 1000)
			if flags != nil {
				nae.Bytes(unix.NL80211_STA_INFO_STA_FLAGS, flags)
			}
			return nil
		})
		b, err := ae.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	flags := func(mask, set uint32) []byte {
		return binary.NativeEndian.AppendUint32(binary.NativeEndian.AppendUint32(nil, mask), set)
	}
	for _, tt := range []struct {
		name  string
		reply []byte
		want  bool
	}{
		{"associated", reply(flags(assoc|authorized, assoc|authorized)), true},
		// brcmfmac, after its firmware dropped the association silently.
		{"not associated", reply(flags(assoc|authorized, 0)), false},
		{"flag not reported", reply(flags(authorized, authorized)), true},
		{"no flags", reply(nil), true},
		{"short flags", reply([]byte{1, 2, 3}), true},
	} {
		got, err := stationAssociated(tt.reply)
		if err != nil || got != tt.want {
			t.Errorf("%s: stationAssociated() = %v, %v, want %v", tt.name, got, err, tt.want)
		}
	}
}

func TestWiphyMaxScanSSIDs(t *testing.T) {
	if got := wiphyWith(t, nil).maxScanSSIDs; got != 4 {
		t.Errorf("maxScanSSIDs = %d, want 4", got)
	}
}

func TestWiphyExtCapa(t *testing.T) {
	if got, want := wiphyWith(t, nil).extCapa, []byte{4, 0, 0, 0, 0, 0, 0, 0x40}; !bytes.Equal(got, want) {
		t.Errorf("extCapa = %x, want %x", got, want)
	}
}
