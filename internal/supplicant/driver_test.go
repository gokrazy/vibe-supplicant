package supplicant

import (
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
	withSAE := func(w *wiphyInfo) *wiphyInfo {
		w.flags |= unix.NL80211_FEATURE_SAE
		return w
	}
	for _, tt := range []struct {
		name        string
		w           *wiphyInfo
		saQueryErr  error
		cfg         Config
		want        labor
		mfpOptional bool
		asksSAQuery bool
	}{
		{
			name:        "mac80211",
			w:           withSAE(wiphyWith(t, mac80211, unix.NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211, unix.NL80211_EXT_FEATURE_CAN_REPLACE_PTK0)),
			want:        labor{eapolOverNL80211: true, sae: true},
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
			name: "brcmfmac",
			w:    withSAE(wiphyWith(t, fullMAC, unix.NL80211_EXT_FEATURE_4WAY_HANDSHAKE_STA_PSK)),
			want: labor{firmwareJoins: true, noPTKRekey: true, noSAE: "the driver authenticates in its firmware"},
		},
		{
			name:        "mac80211, told to use a packet socket",
			w:           withSAE(wiphyWith(t, mac80211, unix.NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211, unix.NL80211_EXT_FEATURE_CAN_REPLACE_PTK0)),
			cfg:         Config{EAPOLTransport: "packet"},
			want:        labor{sae: true},
			mfpOptional: true,
			asksSAQuery: true,
		},
		{
			name:        "mac80211, told not to renew the pairwise key",
			w:           withSAE(wiphyWith(t, mac80211, unix.NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211, unix.NL80211_EXT_FEATURE_CAN_REPLACE_PTK0)),
			cfg:         Config{NoPTKRekey: true},
			want:        labor{eapolOverNL80211: true, noPTKRekey: true, sae: true},
			mfpOptional: true,
			asksSAQuery: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := newLabor(tt.w, &nl80211{saQueryErr: tt.saQueryErr}, tt.cfg)
			if diff := cmp.Diff(tt.want, got, cmp.AllowUnexported(labor{}), cmp.Comparer(func(a, b error) bool { return a == b })); diff != "" {
				t.Errorf("newLabor() mismatch (-want +got):\n%s", diff)
			}
			if got.mfpOptional() != tt.mfpOptional || got.asksSAQuery() != tt.asksSAQuery {
				t.Errorf("mfpOptional() = %v, asksSAQuery() = %v, want %v, %v", got.mfpOptional(), got.asksSAQuery(), tt.mfpOptional, tt.asksSAQuery)
			}
		})
	}
}
