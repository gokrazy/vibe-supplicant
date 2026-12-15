package supplicant

import (
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func ssidElement(ssid string) []byte { return append([]byte{elemSSID, byte(len(ssid))}, ssid...) }

func u32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func TestParseBSS(t *testing.T) {
	bssid := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	marshal := func(ies []byte) []byte {
		b, err := netlink.MarshalAttributes([]netlink.Attribute{
			{Type: unix.NL80211_BSS_BSSID, Data: bssid},
			{Type: unix.NL80211_BSS_FREQUENCY, Data: u32(2437)},
			{Type: unix.NL80211_BSS_SIGNAL_MBM, Data: u32(uint32(0x100000000 - 4200))},
			{Type: unix.NL80211_BSS_SEEN_MS_AGO, Data: u32(1500)},
			{Type: unix.NL80211_BSS_INFORMATION_ELEMENTS, Data: ies},
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	rates := []byte{1, 2, 0x82, 0x84}

	got, err := parseBSS(marshal(append(append(ssidElement("vibe"), rates...), apRSNE...)))
	if err != nil {
		t.Fatal(err)
	}
	want := &bss{
		bssid:   bssid,
		freqMHz: 2437,
		signal:  -4200,
		seenAgo: 1500 * time.Millisecond,
		ssid:    []byte("vibe"),
		rsnes:   [][]byte{apRSNE},
	}
	if diff := cmp.Diff(want, got, cmp.AllowUnexported(bss{})); diff != "" {
		t.Errorf("parseBSS() mismatch (-want +got):\n%s", diff)
	}
	if got, want := got.signalString(), "-42 dBm"; got != want {
		t.Errorf("signalString() = %q, want %q", got, want)
	}

	// A truncated element ends the list.
	got, err = parseBSS(marshal(append(ssidElement("vibe"), apRSNE[:10]...)))
	if err != nil || len(got.rsnes) != 0 {
		t.Errorf("parseBSS(truncated RSN element) = %+v, %v, want no RSN element", got, err)
	}

	// Which SSID would we compare?
	if got, err := parseBSS(marshal(append(ssidElement("vibe"), ssidElement("other")...))); err == nil {
		t.Errorf("parseBSS(two SSIDs) = %+v, want an error", got)
	}
	if got, err := parseBSS([]byte{4, 0, 1, 0}); err == nil {
		t.Errorf("parseBSS(no BSSID) = %+v, want an error", got)
	}
}

func TestChooseAP(t *testing.T) {
	ap := func(last byte, signal int32) *bss {
		return &bss{
			bssid:  net.HardwareAddr{2, 0, 0, 0, 0, last},
			signal: signal,
			ssid:   []byte("vibe"),
			rsnes:  [][]byte{apRSNE},
		}
	}
	with := func(b *bss, change func(*bss)) *bss {
		change(b)
		return b
	}
	wpa3 := unhex(t, "30140100000fac040100000fac040100000fac08cc00")
	for _, tt := range []struct {
		name     string
		bsses    []*bss
		avoid    byte
		sae      saeWay
		pskFirst bool
		want     byte
		wantErr  string
		wantLog  string
	}{
		{name: "nothing found", wantErr: `no suitable AP found for SSID "vibe"`},
		{name: "the only one", bsses: []*bss{ap(1, -7000)}, want: 1},
		{name: "the strongest", bsses: []*bss{ap(1, -7000), ap(2, -4000), ap(3, -5000)}, want: 2},
		{name: "unknown signal is the weakest", bsses: []*bss{ap(1, math.MinInt32), ap(2, -9000)}, want: 2},
		{name: "not one that failed recently", bsses: []*bss{ap(1, -7000), ap(2, -4000), ap(3, -5000)}, avoid: 2, want: 3},
		{name: "one that failed, if it is the only one", bsses: []*bss{ap(2, -4000)}, avoid: 2, want: 2, wantLog: "failed recently"},
		{name: "other networks", bsses: []*bss{
			ap(1, -7000),
			with(ap(2, -4000), func(b *bss) { b.ssid = []byte("vibe2") }),
			with(ap(3, -4000), func(b *bss) { b.ssid = nil }),
		}, want: 1},
		{name: "results of earlier scans", bsses: []*bss{
			ap(1, -7000),
			with(ap(2, -4000), func(b *bss) { b.seenAgo = time.Minute }),
		}, want: 1},
		{name: "not an open network", bsses: []*bss{
			with(ap(2, -4000), func(b *bss) { b.rsnes = nil }),
		}, wantErr: "no suitable AP", wantLog: "0 RSN elements"},
		{name: "not two RSN elements", bsses: []*bss{
			ap(1, -7000),
			with(ap(2, -4000), func(b *bss) { b.rsnes = [][]byte{apRSNE, apRSNE} }),
		}, want: 1, wantLog: "2 RSN elements"},
		{name: "not what we cannot do", bsses: []*bss{
			ap(1, -7000),
			with(ap(2, -4000), func(b *bss) { b.rsnes = [][]byte{wpa3} }),
		}, want: 1, wantLog: "none we can use"},
		{name: "SAE, not a stronger AP without it", sae: saeByUs, bsses: []*bss{
			with(ap(1, -7000), func(b *bss) { b.rsnes = [][]byte{wpa3} }),
			ap(2, -4000),
		}, want: 1},
		{name: "SAE, even after a failure", sae: saeByUs, avoid: 1, bsses: []*bss{
			with(ap(1, -7000), func(b *bss) { b.rsnes = [][]byte{wpa3} }),
			ap(2, -4000),
		}, want: 1},
		{name: "SAE, the strongest", sae: saeByUs, bsses: []*bss{
			with(ap(1, -7000), func(b *bss) { b.rsnes = [][]byte{wpa3} }),
			ap(2, -4000),
			with(ap(3, -5000), func(b *bss) { b.rsnes = [][]byte{wpa3} }),
		}, want: 3},
		// Then, an AP with SAE is one among the others.
		{name: "SAE keeps failing", sae: saeByUs, pskFirst: true, bsses: []*bss{
			with(ap(1, -7000), func(b *bss) { b.rsnes = [][]byte{wpa3} }),
			ap(2, -4000),
		}, want: 2},
		{name: "SAE keeps failing, but its AP is the strongest", sae: saeByUs, pskFirst: true, bsses: []*bss{
			with(ap(1, -4000), func(b *bss) { b.rsnes = [][]byte{wpa3} }),
			ap(2, -7000),
		}, want: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var log strings.Builder
			c := &conn{
				ssid: []byte("vibe"),
				logf: func(format string, v ...any) {
					t.Logf(format, v...)
					fmt.Fprintf(&log, format+"\n", v...)
				},
				avoids: map[string]time.Time{string(net.HardwareAddr{2, 0, 0, 0, 0, tt.avoid}): time.Now().Add(time.Minute)},
			}
			got, err := c.chooseAP(tt.bsses, 10*time.Second, capabilities{ciphers: withBIP, psk: true, sae: tt.sae, pskFirst: tt.pskFirst, noSAE: "the driver does not support it"})
			if !strings.Contains(log.String(), tt.wantLog) {
				t.Errorf("log %q does not contain %q", log.String(), tt.wantLog)
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("chooseAP() = %v, %v, want an error containing %q", got, err, tt.wantErr)
				}
				if causeOf(err) != causeNoAP {
					t.Errorf("cause %d, want causeNoAP", causeOf(err))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := got.bssid[5]; got != tt.want {
				t.Errorf("chooseAP() chose AP %d, want %d", got, tt.want)
			}
		})
	}
}

func TestElements(t *testing.T) {
	var got []element
	for e := range elements([]byte{1, 2, 0xaa, 0xbb, 2, 0, 3, 5, 0xcc}) {
		got = append(got, e)
	}
	want := []element{
		{id: 1, body: []byte{0xaa, 0xbb}, raw: []byte{1, 2, 0xaa, 0xbb}},
		{id: 2, body: []byte{}, raw: []byte{2, 0}},
	}
	if diff := cmp.Diff(want, got, cmp.AllowUnexported(element{})); diff != "" {
		t.Errorf("elements() mismatch (-want +got):\n%s", diff)
	}
}

func encodeAttrs(t testing.TB, fn func(ae *netlink.AttributeEncoder)) []byte {
	ae := netlink.NewAttributeEncoder()
	fn(ae)
	b, err := ae.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
