package supplicant

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"slices"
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
	if diff := cmp.Diff(want, got, cmp.AllowUnexported(bss{}, overrides{})); diff != "" {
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

	// A Wi-Fi 7 AP, and vendor elements that are none of ours.
	wmm := []byte{elemVendor, 7, 0x00, 0x50, 0xf2, 2, 1, 1, 0}
	short := []byte{elemVendor, 3, 0x50, 0x6f, 0x9a}
	ies := slices.Concat(ssidElement("vibe"), apRSNE, wmm, wifi7.rsne, short, wifi7.rsne2, wifi7.rsnxe)
	got, err = parseBSS(marshal(ies))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(wifi7, got.overrides, cmp.AllowUnexported(overrides{})); diff != "" {
		t.Errorf("parseBSS(RSN override elements) mismatch (-want +got):\n%s", diff)
	}
	// Which one would the AP mean?
	if got, err := parseBSS(marshal(append(ies, wifi7.rsne2...))); err == nil {
		t.Errorf("parseBSS(two RSN Override 2 elements) = %+v, want an error", got)
	}

	// Which SSID would we compare?
	if got, err := parseBSS(marshal(append(ssidElement("vibe"), ssidElement("other")...))); err == nil {
		t.Errorf("parseBSS(two SSIDs) = %+v, want an error", got)
	}
	if got, err := parseBSS([]byte{4, 0, 1, 0}); err == nil {
		t.Errorf("parseBSS(no BSSID) = %+v, want an error", got)
	}
}

// wifi7 are the RSN override elements of hostapd
// that offers SAE with CCMP in RSN Override,
// SAE-EXT-KEY with GCMP-256 in RSN Override 2,
// and hash to element in RSNX Override
// (next to WPA2-PSK in its RSN element: apRSNE).
var wifi7 = overrides{
	rsne:  mustHex("dd18506f9a29" + "0100000fac040100000fac040100000fac08cc00"),
	rsne2: mustHex("dd18506f9a2a" + "0100000fac040100000fac090100000fac18cc00"),
	rsnxe: mustHex("dd05506f9a2b" + "20"),
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestNegotiateWith(t *testing.T) {
	ap := &bss{rsnes: [][]byte{apRSNE}, overrides: wifi7}
	all := []uint32{cipherGCMP256, cipherBIPCMAC}
	for _, tt := range []struct {
		name    string
		ap      *bss
		can     capabilities
		want    string // the negotiation, as the log has it
		wantOwn string
		wantErr string
	}{
		{
			name:    "RSN Override 2",
			ap:      ap,
			can:     capabilities{ciphers: all, mfpOptional: true, rsnOverriding: true, psk: true, sae: saeByUs},
			want:    "SAE-EXT-KEY with hash to element, GCMP-256 (group: CCMP), management frame protection, from RSN Override 2",
			wantOwn: "301a0100000fac040100000fac090100000fac18c0000000000fac06" + "f40120" + "dd05506f9a2c02",
		},
		{
			name:    "RSN Override, a driver without GCMP-256",
			ap:      ap,
			can:     capabilities{ciphers: withBIP, mfpOptional: true, rsnOverriding: true, psk: true, sae: saeByUs},
			want:    "SAE with hash to element, management frame protection, from RSN Override",
			wantOwn: "301a0100000fac040100000fac040100000fac08c0000000000fac06" + "f40120" + "dd05506f9a2c01",
		},
		{
			// We still say that we know of the overrides, and took none.
			name:    "the RSN element, with the PSK instead of the passphrase",
			ap:      ap,
			can:     capabilities{ciphers: all, mfpOptional: true, rsnOverriding: true, psk: true, noSAE: "needs the passphrase, not the PSK"},
			want:    "PSK",
			wantOwn: "30140100000fac040100000fac040100000fac020000" + "dd05506f9a2c00",
		},
		{
			name:    "the RSN element, the firmware joins",
			ap:      ap,
			can:     capabilities{ciphers: all, psk: true, sae: saeInFirmware},
			want:    "PSK",
			wantOwn: "30140100000fac040100000fac040100000fac020000",
		},
		{
			name:    "an AP without override elements",
			ap:      &bss{rsnes: [][]byte{apRSNE}},
			can:     capabilities{ciphers: all, mfpOptional: true, rsnOverriding: true, psk: true, sae: saeByUs},
			want:    "PSK",
			wantOwn: "30140100000fac040100000fac040100000fac020000",
		},
		{
			// The RSN element's error: the one every station gets.
			name:    "nothing we can use",
			ap:      ap,
			can:     capabilities{ciphers: all, mfpOptional: true, rsnOverriding: true, noSAE: "the driver does not support it", noPSK: "the configuration requires SAE"},
			wantErr: "authentication methods [PSK]: none we can use; PSK: the configuration requires SAE",
		},
		// WEP or WPA1.
		{name: "encryption without an RSN element", ap: &bss{capability: capabilityPrivacy, overrides: wifi7}, can: capabilities{rsnOverriding: true, psk: true}, wantErr: "0 RSN elements"},
		{name: "an open network", ap: &bss{}, can: capabilities{open: true}, want: "open, no encryption"},
		// Somebody's AP with the name of our network: all we send would be readable.
		{name: "an open network, but we have a passphrase", ap: &bss{}, can: capabilities{ciphers: withBIP, psk: true, sae: saeByUs}, wantErr: "an open network, without encryption (configure it as open to join it)"},
		// A configuration without credentials cannot join these.
		{name: "open in the configuration, but the AP encrypts", ap: &bss{rsnes: [][]byte{apRSNE}}, can: capabilities{open: true}, wantErr: "not an open network: it requires encryption"},
		{name: "open in the configuration, but the AP uses WEP", ap: &bss{capability: capabilityPrivacy}, can: capabilities{open: true}, wantErr: "not an open network: it requires encryption"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n, err := negotiateWith(tt.ap, tt.can)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("negotiateWith() = %v, %v, want an error containing %q", n, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := n.String(); got != tt.want {
				t.Errorf("negotiateWith() = %s, want %s", got, tt.want)
			}
			if diff := cmp.Diff(tt.wantOwn, hex.EncodeToString(n.own)); diff != "" {
				t.Errorf("own elements mismatch (-want +got):\n%s", diff)
			}
		})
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
	sha256 := marshalRSNE(&rsnInfo{group: cipherCCMP, pairwise: []uint32{cipherCCMP}, akms: []uint32{akmPSKSHA256.suite}})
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
		}, wantErr: "no suitable AP", wantLog: "an open network, without encryption (configure it as open to join it)"},
		{name: "not two RSN elements", bsses: []*bss{
			ap(1, -7000),
			with(ap(2, -4000), func(b *bss) { b.rsnes = [][]byte{apRSNE, apRSNE} }),
		}, want: 1, wantLog: "2 RSN elements"},
		{name: "not what we cannot do", bsses: []*bss{
			ap(1, -7000),
			with(ap(2, -4000), func(b *bss) { b.rsnes = [][]byte{wpa3} }),
		}, want: 1, wantLog: "none we can use"},
		{name: "at equal signal, the better method", bsses: []*bss{
			ap(1, -4000),
			with(ap(2, -4000), func(b *bss) { b.rsnes = [][]byte{sha256} }),
			ap(3, -4000),
		}, want: 2},
		{name: "the stronger signal, not the better method", bsses: []*bss{
			ap(1, -4000),
			with(ap(2, -5000), func(b *bss) { b.rsnes = [][]byte{sha256} }),
		}, want: 1},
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
				network: &network{ssid: []byte("vibe")},
				logf: func(format string, v ...any) {
					t.Logf(format, v...)
					fmt.Fprintf(&log, format+"\n", v...)
				},
				avoids: map[string]time.Time{string(net.HardwareAddr{2, 0, 0, 0, 0, tt.avoid}): time.Now().Add(time.Minute)},
			}
			got, err := c.chooseAP(c.network, tt.bsses, 10*time.Second, capabilities{ciphers: withBIP, psk: true, sae: tt.sae, pskFirst: tt.pskFirst, noSAE: "the driver does not support it"})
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

func TestScanWait(t *testing.T) {
	const (
		started = unix.NL80211_CMD_TRIGGER_SCAN
		results = unix.NL80211_CMD_NEW_SCAN_RESULTS
		aborted = unix.NL80211_CMD_SCAN_ABORTED
	)
	for _, tt := range []struct {
		name   string
		busy   bool
		events []uint8
		want   []bool // whether the scan is over after each event
	}{
		{name: "our scan", events: []uint8{started, results}, want: []bool{false, true}},
		{name: "our scan, aborted", events: []uint8{started, aborted}, want: []bool{false, true}},
		// It ended after we joined the scan group, before our scan started.
		{name: "another program's earlier scan", events: []uint8{results, started, results}, want: []bool{false, false, true}},
		// Ours did not start: there is no announcement to wait for.
		{name: "another program's scan is running", busy: true, events: []uint8{results}, want: []bool{true}},
		{name: "other events", events: []uint8{started, unix.NL80211_CMD_NOTIFY_CQM, results}, want: []bool{false, false, true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newScanWait(time.Now(), tt.busy)
			var got []bool
			for _, cmd := range tt.events {
				got = append(got, w.over(cmd))
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("over() mismatch (-want +got):\n%s", diff)
			}
		})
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
