package wpasdbus

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/gokrazy/vibe-supplicant/internal/supplicant"
	"github.com/google/go-cmp/cmp"
)

// NetworkManager takes the kind of a network from these names.
func TestRSNDict(t *testing.T) {
	v := dbus.MakeVariant
	for _, tt := range []struct {
		name string
		rsn  *supplicant.RSN
		want map[string]dbus.Variant
	}{
		{name: "no RSN element", want: map[string]dbus.Variant{}},
		{
			name: "WPA2",
			rsn:  &supplicant.RSN{AKMs: []uint32{0x000fac02}, Pairwise: []uint32{0x000fac04}, Group: 0x000fac04},
			want: map[string]dbus.Variant{"KeyMgmt": v([]string{"wpa-psk"}), "Pairwise": v([]string{"ccmp"}), "Group": v("ccmp")},
		},
		{
			name: "WPA3 transition mode, and a suite of some vendor",
			rsn:  &supplicant.RSN{AKMs: []uint32{0x000fac02, 0x000fac08, 0x00123401}, Pairwise: []uint32{0x000fac04}, Group: 0x000fac04, GroupMgmt: 0x000fac06},
			want: map[string]dbus.Variant{"KeyMgmt": v([]string{"wpa-psk", "sae"}), "Pairwise": v([]string{"ccmp"}), "Group": v("ccmp"), "MgmtGroup": v("aes128cmac")},
		},
		{
			name: "WPA3-Enterprise with GCMP-256",
			rsn:  &supplicant.RSN{AKMs: []uint32{0x000fac05}, Pairwise: []uint32{0x000fac09, 0x000fac04}, Group: 0x000fac04, GroupMgmt: 0x000fac0c},
			want: map[string]dbus.Variant{"KeyMgmt": v([]string{"wpa-eap-sha256"}), "Pairwise": v([]string{"gcmp-256", "ccmp"}), "Group": v("ccmp"), "MgmtGroup": v("bip-gmac-256")},
		},
		{
			// as, not an empty variant: NetworkManager reads the type.
			name: "only suites we have no name for",
			rsn:  &supplicant.RSN{AKMs: []uint32{0x00123401}, Pairwise: []uint32{0x00123402}, Group: 0x000fac02},
			want: map[string]dbus.Variant{"KeyMgmt": v([]string{}), "Pairwise": v([]string{}), "Group": v("tkip")},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if diff := cmp.Diff(tt.want, rsnDict(tt.rsn), cmp.Comparer(func(a, b dbus.Variant) bool { return a.String() == b.String() })); diff != "" {
				t.Errorf("rsnDict() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestRates(t *testing.T) {
	ies := []byte{
		0, 4, 'v', 'i', 'b', 'e',
		1, 4, 0x82, 0x84, 0x0b, 0x16, // 1, 2 (both basic), 5.5 and 11 Mbit/s
		50, 2, 0x6c, 0x0c, // 54 and 6 Mbit/s
		48, 200, 1, // truncated
	}
	want := []uint32{54000000, 11000000, 6000000, 5500000, 2000000, 1000000}
	if diff := cmp.Diff(want, rates(ies)); diff != "" {
		t.Errorf("rates() mismatch (-want +got):\n%s", diff)
	}
	if got := rates(nil); got == nil || len(got) != 0 {
		t.Errorf("rates(nil) = %v, want an empty list", got)
	}
}

// A BSS's Age is announced only when a scan saw the AP again:
// NetworkManager counts the age on from there,
// and every refresh would otherwise signal every BSS.
func TestBSSAgeSignalled(t *testing.T) {
	conn, p := testPeer(t)
	i := &iface{
		s:    &server{cfg: Config{Logf: t.Logf}, conn: conn},
		name: "wlan0", path: rootPath + "/Interfaces/0",
		bsses: make(map[string]*bss),
	}
	r := supplicant.ScanResult{BSSID: net.HardwareAddr{2, 0, 0, 0, 0, 1}, SeenAgo: 10 * time.Second}
	i.mu.Lock()
	defer i.mu.Unlock()
	b, err := i.addBSS(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, seenAgo := range []time.Duration{20 * time.Second, 30 * time.Second, 2 * time.Second, 12 * time.Second} {
		r.SeenAgo = seenAgo
		i.update(b, r)
	}
	syncBus(t, conn)
	if got := p.emitted(b.path, propsIface, "PropertiesChanged"); got != 1 {
		t.Errorf("%d PropertiesChanged after four refreshes that saw the AP again once, want 1", got)
	}
}

// Read, Age is the age now: NetworkManager reads it with GetAll.
func TestBSSAgeRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := &iface{}
		p := ageProps{i: i, b: &bss{seen: time.Now().Add(-10 * time.Second)}}
		for _, want := range []uint32{10, 15} {
			v, err := p.Get(bssIface, "Age")
			if err != nil {
				t.Fatal(err)
			}
			if got := v.Value(); got != want {
				t.Errorf("Age = %v, want %d", got, want)
			}
			time.Sleep(5 * time.Second)
		}
	})
}

// NetworkManager puts the wildcard first itself
// (_scan_request_ssids_build_hidden), up to MaxScanSSID (4) SSIDs.
func TestProbeSSIDs(t *testing.T) {
	h := func(s string) []byte { return []byte(s) }
	for _, tt := range []struct{ in, want [][]byte }{
		{nil, nil},
		{[][]byte{{}, h("h1"), h("h2"), h("h3")}, [][]byte{{}, h("h1"), h("h2"), h("h3")}},
		{[][]byte{h("h1")}, [][]byte{{}, h("h1")}},
	} {
		if diff := cmp.Diff(tt.want, probeSSIDs(tt.in)); diff != "" {
			t.Errorf("probeSSIDs(%q) mismatch (-want +got):\n%s", tt.in, diff)
		}
	}
}

// cfg80211 keeps an AP that hides its SSID twice:
// the beacons' entry, without the SSID, and the probe responses', with it.
func TestHiddenAPTwice(t *testing.T) {
	conn, p := testPeer(t)
	i := &iface{
		s:    &server{cfg: Config{Logf: t.Logf}, conn: conn},
		ctx:  t.Context(),
		name: "wlan0", path: rootPath + "/Interfaces/0",
		bsses: make(map[string]*bss),
	}
	if err := i.export(&supplicant.Driver{}); err != nil {
		t.Fatal(err)
	}
	bssid := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	beacon := supplicant.ScanResult{BSSID: bssid, SSID: []byte{}, FreqMHz: 2437, SeenAgo: time.Second, IEs: []byte{0, 0}}
	probe := supplicant.ScanResult{BSSID: bssid, SSID: []byte("net"), FreqMHz: 2437, SeenAgo: 2 * time.Second, IEs: []byte{0, 3, 'n', 'e', 't'}}
	results := []supplicant.ScanResult{beacon, probe}
	i.apply(results, time.Minute)
	syncBus(t, conn)
	b := i.bsses[bssid.String()]
	before := p.emitted(b.path, propsIface, "PropertiesChanged")
	i.apply(results, time.Minute)
	syncBus(t, conn)
	if got := p.emitted(b.path, propsIface, "PropertiesChanged") - before; got != 0 {
		t.Errorf("%d PropertiesChanged for a refresh in which nothing changed", got)
	}
	if got := string(b.props.GetMust(bssIface, "SSID").([]byte)); got != "net" {
		t.Errorf("SSID = %q, want %q", got, "net")
	}
}

// A refresh (FlushBSS, a scan that ended) while the interface goes away
// must not export what close has just removed.
func TestApplyAfterClose(t *testing.T) {
	conn, _ := testPeer(t)
	ctx, cancel := context.WithCancel(t.Context())
	i := &iface{
		s:    &server{cfg: Config{Logf: t.Logf}, conn: conn},
		ctx:  ctx,
		name: "wlan0", path: rootPath + "/Interfaces/0",
		bsses: make(map[string]*bss),
	}
	cancel() // as close does first
	r := supplicant.ScanResult{BSSID: net.HardwareAddr{2, 0, 0, 0, 0, 1}, SSID: []byte("net"), FreqMHz: 2437, IEs: []byte{0, 3, 'n', 'e', 't'}}
	i.apply([]supplicant.ScanResult{r}, time.Minute)
	if len(i.bsses) != 0 {
		t.Errorf("%d BSS objects exported after close, want none", len(i.bsses))
	}
}

func TestFindKnown(t *testing.T) {
	results := []supplicant.ScanResult{
		{SSID: []byte("neighbour"), SeenAgo: 100 * time.Millisecond},
		{SSID: []byte("work"), SeenAgo: 200 * time.Millisecond},
		{SSID: []byte("home"), SeenAgo: time.Minute}, // before the suspend
	}
	for _, tt := range []struct {
		name  string
		known []string
		want  string
	}{
		{"none known", nil, ""},
		{"one of them", []string{"home", "work"}, "work"},
		{"only an old result", []string{"home"}, ""},
		{"not there", []string{"cafe"}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var known [][]byte
			for _, s := range tt.known {
				known = append(known, []byte(s))
			}
			if got := findKnown(results, known, 300*time.Millisecond); string(got) != tt.want {
				t.Errorf("findKnown() = %q, want %q", got, tt.want)
			}
		})
	}
}
