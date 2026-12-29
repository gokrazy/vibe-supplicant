package supplicant

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestConfigNetworks(t *testing.T) {
	home := Network{SSID: "home", Passphrase: "correct horse"}
	work := Network{SSID: "work", Passphrase: "battery staple", Hidden: true}
	for _, tt := range []struct {
		name    string
		cfg     Config
		want    []string
		wantErr string
	}{
		{name: "one, in the fields of Config", cfg: Config{SSID: "home", Passphrase: "correct horse"}, want: []string{"home"}},
		{name: "several, in order", cfg: Config{Networks: []Network{work, home}}, want: []string{"work", "home"}},
		{name: "both", cfg: Config{SSID: "home", Networks: []Network{work}}, wantErr: "not in both"},
		{name: "both, by an option only", cfg: Config{RequireMFP: true, Networks: []Network{work}}, wantErr: "not in both"},
		{name: "one twice", cfg: Config{Networks: []Network{home, work, home}}, wantErr: `network "home": configured twice`},
		{name: "one of them is wrong", cfg: Config{Networks: []Network{home, {SSID: "other"}}}, wantErr: `network "other": no passphrase`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.Logf = t.Logf
			c, err := newConn(tt.cfg)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("newConn() = %v, want an error containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, nw := range c.nets {
				got = append(got, string(nw.ssid))
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("networks mismatch (-want +got):\n%s", diff)
			}
			if c.network != c.nets[0] {
				t.Errorf("the network before the first attempt is %q, want the first", c.ssid)
			}
		})
	}
}

func TestProbeSSIDs(t *testing.T) {
	home := Network{SSID: "home", Passphrase: "correct horse"}
	work := Network{SSID: "work", Passphrase: "battery staple", Hidden: true}
	cafe := Network{SSID: "cafe", Passphrase: "flat white", Hidden: true}
	for _, tt := range []struct {
		name     string
		networks []Network
		want     []string
	}{
		{"any network", []Network{home}, []string{""}},
		// Only the one: the wildcard would wake up every AP in range.
		{"a hidden network", []Network{work}, []string{"work"}},
		{"several", []Network{home, work, cafe}, []string{"", "work", "cafe"}},
		{"several, none hidden", []Network{home, {SSID: "other", Passphrase: "passphrase"}}, []string{""}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, err := newConn(Config{Networks: tt.networks, Logf: t.Logf})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, ssid := range c.probeSSIDs() {
				got = append(got, string(ssid))
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("probeSSIDs() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// The kernel takes the SSIDs and the channels as lists:
// attributes numbered from 1.
func TestEncodeScan(t *testing.T) {
	ae := netlink.NewAttributeEncoder()
	encodeScan(ae, [][]byte{{}, []byte("work")}, []uint32{2437, 5180}, true)
	b, err := ae.Encode()
	if err != nil {
		t.Fatal(err)
	}
	a, err := parseAttrs(b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseAttrs(a[unix.NL80211_ATTR_SCAN_SSIDS])
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(attrs{1: {}, 2: []byte("work")}, got); diff != "" {
		t.Errorf("SSIDs mismatch (-want +got):\n%s", diff)
	}
	if got, err = parseAttrs(a[unix.NL80211_ATTR_SCAN_FREQUENCIES]); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(attrs{1: u32(2437), 2: u32(5180)}, got); diff != "" {
		t.Errorf("channels mismatch (-want +got):\n%s", diff)
	}
	// The kernel picks the address: one we chose would be ours to vary.
	for _, attr := range []uint16{unix.NL80211_ATTR_MAC, unix.NL80211_ATTR_MAC_MASK} {
		if _, ok := a[attr]; ok {
			t.Errorf("attribute %d set: the kernel randomizes only within its mask", attr)
		}
	}

	// All channels: no list of them.
	ae = netlink.NewAttributeEncoder()
	encodeScan(ae, [][]byte{{}}, nil, false)
	if b, err = ae.Encode(); err != nil {
		t.Fatal(err)
	}
	if a, err = parseAttrs(b); err != nil {
		t.Fatal(err)
	}
	if _, ok := a[unix.NL80211_ATTR_SCAN_FREQUENCIES]; ok {
		t.Error("a list of channels for a scan of all of them")
	}
}

// Only APs on 2.4 and 5 GHz tell the kernel where to look on 6 GHz.
func TestEncodeScanFlags(t *testing.T) {
	const random, colocated = unix.NL80211_SCAN_FLAG_RANDOM_ADDR, unix.NL80211_SCAN_FLAG_COLOCATED_6GHZ
	for _, tt := range []struct {
		name       string
		freqs      []uint32
		randomAddr bool
		want       uint32
	}{
		{name: "all channels", want: colocated},
		{name: "all channels, random address", randomAddr: true, want: random | colocated},
		{name: "6 GHz and the end of 5 GHz", freqs: []uint32{6135, 5885}, want: colocated},
		{name: "6 GHz alone", freqs: []uint32{5955, 6135}},
		{name: "6 GHz alone, random address", freqs: []uint32{6135}, randomAddr: true, want: random},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, err := parseAttrs(encodeAttrs(t, func(ae *netlink.AttributeEncoder) {
				encodeScan(ae, [][]byte{{}}, tt.freqs, tt.randomAddr)
			}))
			if err != nil {
				t.Fatal(err)
			}
			if flags, _ := a.uint32(unix.NL80211_ATTR_SCAN_FLAGS); flags != tt.want {
				t.Errorf("scan flags %#x, want %#x", flags, tt.want)
			}
		})
	}
}

func TestChooseNetwork(t *testing.T) {
	ap := func(last byte, ssid string, signal int32) *bss {
		return &bss{bssid: net.HardwareAddr{2, 0, 0, 0, 0, last}, signal: signal, ssid: []byte(ssid), rsnes: [][]byte{apRSNE}}
	}
	for _, tt := range []struct {
		name    string
		bsses   []*bss
		avoid   []byte
		want    byte
		wantErr string
	}{
		{name: "the first network, however weak", bsses: []*bss{ap(1, "home", -8000), ap(2, "work", -4000)}, want: 1},
		{name: "the second, where the first is not", bsses: []*bss{ap(2, "work", -4000), ap(3, "other", -3000)}, want: 2},
		{name: "the first network's best AP", bsses: []*bss{ap(1, "home", -8000), ap(4, "home", -6000), ap(2, "work", -4000)}, want: 4},
		// An AP that keeps failing must not keep us from the other networks.
		{name: "the second, after the first one's AP failed", bsses: []*bss{ap(1, "home", -5000), ap(2, "work", -6000)}, avoid: []byte{1}, want: 2},
		{name: "the first one's other AP", bsses: []*bss{ap(1, "home", -5000), ap(4, "home", -7000), ap(2, "work", -6000)}, avoid: []byte{1}, want: 4},
		{name: "the first again, when all failed", bsses: []*bss{ap(1, "home", -5000), ap(2, "work", -4000)}, avoid: []byte{1, 2}, want: 1},
		{name: "none", bsses: []*bss{ap(3, "other", -3000)}, wantErr: `no suitable AP found for SSID "home"; no suitable AP found for SSID "work"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var log strings.Builder
			c := &conn{
				nets:   []*network{{ssid: []byte("home")}, {ssid: []byte("work")}},
				avoids: make(map[string]time.Time),
				logf:   func(format string, v ...any) { fmt.Fprintf(&log, format+"\n", v...) },
			}
			for _, last := range tt.avoid {
				c.avoids[string(net.HardwareAddr{2, 0, 0, 0, 0, last})] = time.Now().Add(time.Minute)
			}
			can := capabilities{ciphers: withBIP, psk: true}
			got, err := c.chooseNetwork(tt.bsses, time.Second, func(*network) capabilities { return can })
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr || causeOf(err) != causeNoAP {
					t.Fatalf("chooseNetwork() = %v, want %q, for a scan that found nothing", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.bssid[5] != tt.want {
				t.Errorf("chooseNetwork() chose AP %d, want %d", got.bssid[5], tt.want)
			}
			if !strings.Contains(log.String(), fmt.Sprintf("(SSID %q)", got.nw.ssid)) {
				t.Errorf("log %q does not say which network the APs are of", log.String())
			}
		})
	}
}

// Each network's APs are judged by what we can do with that network.
func TestChooseNetworkCapabilities(t *testing.T) {
	wpa3 := unhex(t, "30140100000fac040100000fac040100000fac08cc00")
	c, err := newConn(Config{Logf: t.Logf, Networks: []Network{
		// The PSK: no SAE with it.
		{SSID: "home", Passphrase: strings.Repeat("ab", 32)},
		{SSID: "work", Passphrase: "battery staple", RequireSAE: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	bsses := []*bss{
		{bssid: net.HardwareAddr{2, 0, 0, 0, 0, 1}, ssid: []byte("home"), rsnes: [][]byte{wpa3}},
		{bssid: net.HardwareAddr{2, 0, 0, 0, 0, 2}, ssid: []byte("work"), rsnes: [][]byte{apRSNE}},
		{bssid: net.HardwareAddr{2, 0, 0, 0, 0, 3}, ssid: []byte("work"), rsnes: [][]byte{wpa3}},
	}
	w := &wiphyInfo{ciphers: withBIP}
	got, err := c.chooseNetwork(bsses, time.Second, func(nw *network) capabilities {
		return nw.capabilities(w, labor{sae: saeByUs})
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.bssid[5] != 3 || got.nw != c.nets[1] || !got.n.akm.sae {
		t.Errorf("chooseNetwork() chose AP %d of %q with %s, want AP 3 of work with SAE", got.bssid[5], got.nw.ssid, got.n.akm.name)
	}
}

// What an attempt teaches us stays with its network.
func TestNetworkState(t *testing.T) {
	name := filepath.Join(t.TempDir(), "state.json")
	cfg := Config{StateFile: name, Logf: t.Logf, Networks: []Network{
		{SSID: "home", Passphrase: "correct horse"},
		{SSID: "work", Passphrase: "battery staple"},
	}}
	c, err := newConn(cfg)
	if err != nil {
		t.Fatal(err)
	}
	home, work := c.nets[0], c.nets[1]
	ap := net.HardwareAddr{2, 0, 0, 0, 0, 2}

	c.network = work
	c.disableTransition()
	for range maxSAEFailures {
		c.finished(result{ap: ap, sae: true, cause: causeAP})
	}
	if !work.saeOnly || !work.pskFirst() {
		t.Errorf("work: SAE only %v, PSK first %v, want both", work.saeOnly, work.pskFirst())
	}
	if home.saeOnly || home.pskFirst() {
		t.Errorf("home: SAE only %v, PSK first %v, want neither: that was the other network", home.saeOnly, home.pskFirst())
	}

	// The same after a restart.
	if c, err = newConn(cfg); err != nil {
		t.Fatal(err)
	}
	if c.nets[0].saeOnly || !c.nets[1].saeOnly {
		t.Errorf("after a restart: SAE only %v for home, %v for work, want false and true", c.nets[0].saeOnly, c.nets[1].saeOnly)
	}
}

// After a connection that lasted,
// the AP usually is still on its channel:
// scanning that one alone takes a fraction of the time.
func TestFindAP(t *testing.T) {
	home := &network{ssid: []byte("home")}
	work := &network{ssid: []byte("work")}
	withPSK, withSAE := &negotiation{akm: akmPSK}, &negotiation{akm: akmSAE}
	found := &candidate{bss: testBSS(otherAP, -40), nw: home, n: withSAE}
	evilTwin := &candidate{bss: testBSS(otherAP, -20), nw: home, n: withPSK}
	atWork := &candidate{bss: testBSS(otherAP, -30), nw: work, n: withSAE}
	linkBSS := testBSS(otherAP, -30)
	linkBSS.mld, linkBSS.siblings = &mld{otherAP, 0}, 1<<1|1<<2
	oneLink := &candidate{bss: linkBSS, nw: home, n: withSAE, links: []*bss{linkBSS}}
	for _, tt := range []struct {
		name      string
		last      []uint32
		lastN     *negotiation
		lastNet   *network // of the last connection (nil: home)
		nets      []*network
		onLast    error      // what the scan of the last channel returns
		onLastAP  *candidate // and what it finds (nil: found)
		fresh     *candidate // what the fresh scan results have (nil: none)
		wantScans [][]uint32
		wantLog   []string
		wantAP    *candidate // nil: found
	}{
		{
			name:      "the first connection",
			wantScans: [][]uint32{nil},
			wantLog: []string{
				`looking for SSID "home" in the scan results of the last 15s`,
				`scanning for SSID "home"`,
			},
		},
		{
			// NetworkManager has just scanned.
			name:    "fresh scan results",
			fresh:   found,
			wantLog: []string{`looking for SSID "home" in the scan results of the last 15s`},
		},
		{
			// They may come from a scan of a few channels.
			name:      "fresh scan results with another network",
			nets:      []*network{home, work},
			fresh:     atWork,
			wantScans: [][]uint32{nil},
			wantLog: []string{
				`looking for SSIDs ["home" "work"] in the scan results of the last 15s`,
				`02:00:00:00:00:02: another network (SSID "work") than the first one`,
				`scanning for SSIDs ["home" "work"]`,
			},
		},
		{
			name:      "fresh scan results with an AP that failed recently",
			fresh:     &candidate{bss: testBSS(otherAP, -50), nw: home, n: withSAE, avoided: true},
			wantScans: [][]uint32{nil},
			wantLog: []string{
				`looking for SSID "home" in the scan results of the last 15s`,
				`02:00:00:00:00:02: failed recently`,
				`scanning for SSID "home"`,
			},
		},
		{
			// NetworkManager's scan is still running.
			name:      "fresh scan results without all links of an AP MLD",
			fresh:     oneLink,
			wantScans: [][]uint32{nil},
			wantLog: []string{
				`looking for SSID "home" in the scan results of the last 15s`,
				`02:00:00:00:00:02: its AP MLD has 2 more links`,
				`scanning for SSID "home"`,
			},
		},
		{
			// They have the AP that we lost, which may be gone.
			name:      "not the fresh scan results after a connection that lasted",
			last:      []uint32{2437},
			fresh:     evilTwin,
			wantScans: [][]uint32{{2437}},
			wantLog:   []string{`scanning for SSID "home" on 2437 MHz, the channel of the last connection`},
		},
		{
			name:      "the AP is still there",
			last:      []uint32{2437},
			wantScans: [][]uint32{{2437}},
			wantLog:   []string{`scanning for SSID "home" on 2437 MHz, the channel of the last connection`},
		},
		{
			name:      "the AP moved",
			last:      []uint32{2437},
			onLast:    errors.New("no AP with the SSID found"),
			wantScans: [][]uint32{{2437}, nil},
			wantLog: []string{
				`scanning for SSID "home" on 2437 MHz, the channel of the last connection`,
				`no AP with the SSID found; scanning all channels`,
				`scanning for SSID "home"`,
			},
		},
		{
			// Jam the AP, send beacons with PSK alone on its channel:
			// the network's AP with SAE is on another one.
			name:      "only an AP with weaker security",
			last:      []uint32{2437},
			lastN:     withSAE,
			onLastAP:  evilTwin,
			wantScans: [][]uint32{{2437}, nil},
			wantLog: []string{
				`scanning for SSID "home" on 2437 MHz, the channel of the last connection`,
				`02:00:00:00:00:02: weaker security (PSK) than the last connection's (SAE); scanning all channels`,
				`scanning for SSID "home"`,
			},
		},
		{
			name:      "the same security as before",
			last:      []uint32{2437},
			lastN:     withPSK,
			onLastAP:  evilTwin,
			wantScans: [][]uint32{{2437}},
			wantLog:   []string{`scanning for SSID "home" on 2437 MHz, the channel of the last connection`},
			wantAP:    evilTwin,
		},
		{
			// The network that comes first may have an AP on another channel.
			name:      "only an AP of another network",
			last:      []uint32{2437},
			nets:      []*network{home, work},
			onLastAP:  atWork,
			wantScans: [][]uint32{{2437}, nil},
			wantLog: []string{
				`scanning for SSIDs ["home" "work"] on 2437 MHz, the channel of the last connection`,
				`02:00:00:00:00:02: another network (SSID "work") than the last connection's; scanning all channels`,
				`scanning for SSIDs ["home" "work"]`,
			},
		},
		{
			// Also when it comes first: one rule, and the scan costs little.
			name:      "only an AP of a network that comes first",
			last:      []uint32{2437},
			lastNet:   work,
			nets:      []*network{home, work},
			wantScans: [][]uint32{{2437}, nil},
			wantLog: []string{
				`scanning for SSIDs ["home" "work"] on 2437 MHz, the channel of the last connection`,
				`02:00:00:00:00:02: another network (SSID "home") than the last connection's; scanning all channels`,
				`scanning for SSIDs ["home" "work"]`,
			},
		},
		{
			// The AP of the last connection is gone; another one of the
			// network on its channel failed a minute ago.
			name:      "only an AP that failed recently",
			last:      []uint32{2437},
			onLastAP:  &candidate{bss: testBSS(otherAP, -50), nw: home, n: withSAE, avoided: true},
			wantScans: [][]uint32{{2437}, nil},
			wantLog: []string{
				`scanning for SSID "home" on 2437 MHz, the channel of the last connection`,
				`02:00:00:00:00:02: failed recently; scanning all channels`,
				`scanning for SSID "home"`,
			},
		},
		{
			name:      "several networks",
			nets:      []*network{home, work},
			wantScans: [][]uint32{nil},
			wantLog: []string{
				`looking for SSIDs ["home" "work"] in the scan results of the last 15s`,
				`scanning for SSIDs ["home" "work"]`,
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var log []string
			c := &conn{
				nets:      tt.nets,
				network:   home,
				lastFreqs: tt.last,
				lastN:     tt.lastN,
				logf:      func(format string, v ...any) { log = append(log, fmt.Sprintf(format, v...)) },
			}
			if c.nets == nil {
				c.nets = []*network{home}
			}
			if tt.lastNet != nil {
				c.network = tt.lastNet
			}
			var scans [][]uint32
			fresh := func() (*candidate, error) {
				if tt.fresh == nil {
					return nil, errors.New("no suitable AP found")
				}
				return tt.fresh, nil
			}
			ap, err := c.findAP(t.Context(), fresh, func(freqs []uint32) (*candidate, error) {
				scans = append(scans, freqs)
				switch {
				case freqs != nil && tt.onLast != nil:
					return nil, tt.onLast
				case freqs != nil && tt.onLastAP != nil:
					return tt.onLastAP, nil
				}
				return found, nil
			})
			want := found
			if tt.fresh != nil && tt.wantScans == nil {
				want = tt.fresh
			}
			if tt.wantAP != nil {
				want = tt.wantAP
			}
			if err != nil || ap != want {
				t.Errorf("findAP() = %v, %v, want %v", ap, err, want)
			}
			if diff := cmp.Diff(tt.wantScans, scans); diff != "" {
				t.Errorf("scans mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.wantLog, log); diff != "" {
				t.Errorf("log mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// A scan that Run's end cut short is not followed by another.
func TestFindAPCanceled(t *testing.T) {
	home := &network{ssid: []byte("home")}
	c := &conn{nets: []*network{home}, network: home, lastFreqs: []uint32{2437}, logf: t.Logf}
	ctx, cancel := context.WithCancel(t.Context())
	scans := 0
	_, err := c.findAP(ctx, nil, func([]uint32) (*candidate, error) {
		scans++
		cancel()
		return nil, ctx.Err()
	})
	if !errors.Is(err, context.Canceled) || scans != 1 {
		t.Errorf("findAP() = %v after %d scans, want %v after 1", err, scans, context.Canceled)
	}
}

// Only where a connection that lasted ended is the AP likely to be still.
func TestFinishedLastChannel(t *testing.T) {
	ap := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	for _, tt := range []struct {
		name string
		res  result
		want []uint32
	}{
		{"a connection that lasted", result{ap: ap, authorized: true, lasted: true, freqs: []uint32{2437}}, []uint32{2437}},
		{"a failed attempt", result{ap: ap, freqs: []uint32{2437}}, nil},
		{"a connection that the driver moved to another AP", result{ap: ap, authorized: true, lasted: true}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &conn{network: &network{}, avoids: make(map[string]time.Time), lastFreqs: []uint32{5180}, logf: t.Logf}
			c.finished(tt.res)
			if !slices.Equal(c.lastFreqs, tt.want) {
				t.Errorf("lastFreqs = %d, want %d", c.lastFreqs, tt.want)
			}
		})
	}
}

func TestScanBatches(t *testing.T) {
	// The wildcard and four hidden networks.
	ssids := [][]byte{{}, []byte("a"), []byte("b"), []byte("c"), []byte("d")}
	for _, tt := range []struct {
		max  int
		want [][][]byte
	}{
		{4, [][][]byte{ssids[:4], ssids[4:]}},
		{5, [][][]byte{ssids}},
		{255, [][][]byte{ssids}},
		{1, [][][]byte{ssids[:1], ssids[1:2], ssids[2:3], ssids[3:4], ssids[4:]}},
		// The driver only listens: one scan, no probes.
		{0, [][][]byte{nil}},
	} {
		if diff := cmp.Diff(tt.want, scanBatches(ssids, tt.max)); diff != "" {
			t.Errorf("scanBatches(max %d) mismatch (-want +got):\n%s", tt.max, diff)
		}
	}
}
