package supplicant

import (
	"fmt"
	"net"
	"path/filepath"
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

// The kernel takes the SSIDs as a list: attributes numbered from 1.
func TestEncodeScanSSIDs(t *testing.T) {
	ae := netlink.NewAttributeEncoder()
	encodeScanSSIDs(ae, [][]byte{{}, []byte("work")})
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
