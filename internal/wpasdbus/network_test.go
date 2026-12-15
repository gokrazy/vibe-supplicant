package wpasdbus

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/gokrazy/vibe-supplicant/internal/eap"
	"github.com/gokrazy/vibe-supplicant/internal/supplicant"
	"github.com/google/go-cmp/cmp"
)

func testIface(t *testing.T) *iface {
	return &iface{s: &server{cfg: Config{StateDir: t.TempDir(), Logf: t.Logf}}, name: "wlan0", ctx: t.Context()}
}

// The options are those that NetworkManager 1.58 sent wpa_supplicant
// for each kind of profile (see _hwsim/nm.sh).
func TestNetworkFromOptions(t *testing.T) {
	v := dbus.MakeVariant
	for _, tt := range []struct {
		name    string
		opts    options
		want    supplicant.Network
		wantErr string
	}{
		{
			name: "WPA2",
			opts: options{
				"bgscan":    v([]byte("simple:30:-70:86400")),
				"key_mgmt":  v("WPA-PSK WPA-PSK-SHA256 FT-PSK SAE FT-SAE"),
				"auth_alg":  v("OPEN"),
				"scan_ssid": v(int32(1)),
				"ssid":      v([]byte("vibe-hwsim")),
				"psk":       v("correct horse battery"),
			},
			want: supplicant.Network{SSID: "vibe-hwsim", Passphrase: "correct horse battery", Hidden: true},
		},
		{
			name: "WPA3",
			opts: options{
				"ieee80211w": v(int32(2)),
				"key_mgmt":   v("SAE FT-SAE"),
				"ssid":       v([]byte("vibe-hwsim")),
				"scan_ssid":  v(int32(1)),
				"psk":        v("correct horse battery"),
			},
			want: supplicant.Network{SSID: "vibe-hwsim", Passphrase: "correct horse battery", Hidden: true, RequireSAE: true, RequireMFP: true},
		},
		{
			// wifi-sec.pmf required: no WPA-PSK, and ieee80211w=2.
			name: "management frame protection required",
			opts: options{
				"ieee80211w": v(int32(2)),
				"key_mgmt":   v("WPA-PSK-SHA256 FT-PSK SAE FT-SAE"),
				"ssid":       v([]byte("vibe-hwsim")),
				"scan_ssid":  v(int32(1)),
				"psk":        v("correct horse battery"),
			},
			want: supplicant.Network{SSID: "vibe-hwsim", Passphrase: "correct horse battery", Hidden: true, RequireMFP: true},
		},
		{
			// wifi-sec.pmf disable: no SAE, and ieee80211w=0,
			// which we take as optional.
			name: "management frame protection disabled",
			opts: options{
				"ieee80211w": v(int32(0)),
				"key_mgmt":   v("WPA-PSK WPA-PSK-SHA256 FT-PSK"),
				"ssid":       v([]byte("x")),
				"psk":        v("correct horse battery"),
			},
			want: supplicant.Network{SSID: "x", Passphrase: "correct horse battery"},
		},
		{
			name:    "ieee80211w out of range",
			opts:    options{"ssid": v([]byte("x")), "key_mgmt": v("WPA-PSK"), "psk": v("correct horse battery"), "ieee80211w": v(int32(3))},
			wantErr: "ieee80211w",
		},
		{
			name: "sae_password",
			opts: options{"key_mgmt": v("SAE"), "ssid": v([]byte("x")), "sae_password": v("short")},
			want: supplicant.Network{SSID: "x", SAEPassword: "short", RequireSAE: true},
		},
		{
			// Not the PSK, which SAE could not use.
			name: "sae_password of 64 hexadecimal digits",
			opts: options{"key_mgmt": v("SAE FT-SAE"), "ssid": v([]byte("x")), "sae_password": v(strings.Repeat("a5", 32))},
			want: supplicant.Network{SSID: "x", SAEPassword: strings.Repeat("a5", 32), RequireSAE: true},
		},
		{
			name:    "no passphrase",
			opts:    options{"key_mgmt": v("WPA-PSK"), "ssid": v([]byte("x"))},
			wantErr: "no psk or sae_password",
		},
		{
			name: "open",
			opts: options{"key_mgmt": v("NONE"), "scan_ssid": v(int32(1)), "ssid": v([]byte("vibe-hwsim"))},
			want: supplicant.Network{SSID: "vibe-hwsim", Hidden: true, Open: true},
		},
		{
			// A PSK of 64 hexadecimal digits in the profile.
			name: "PSK",
			opts: options{
				"key_mgmt": v("WPA-PSK WPA-PSK-SHA256"),
				"ssid":     v([]byte("vibe-hwsim")),
				"psk":      v(bytes.Repeat([]byte{0xa5}, 32)),
			},
			want: supplicant.Network{SSID: "vibe-hwsim", Passphrase: strings.Repeat("a5", 32)},
		},
		{
			name:    "PSK of another length",
			opts:    options{"key_mgmt": v("WPA-PSK"), "ssid": v([]byte("vibe-hwsim")), "psk": v([]byte("correct horse battery"))},
			wantErr: "the 32 bytes of a PSK",
		},
		{
			name:    "WEP",
			opts:    options{"ssid": v([]byte("w")), "key_mgmt": v("NONE"), "wep_key0": v([]byte("12345"))},
			wantErr: "WEP",
		},
		// NetworkManager sends the key of a WEP profile in the slot
		// that the profile names, and wep_tx_keyidx with it:
		// each of them alone says WEP.
		{
			name:    "WEP, key in slot 1",
			opts:    options{"ssid": v([]byte("w")), "key_mgmt": v("NONE"), "wep_key1": v([]byte("12345"))},
			wantErr: "WEP",
		},
		{
			name:    "WEP, key in slot 2",
			opts:    options{"ssid": v([]byte("w")), "key_mgmt": v("NONE"), "wep_key2": v([]byte("12345"))},
			wantErr: "WEP",
		},
		{
			name:    "WEP, key in slot 3",
			opts:    options{"ssid": v([]byte("w")), "key_mgmt": v("NONE"), "wep_key3": v([]byte("12345"))},
			wantErr: "WEP",
		},
		{
			name:    "WEP, only the slot",
			opts:    options{"ssid": v([]byte("w")), "key_mgmt": v("NONE"), "wep_tx_keyidx": v(int32(0))},
			wantErr: "WEP",
		},
		{
			name:    "WEP, shared key authentication",
			opts:    options{"ssid": v([]byte("w")), "key_mgmt": v("NONE"), "auth_alg": v("SHARED")},
			wantErr: "WEP",
		},
		{
			// 802-11-wireless.bssid in the profile.
			name:    "bound to one AP",
			opts:    options{"ssid": v([]byte("b")), "key_mgmt": v("NONE"), "bssid": v("02:00:00:00:00:01")},
			wantErr: "bound to one AP is not supported",
		},
		{
			name:    "OWE",
			opts:    options{"ssid": v([]byte("o")), "key_mgmt": v("OWE")},
			wantErr: "OWE is not supported",
		},
		{
			name:    "ad hoc",
			opts:    options{"ssid": v([]byte("a")), "key_mgmt": v("NONE"), "mode": v("1")},
			wantErr: "infrastructure",
		},
		{name: "no SSID", opts: options{"key_mgmt": v("NONE")}, wantErr: "no ssid"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := testIface(t).networkFromOptions(tt.opts)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("networkFromOptions() = %v, %v, want an error containing %q", got, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("networkFromOptions() mismatch (-want +got):\n%s", diff)
			}
			// As join does, for an error that NetworkManager shows.
			if err := (supplicant.Config{Interface: "wlan0", Networks: []supplicant.Network{got}}).Validate(); err != nil {
				t.Errorf("the supplicant refuses the network: %v", err)
			}
		})
	}
}

// Anyone on the bus can read a network's properties,
// and the log is the log.
func TestOptionsShown(t *testing.T) {
	v := dbus.MakeVariant
	o := options{
		"ssid":         v([]byte("home")),
		"scan_ssid":    v(int32(1)),
		"key_mgmt":     v("WPA-PSK SAE"),
		"psk":          v("correct horse battery"),
		"sae_password": v("correct horse battery"),
		"password":     v([]byte("secret")),
	}
	want := map[string]string{
		"ssid":         "home",
		"scan_ssid":    "1",
		"key_mgmt":     "WPA-PSK SAE",
		"psk":          "[removed]",
		"sae_password": "[removed]",
		"password":     "[removed]",
	}
	if diff := cmp.Diff(want, o.shown()); diff != "" {
		t.Errorf("shown() mismatch (-want +got):\n%s", diff)
	}
}

// NetworkManager asks to disconnect, and for the next network right after.
func TestJoinWaitsForStop(t *testing.T) {
	i, _ := busIface(t)
	var running, most atomic.Int32
	left := make(chan struct{})
	i.run = func(ctx context.Context, _ supplicant.Config) error {
		most.Store(max(most.Load(), running.Add(1)))
		defer running.Add(-1)
		<-ctx.Done()
		<-left // leaving the AP takes a moment
		return ctx.Err()
	}
	add := func(ssid string) dbus.ObjectPath {
		path, err := i.addNetwork(options{"ssid": dbus.MakeVariant([]byte(ssid)), "key_mgmt": dbus.MakeVariant("NONE")})
		if err != nil {
			t.Fatal(err)
		}
		return path
	}
	a, b := add("a"), add("b")
	if err := i.selectNetwork(a); err != nil {
		t.Fatal(err)
	}
	disconnected := make(chan *dbus.Error, 1)
	go func() { disconnected <- i.disconnect() }()
	for stopping := false; !stopping; time.Sleep(time.Millisecond) {
		i.mu.Lock()
		stopping = i.current == nil
		i.mu.Unlock()
	}
	selected := make(chan *dbus.Error, 1)
	go func() { selected <- i.selectNetwork(b) }()
	select {
	case err := <-selected:
		t.Errorf("SelectNetwork returned (%v) while the supplicant of the last network was still leaving", err)
		selected <- err
	case <-time.After(100 * time.Millisecond):
	}
	close(left)
	if err := <-disconnected; err != nil {
		t.Error(err)
	}
	if err := <-selected; err != nil {
		t.Error(err)
	}
	// The stop that ended late must not have said that there is no network.
	if got := i.props.GetMust(ifaceIface, "CurrentNetwork"); got != b {
		t.Errorf("CurrentNetwork = %v, want %v", got, b)
	}
	i.stopSupplicant("", nil)
	if got := most.Load(); got != 1 {
		t.Errorf("%d supplicants ran at once on the interface", got)
	}
}

func TestDisconnectBusGone(t *testing.T) {
	i, gone := busIface(t)
	i.run = func(ctx context.Context, _ supplicant.Config) error {
		<-ctx.Done()
		return ctx.Err()
	}
	path, err := i.addNetwork(options{"ssid": dbus.MakeVariant([]byte("a")), "key_mgmt": dbus.MakeVariant("NONE")})
	if err != nil {
		t.Fatal(err)
	}
	if err := i.selectNetwork(path); err != nil {
		t.Fatal(err)
	}
	gone()
	for i.s.conn.Connected() {
		time.Sleep(time.Millisecond)
	}
	// As Serve does when it returns: must not panic.
	i.stopSupplicant("", nil)
	if got := i.props.GetMust(ifaceIface, "State"); got != supplicant.StateDisconnected {
		t.Errorf("State = %v, want %v", got, supplicant.StateDisconnected)
	}
}

// NetworkManager gives up on a network (RemoveNetwork, Disconnect)
// while a call that joins it still checks its options.
func TestJoinRemovedNetwork(t *testing.T) {
	for _, tt := range []struct {
		name     string
		selected bool // the network is the current one when the call comes
		call     func(*iface, dbus.ObjectPath) *dbus.Error
	}{
		{name: "SelectNetwork", call: func(i *iface, path dbus.ObjectPath) *dbus.Error { return i.selectNetwork(path) }},
		{name: "Reassociate", selected: true, call: func(i *iface, _ dbus.ObjectPath) *dbus.Error { return i.reassociate() }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			i, _ := busIface(t)
			var running atomic.Int32
			i.run = func(ctx context.Context, _ supplicant.Config) error {
				running.Add(1)
				defer running.Add(-1)
				<-ctx.Done()
				return ctx.Err()
			}
			// join logs about ieee80211w=0 when it checks the options,
			// before it stops and starts anything: there the call waits.
			var hold atomic.Bool
			checking, removed := make(chan struct{}), make(chan struct{})
			i.s.cfg.Logf = func(format string, v ...any) {
				t.Logf(format, v...)
				if strings.Contains(format, "ieee80211w=0") && hold.Load() {
					close(checking)
					<-removed
				}
			}
			path, err := i.addNetwork(options{
				"ssid":       dbus.MakeVariant([]byte("a")),
				"key_mgmt":   dbus.MakeVariant("WPA-PSK"),
				"psk":        dbus.MakeVariant("correct horse battery"),
				"ieee80211w": dbus.MakeVariant(int32(0)),
			})
			if err != nil {
				t.Fatal(err)
			}
			if tt.selected {
				if err := i.selectNetwork(path); err != nil {
					t.Fatal(err)
				}
			}
			hold.Store(true)
			called := make(chan *dbus.Error, 1)
			go func() { called <- tt.call(i, path) }()
			<-checking
			if err := i.removeNetwork(path); err != nil {
				t.Fatal(err)
			}
			i.disconnect()
			close(removed)
			if err := <-called; err == nil {
				t.Error("the call succeeded for a network that was removed meanwhile")
			}
			i.one.Lock() // a supplicant that stops has returned
			defer i.one.Unlock()
			if got := running.Load(); got != 0 {
				t.Errorf("%d supplicant(s) running for a network that was removed", got)
			}
			if got := i.props.GetMust(ifaceIface, "CurrentNetwork"); got != dbus.ObjectPath("/") {
				t.Errorf("CurrentNetwork = %v, want / (%v was removed)", got, path)
			}
		})
	}
}

// A SelectNetwork that was waiting for the supplicant to stop
// when the interface was removed.
func TestJoinRemovedInterface(t *testing.T) {
	i, _ := busIface(t)
	i.run = func(ctx context.Context, _ supplicant.Config) error {
		<-ctx.Done()
		return ctx.Err()
	}
	path, err := i.addNetwork(options{"ssid": dbus.MakeVariant([]byte("a")), "key_mgmt": dbus.MakeVariant("NONE")})
	if err != nil {
		t.Fatal(err)
	}
	// As close does.
	i.cancel()
	if err := i.selectNetwork(path); err == nil {
		t.Error("SelectNetwork succeeded on an interface that was removed")
	}
	i.mu.Lock()
	current := i.current
	i.mu.Unlock()
	if current != nil {
		t.Errorf("the interface was removed, and joins %v", current.path)
	}
}

// A Disconnect and a SelectNetwork that both wait for the supplicant:
// the Disconnect was for the network of before.
func TestDisconnectLeavesNextNetwork(t *testing.T) {
	i, _ := busIface(t)
	i.run = func(ctx context.Context, _ supplicant.Config) error {
		<-ctx.Done()
		return ctx.Err()
	}
	add := func(ssid string) dbus.ObjectPath {
		path, err := i.addNetwork(options{"ssid": dbus.MakeVariant([]byte(ssid)), "key_mgmt": dbus.MakeVariant("NONE")})
		if err != nil {
			t.Fatal(err)
		}
		return path
	}
	a, b := add("a"), add("b")
	if err := i.selectNetwork(a); err != nil {
		t.Fatal(err)
	}
	// Both wait for i.one, which is handed on in the order they came.
	i.one.Lock()
	selected, disconnected := make(chan *dbus.Error, 1), make(chan *dbus.Error, 1)
	go func() { selected <- i.selectNetwork(b) }()
	time.Sleep(50 * time.Millisecond)
	go func() { disconnected <- i.disconnect() }()
	time.Sleep(50 * time.Millisecond)
	i.one.Unlock()
	if err := <-selected; err != nil {
		t.Error(err)
	}
	if err := <-disconnected; err != nil {
		t.Error(err)
	}
	if got := i.props.GetMust(ifaceIface, "CurrentNetwork"); got != b {
		t.Errorf("CurrentNetwork = %v, want %v: the Disconnect ended the network selected after the one it was for", got, b)
	}
	i.stopSupplicant("", nil)
}

// RemoveNetwork ends the supplicant only if it is for that network,
// and then there is no current network.
func TestRemoveOtherNetwork(t *testing.T) {
	i, _ := busIface(t)
	var running atomic.Int32
	i.run = func(ctx context.Context, _ supplicant.Config) error {
		running.Add(1)
		defer running.Add(-1)
		<-ctx.Done()
		return ctx.Err()
	}
	add := func(ssid string) dbus.ObjectPath {
		path, err := i.addNetwork(options{"ssid": dbus.MakeVariant([]byte(ssid)), "key_mgmt": dbus.MakeVariant("NONE")})
		if err != nil {
			t.Fatal(err)
		}
		return path
	}
	a, b := add("a"), add("b")
	if err := i.selectNetwork(a); err != nil {
		t.Fatal(err)
	}
	for running.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	if err := i.removeNetwork(b); err != nil {
		t.Fatal(err)
	}
	if got := i.props.GetMust(ifaceIface, "CurrentNetwork"); got != a {
		t.Errorf("CurrentNetwork = %v after another network was removed, want %v", got, a)
	}
	if got := running.Load(); got != 1 {
		t.Errorf("%d supplicants running after another network was removed, want 1", got)
	}
	if err := i.removeNetwork(a); err != nil {
		t.Fatal(err)
	}
	if got := i.props.GetMust(ifaceIface, "CurrentNetwork"); got != dbus.ObjectPath("/") {
		t.Errorf("CurrentNetwork = %v after its network was removed, want /", got)
	}
	if got := running.Load(); got != 0 {
		t.Errorf("%d supplicants running after their network was removed", got)
	}
}

// godbus does not keep two exports at once apart
// (with -race; otherwise the Go runtime may end the process).
func TestExportsAtOnce(t *testing.T) {
	i, _ := busIface(t)
	i.s.cfg.Logf = func(string, ...any) {}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				path, err := i.addNetwork(options{"ssid": dbus.MakeVariant([]byte("a")), "key_mgmt": dbus.MakeVariant("NONE")})
				if err != nil {
					t.Error(err)
					return
				}
				if err := i.removeNetwork(path); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
}

// CurrentAuthMode is what wpa_supplicant's says (wpa_key_mgmt_txt):
// the AKM that the connection negotiated, not what the profile allows,
// but for WPA-PSK with the protocols of the profile (proto).
func TestCurrentAuthMode(t *testing.T) {
	for _, tt := range []struct {
		state string
		akm   uint32
		nw    supplicant.Network
		proto string
		want  string
	}{
		{state: supplicant.StateScanning, want: "INACTIVE"},
		{state: supplicant.StateAssociated, akm: 0x000fac02, want: "WPA2-PSK+WPA-PSK"},
		// A profile that does not restrict the protocols: wpa_supplicant 2.12 says so for nm.sh's.
		{state: supplicant.StateCompleted, akm: 0x000fac02, want: "WPA2-PSK+WPA-PSK"},
		{state: supplicant.StateCompleted, akm: 0x000fac02, proto: "WPA RSN", want: "WPA2-PSK+WPA-PSK"},
		{state: supplicant.StateCompleted, akm: 0x000fac02, proto: "RSN", want: "WPA2-PSK"},
		{state: supplicant.StateCompleted, akm: 0x000fac06, proto: "WPA RSN", want: "WPA2-PSK-SHA256"},
		{state: supplicant.StateCompleted, akm: 0x000fac06, want: "WPA2-PSK-SHA256"},
		// A profile that allows WPA2 too, at an AP that offers SAE.
		{state: supplicant.StateCompleted, akm: 0x000fac08, want: "SAE"},
		{state: supplicant.StateCompleted, akm: 0x000fac18, nw: supplicant.Network{RequireSAE: true}, want: "SAE-EXT-KEY"},
		{state: supplicant.StateCompleted, nw: supplicant.Network{Open: true}, want: "NONE"},
		{state: supplicant.StateCompleted, akm: 0x000fac01, nw: supplicant.Network{EAP: &eap.Config{Method: "peap"}}, want: "EAP-PEAP"},
		{state: supplicant.StateCompleted, akm: 0x000fac05, nw: supplicant.Network{EAP: &eap.Config{Method: "ttls"}}, want: "WPA2-EAP-SHA256"},
		{state: supplicant.StateDisconnected, akm: 0x000fac02, want: "INACTIVE"},
	} {
		i, _ := busIface(t)
		i.status(supplicant.Status{State: tt.state, AKM: tt.akm}, tt.nw, tt.proto)
		if got := i.props.GetMust(ifaceIface, "CurrentAuthMode"); got != tt.want {
			t.Errorf("CurrentAuthMode in %s with AKM %08x = %q, want %q", tt.state, tt.akm, got, tt.want)
		}
	}
}

// wpa_supplicant leaves a network that is disabled: we would not.
func TestDisableNetwork(t *testing.T) {
	i, _ := busIface(t)
	path, err := i.addNetwork(options{"ssid": dbus.MakeVariant([]byte("a")), "key_mgmt": dbus.MakeVariant("NONE")})
	if err != nil {
		t.Fatal(err)
	}
	if err := i.networks[path].props.Set(netIface, "Enabled", dbus.MakeVariant(false)); err == nil {
		t.Error("Enabled = false accepted, and ignored")
	}
}

// A call that godbus looked up before RemoveInterface can run after it.
func TestAddNetworkAfterRemove(t *testing.T) {
	i, _ := busIface(t)
	i.cancel() // as close does first
	if path, err := i.addNetwork(options{"ssid": dbus.MakeVariant([]byte("a")), "key_mgmt": dbus.MakeVariant("NONE")}); err == nil {
		t.Errorf("AddNetwork on a removed interface exported %s, which nobody unexports", path)
	}
}
