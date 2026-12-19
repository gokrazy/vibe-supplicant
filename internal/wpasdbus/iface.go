package wpasdbus

import (
	"context"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/prop"
	"github.com/gokrazy/vibe-supplicant/internal/supplicant"
)

// iface is one network interface (fi.w1.wpa_supplicant1.Interface).
type iface struct {
	// config
	s       *server
	name    string
	path    dbus.ObjectPath
	props   *prop.Properties
	scanner *supplicant.Scanner
	// run is supplicant.Run, or what a test puts in its place.
	run func(context.Context, supplicant.Config) error

	// The context of everything that runs for the interface.
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	closed sync.Once

	// one is held while the supplicant is started or stopped:
	// only one runs for the interface (see join and stopLocked).
	one sync.Mutex

	// state
	mu       sync.Mutex
	bsses    map[string]*bss // by BSSID
	nextBSS  int
	scanning bool
	scanned  bool // a Scan came (see scanKnownFirst)
	networks map[dbus.ObjectPath]*network
	nextNet  int
	blobs    map[string][]byte
	// The selected network, and the supplicant that joins it (see start).
	current    *network
	stop       context.CancelFunc
	running    chan struct{} // closed when the supplicant has returned
	state      string
	lastStatus supplicant.Status
}

func newIface(s *server, name string, path dbus.ObjectPath) (*iface, error) {
	drv, err := supplicant.QueryDriver(name)
	if err != nil {
		return nil, err
	}
	scanner, err := supplicant.NewScanner(name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	i := &iface{
		s: s, name: name, path: path, scanner: scanner,
		ctx: ctx, cancel: cancel,
		bsses:    make(map[string]*bss),
		networks: make(map[dbus.ObjectPath]*network),
		blobs:    make(map[string][]byte),
		state:    "inactive",
		run:      supplicant.Run,
	}
	if err := i.export(drv); err != nil {
		scanner.Close()
		return nil, err
	}
	if !drv.RandomScanAddr {
		// Where NetworkManager does not randomize it either
		// (wifi.scan-rand-mac-address=no), every scan shows it.
		i.logf("the driver cannot scan from a random address: scanning from the interface's own")
	}
	i.wg.Go(i.refreshLoop)
	return i, nil
}

// export puts the interface on the bus.
func (i *iface) export(drv *supplicant.Driver) error {
	keyMgmt := []string{"none", "wpa-psk", "wpa-psk-sha256", "wpa-eap", "wpa-eap-sha256", "ieee8021x"}
	if drv.SAE {
		keyMgmt = append(keyMgmt, "sae", "sae-ext-key")
	}
	groupMgmt := []string{}
	if drv.MFP {
		groupMgmt = []string{"aes-128-cmac", "bip-gmac-128", "bip-gmac-256", "bip-cmac-256"}
	}
	ciphers := []string{"ccmp-256", "gcmp-256", "ccmp", "gcmp"}
	ro := func(v any) *prop.Prop { return &prop.Prop{Value: v, Emit: prop.EmitTrue} }
	rw := func(v any) *prop.Prop { return &prop.Prop{Value: v, Writable: true, Emit: prop.EmitTrue} }
	var err error
	i.props, err = i.s.exportProps(i.path, prop.Map{ifaceIface: {
		"Capabilities": {Value: map[string]dbus.Variant{
			"Pairwise":    dbus.MakeVariant(ciphers),
			"Group":       dbus.MakeVariant(ciphers),
			"GroupMgmt":   dbus.MakeVariant(groupMgmt),
			"KeyMgmt":     dbus.MakeVariant(keyMgmt),
			"Protocol":    dbus.MakeVariant([]string{"rsn"}),
			"AuthAlg":     dbus.MakeVariant([]string{"open"}),
			"Scan":        dbus.MakeVariant([]string{"active", "passive", "ssid"}),
			"Modes":       dbus.MakeVariant([]string{"infrastructure"}),
			"MaxScanSSID": dbus.MakeVariant(int32(maxScanSSIDs)),
		}},
		"State":          ro("inactive"),
		"Scanning":       ro(false),
		"ApScan":         rw(uint32(1)),
		"BSSExpireAge":   {Value: uint32(180), Writable: true, Emit: prop.EmitTrue, Callback: checkExpireAge},
		"BSSExpireCount": rw(uint32(2)),
		"Country":        rw("00"),
		"Ifname":         ro(i.name),
		"Driver":         ro("nl80211"),
		"BridgeIfname":   rw(""),
		// NetworkManager sets these. The supplicant decides by itself:
		// hash to element when the AP offers it,
		// and it caches a PMK for 12 hours.
		"SaePwe":                     rw("0"),
		"Dot11RSNAConfigPMKLifetime": rw("43200"),
		"ConfigFile":                 ro(""),
		"CurrentBSS":                 ro(dbus.ObjectPath("/")),
		"CurrentNetwork":             ro(dbus.ObjectPath("/")),
		"CurrentAuthMode":            ro(""),
		"BSSs":                       ro([]dbus.ObjectPath{}),
		"Networks":                   ro([]dbus.ObjectPath{}),
		"FastReauth":                 rw(true),
		"ScanInterval":               rw(int32(5)),
		"DisconnectReason":           ro(int32(0)),
		"AuthStatusCode":             ro(int32(0)),
		"AssocStatusCode":            ro(int32(0)),
		// We use management frame protection wherever the AP can do it.
		"Pmf":                         rw("1"),
		"ApIsolate":                   rw("0"),
		"MACAddressRandomizationMask": ro(map[string][]byte{}),
	}})
	if err != nil {
		return err
	}
	if err := i.s.export(ifaceProps{i.props, i}, i.path, propsIface); err != nil {
		return err
	}
	// The methods last: they use the properties.
	return i.s.exportMethods(i.methods(), i.path, ifaceIface)
}

func (i *iface) methods() map[string]any {
	return map[string]any{
		"Scan":       i.scan,
		"FlushBSS":   i.flushBSS,
		"SignalPoll": i.signalPoll,

		"AddNetwork":        i.addNetwork,
		"RemoveNetwork":     i.removeNetwork,
		"RemoveAllNetworks": i.removeAllNetworks,
		"SelectNetwork":     i.selectNetwork,
		"Reassociate":       i.reassociate,
		"Reattach":          i.reassociate,
		"Reconnect":         i.reassociate,
		"Disconnect":        i.disconnect,

		"AddBlob":    i.addBlob,
		"RemoveBlob": i.removeBlob,
		"GetBlob":    i.getBlob,
	}
}

func (i *iface) logf(format string, v ...any) {
	i.s.cfg.Logf("%s: "+format, append([]any{i.name}, v...)...)
}

func (i *iface) close() {
	// First, so that a join that comes now is refused.
	i.cancel()
	i.stopSupplicant("", nil)
	i.wg.Wait()
	if i.scanner != nil { // nil: in a test
		i.scanner.Close()
	}
	i.unexport()
}

// unexport takes from the bus, and from the state directory,
// what the interface has put there.
func (i *iface) unexport() {
	i.mu.Lock()
	for _, b := range i.bsses {
		i.s.export(nil, b.path, propsIface)
	}
	for path := range i.networks {
		i.s.export(nil, path, propsIface)
	}
	for name := range i.blobs {
		i.removeBlobFile(name)
	}
	i.mu.Unlock()
	i.s.export(nil, i.path, ifaceIface)
	i.s.export(nil, i.path, propsIface)
}

// closeOnce is close for RemoveInterface, and for Serve as it returns:
// whoever comes while the interface is being closed waits until it is.
func (i *iface) closeOnce() { i.closed.Do(i.close) }

// checkExpireAge only checks: the property keeps the value (see expire).
// godbus calls it with the properties locked,
// and we set properties with i.mu held:
// taking i.mu here could wait forever for somebody who waits for us.
func checkExpireAge(c *prop.Change) *dbus.Error {
	if v, ok := c.Value.(uint32); !ok || v < 10 {
		return dbusErr(errInvalidArgs, "invalid BSSExpireAge")
	}
	return nil
}

// expire is the age after which a scan result is not listed anymore.
func (i *iface) expire() time.Duration {
	return time.Duration(i.props.GetMust(ifaceIface, "BSSExpireAge").(uint32)) * time.Second
}

func (i *iface) set(name string, v any) { i.s.set(i.props, ifaceIface, name, v) }

func (i *iface) signalPoll() (map[string]dbus.Variant, *dbus.Error) {
	return map[string]dbus.Variant{}, nil
}

// keeps reports whether b stays although no scan result has it:
// the AP of the connection, which CurrentBSS names.
// i.mu is held.
func (i *iface) keeps(b *bss) bool {
	connecting := i.state != "inactive" && i.state != supplicant.StateDisconnected
	return connecting && i.lastStatus.BSSID != nil && b.r.BSSID.String() == i.lastStatus.BSSID.String()
}
