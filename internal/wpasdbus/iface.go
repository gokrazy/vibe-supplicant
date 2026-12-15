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

	// The context of everything that runs for the interface.
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	closed sync.Once

	// state
	mu       sync.Mutex
	bsses    map[string]*bss // by BSSID
	nextBSS  int
	scanning bool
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
		bsses: make(map[string]*bss),
	}
	if err := i.export(drv); err != nil {
		scanner.Close()
		return nil, err
	}
	i.wg.Go(i.refreshLoop)
	return i, nil
}

// export puts the interface on the bus.
func (i *iface) export(drv *supplicant.Driver) error {
	keyMgmt := []string{"none", "wpa-psk", "wpa-psk-sha256"}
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
	// The methods last: they use the properties.
	return i.s.exportMethods(i.methods(), i.path, ifaceIface)
}

func (i *iface) methods() map[string]any {
	return map[string]any{
		"Scan":     i.scan,
		"FlushBSS": i.flushBSS,
	}
}

func (i *iface) logf(format string, v ...any) {
	i.s.cfg.Logf("%s: "+format, append([]any{i.name}, v...)...)
}

func (i *iface) close() {
	i.cancel()
	i.wg.Wait()
	i.scanner.Close()
	i.mu.Lock()
	for _, b := range i.bsses {
		i.s.export(nil, b.path, propsIface)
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
