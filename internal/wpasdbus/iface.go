package wpasdbus

import (
	"sync"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/prop"
	"github.com/gokrazy/vibe-supplicant/internal/supplicant"
)

// iface is one network interface (fi.w1.wpa_supplicant1.Interface).
type iface struct {
	// config
	s     *server
	name  string
	path  dbus.ObjectPath
	props *prop.Properties

	closed sync.Once
}

func newIface(s *server, name string, path dbus.ObjectPath) (*iface, error) {
	drv, err := supplicant.QueryDriver(name)
	if err != nil {
		return nil, err
	}
	i := &iface{s: s, name: name, path: path}
	if err := i.export(drv); err != nil {
		return nil, err
	}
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
			"Pairwise":  dbus.MakeVariant(ciphers),
			"Group":     dbus.MakeVariant(ciphers),
			"GroupMgmt": dbus.MakeVariant(groupMgmt),
			"KeyMgmt":   dbus.MakeVariant(keyMgmt),
			"Protocol":  dbus.MakeVariant([]string{"rsn"}),
			"AuthAlg":   dbus.MakeVariant([]string{"open"}),
			"Modes":     dbus.MakeVariant([]string{"infrastructure"}),
		}},
		"State":          ro("inactive"),
		"Scanning":       ro(false),
		"ApScan":         rw(uint32(1)),
		"BSSExpireAge":   rw(uint32(180)),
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
	return err
}

func (i *iface) close() {
	i.s.export(nil, i.path, ifaceIface)
	i.s.export(nil, i.path, propsIface)
}

// closeOnce is close for RemoveInterface, and for Serve as it returns:
// whoever comes while the interface is being closed waits until it is.
func (i *iface) closeOnce() { i.closed.Do(i.close) }
