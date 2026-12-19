package wpasdbus

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/prop"
	"github.com/gokrazy/vibe-supplicant/internal/supplicant"
)

// network is a network that NetworkManager added
// (fi.w1.wpa_supplicant1.Network).
type network struct {
	path  dbus.ObjectPath
	opts  options
	props *prop.Properties
}

// options are wpa_supplicant configuration options,
// as NetworkManager makes them from a profile (nm-supplicant-config.c).
type options map[string]dbus.Variant

// get returns an option as wpa_supplicant's configuration file would have it,
// without quotes ("": not set).
func (o options) get(k string) string {
	v, ok := o[k]
	if !ok {
		return ""
	}
	switch x := v.Value().(type) {
	case string:
		return x
	case []byte:
		return string(x)
	}
	return fmt.Sprint(v.Value())
}

// psk returns the passphrase, or the PSK as 64 hexadecimal digits:
// NetworkManager sends a passphrase as a string, and a PSK as its 32 bytes.
func (o options) psk() (string, error) {
	b, ok := o["psk"].Value().([]byte)
	switch {
	case !ok:
		return o.get("psk"), nil
	case len(b) != 32:
		return "", fmt.Errorf("psk of %d bytes: want a passphrase as a string, or the 32 bytes of a PSK", len(b))
	}
	return hex.EncodeToString(b), nil
}

func secret(option string) bool {
	switch option {
	case "psk", "sae_password", "password", "private_key_passwd", "private_key2_passwd", "pin", "wep_key0", "wep_key1", "wep_key2", "wep_key3", "mka_cak":
		return true
	}
	return false
}

// shown returns the options as strings, for a property and for the log:
// without the secrets.
func (o options) shown() map[string]string {
	out := make(map[string]string)
	for k := range o {
		if out[k] = o.get(k); secret(k) {
			out[k] = "[removed]"
		}
	}
	return out
}

func (i *iface) addNetwork(opts map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.ctx.Err() != nil {
		// close has unexported what there was: this would stay.
		return "", dbusErr(errUnknownIface, "the interface was removed")
	}
	n := &network{path: dbus.ObjectPath(fmt.Sprintf("%s/Networks/%d", i.path, i.nextNet)), opts: opts}
	i.nextNet++
	shown := n.opts.shown()
	properties := make(map[string]dbus.Variant)
	var words []string
	for _, k := range slices.Sorted(maps.Keys(shown)) {
		properties[k] = dbus.MakeVariant(shown[k])
		words = append(words, fmt.Sprintf("%s=%q", k, shown[k]))
	}
	var err error
	n.props, err = i.s.exportProps(n.path, prop.Map{netIface: {
		"Properties": {Value: properties, Emit: prop.EmitTrue},
		"Enabled":    {Value: true, Writable: true, Emit: prop.EmitTrue, Callback: refuseDisable},
	}})
	if err != nil {
		return "", dbusErr(errUnknown, "%v", err)
	}
	i.networks[n.path] = n
	i.updateNetworks()
	i.s.conn.Emit(i.path, ifaceIface+".NetworkAdded", n.path, getAll(n.props, netIface))
	i.logf("network %s added: %s", n.path, strings.Join(words, " "))
	return n.path, nil
}

// refuseDisable refuses to disable a network,
// which wpa_supplicant does (and leaves it if it is the current one).
func refuseDisable(c *prop.Change) *dbus.Error {
	if v, ok := c.Value.(bool); !ok || !v {
		return dbusErr(errInvalidArgs, "disabling a network is not supported: remove it")
	}
	return nil
}

func (i *iface) removeNetwork(path dbus.ObjectPath) *dbus.Error {
	i.mu.Lock()
	n, ok := i.networks[path]
	if !ok {
		i.mu.Unlock()
		return dbusErr(errUnknownNet, "wpa_supplicant could not find the network")
	}
	delete(i.networks, path)
	i.updateNetworks()
	i.mu.Unlock()
	i.stopSupplicant("the network was removed", n)
	i.s.export(nil, path, propsIface)
	i.s.conn.Emit(i.path, ifaceIface+".NetworkRemoved", path)
	i.logf("network %s removed", path)
	return nil
}

func (i *iface) removeAllNetworks() *dbus.Error {
	i.mu.Lock()
	paths := slices.Collect(maps.Keys(i.networks))
	i.mu.Unlock()
	for _, p := range paths {
		i.removeNetwork(p)
	}
	return nil
}

// i.mu is held.
func (i *iface) updateNetworks() {
	paths := slices.Sorted(maps.Keys(i.networks))
	if paths == nil {
		paths = []dbus.ObjectPath{}
	}
	i.set("Networks", paths)
}

func (i *iface) selectNetwork(path dbus.ObjectPath) *dbus.Error {
	i.mu.Lock()
	n, ok := i.networks[path]
	i.mu.Unlock()
	if !ok {
		return dbusErr(errUnknownNet, "wpa_supplicant could not find the network")
	}
	if err := i.join(n); err != nil {
		i.logf("network %s: %v", path, err)
		return dbusErr(errInvalidArgs, "%v", err)
	}
	i.s.conn.Emit(i.path, ifaceIface+".NetworkSelected", path)
	return nil
}

func (i *iface) reassociate() *dbus.Error {
	i.mu.Lock()
	n := i.current
	i.mu.Unlock()
	if n == nil {
		return nil
	}
	if err := i.join(n); err != nil {
		return dbusErr(errInvalidArgs, "%v", err)
	}
	return nil
}

func (i *iface) disconnect() *dbus.Error {
	i.mu.Lock()
	n := i.current
	i.mu.Unlock()
	if n == nil {
		return dbusErr(errNotConnected, "This interface is not connected")
	}
	// Only n: a SelectNetwork that got in before us is not ours to end.
	i.stopSupplicant("disconnect requested", n)
	return nil
}

// join makes n the network that the supplicant joins,
// in place of the one it is joining or connected to.
func (i *iface) join(n *network) error {
	nw, err := i.networkFromOptions(n.opts)
	if err != nil {
		return err
	}
	cfg := supplicant.Config{
		Interface:     i.name,
		Networks:      []supplicant.Network{nw},
		StateFile:     i.stateFile(),
		RoamThreshold: i.s.cfg.RoamThreshold,
		Logf:          i.logf,
		Status:        func(st supplicant.Status) { i.status(st, nw, n.opts.get("proto")) },

		NoBeaconProtection: i.s.cfg.NoBeaconProtection,
	}
	// Now, for an error that NetworkManager shows.
	if err := cfg.Validate(); err != nil {
		return err
	}
	i.one.Lock()
	defer i.one.Unlock()
	// The caller looked n up before we had the lock:
	// RemoveNetwork and RemoveInterface may have come and gone since,
	// and nobody would stop the supplicant that we start now.
	i.mu.Lock()
	known := i.networks[n.path] == n
	i.mu.Unlock()
	switch {
	case i.ctx.Err() != nil:
		return errors.New("the interface was removed")
	case !known:
		return errors.New("the network was removed")
	}
	i.stopLocked("", nil)
	ctx, stop := context.WithCancel(i.ctx)
	running := make(chan struct{})
	i.mu.Lock()
	i.current, i.stop, i.running = n, stop, running
	i.lastStatus = supplicant.Status{}
	i.mu.Unlock()
	i.set("CurrentNetwork", n.path)
	i.logf("connecting to %v", nw)
	go func() {
		defer close(running)
		for {
			// It returns when attempts keep failing on our side.
			err := i.run(ctx, cfg)
			if ctx.Err() != nil {
				return
			}
			i.logf("supplicant: %v; starting over in 10s", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Second):
			}
		}
	}()
	return nil
}

// stateFile is the supplicant's state file for the interface.
func (i *iface) stateFile() string {
	return filepath.Join(i.s.cfg.StateDir, i.name+"-state.json")
}

// stopSupplicant ends the connection or the attempts to connect, if any
// (with only: if they are for that network),
// and waits until the supplicant has returned.
func (i *iface) stopSupplicant(why string, only *network) {
	i.one.Lock()
	defer i.one.Unlock()
	i.stopLocked(why, only)
}

// i.one is held: a join that comes meanwhile waits
// until the supplicant has returned and we have said so on the bus,
// instead of starting a second one, whose state we would then overwrite.
func (i *iface) stopLocked(why string, only *network) {
	i.mu.Lock()
	if only != nil && i.current != only {
		i.mu.Unlock()
		return
	}
	stop, running := i.stop, i.running
	i.current, i.stop, i.running = nil, nil, nil
	i.mu.Unlock()
	if stop == nil {
		return
	}
	if why != "" {
		i.logf("disconnecting: %s", why)
	}
	stop()
	<-running // after its last status, which cleared CurrentBSS
	i.set("CurrentNetwork", dbus.ObjectPath("/"))
	i.set("CurrentAuthMode", "INACTIVE")
	// Negative, as wpa_supplicant reports a reason of its own:
	// we left (reason 3).
	i.set("DisconnectReason", int32(-3))
	i.setState(supplicant.StateDisconnected)
}

func (i *iface) setState(state string) {
	i.mu.Lock()
	changed := i.state != state
	i.state = state
	i.mu.Unlock()
	if changed {
		i.set("State", state)
	}
}

// status passes the supplicant's progress with nw on to D-Bus.
func (i *iface) status(st supplicant.Status, nw supplicant.Network, proto string) {
	i.mu.Lock()
	if st.BSSID == nil {
		st.BSSID = i.lastStatus.BSSID
	}
	i.lastStatus = st
	prev := i.state
	i.mu.Unlock()
	switch st.State {
	case supplicant.StateDisconnected:
		i.set("CurrentBSS", dbus.ObjectPath("/"))
		reason := int32(0)
		switch {
		case st.Credentials && nw.EAP == nil:
			// 4-way handshake timeout:
			// what wpa_supplicant reports for a wrong passphrase.
			reason = 15
		case st.Err != nil:
			reason = 1 // unspecified
		}
		i.set("DisconnectReason", reason)
		// NetworkManager asks for the passphrase again when it gets these.
		switch {
		case !st.Credentials:
		case nw.EAP != nil:
			i.s.conn.Emit(i.path, ifaceIface+".EAP", "completion", "failure")
		case nw.RequireSAE || prev == supplicant.StateAuthenticating:
			i.s.conn.Emit(i.path, ifaceIface+".SaePasswordMismatch")
		default:
			i.s.conn.Emit(i.path, ifaceIface+".PskMismatch")
		}
	case supplicant.StateAssociating, supplicant.StateAuthenticating:
		i.set("CurrentBSS", i.bssPath(st.BSSID))
	case supplicant.StateAssociated:
		if nw.EAP != nil {
			i.s.conn.Emit(i.path, ifaceIface+".EAP", "started", "")
		}
	case supplicant.StateFourWay:
		if nw.EAP != nil && prev == supplicant.StateAssociated {
			i.s.conn.Emit(i.path, ifaceIface+".EAP", "completion", "success")
		}
	}
	mode := "INACTIVE"
	if st.State != supplicant.StateDisconnected && st.State != supplicant.StateScanning {
		mode = authMode(st.AKM, nw, proto)
	}
	i.set("CurrentAuthMode", mode)
	i.setState(st.State)
}

// authMode names the AKM of a connection
// as wpa_supplicant's CurrentAuthMode does (wpa_key_mgmt_txt):
// for WPA-PSK, with the protocols that the profile allows (proto),
// which are WPA and RSN unless it says otherwise.
func authMode(akm uint32, nw supplicant.Network, proto string) string {
	switch {
	case nw.Open:
		return "NONE"
	case akm == 0x000fac02:
		protos := strings.Fields(strings.ToUpper(proto))
		rsn := len(protos) == 0 || slices.Contains(protos, "RSN") || slices.Contains(protos, "WPA2")
		wpa := len(protos) == 0 || slices.Contains(protos, "WPA")
		switch {
		case rsn && wpa:
			return "WPA2-PSK+WPA-PSK"
		case rsn:
			return "WPA2-PSK"
		}
		return "WPA-PSK"
	case akm == 0x000fac06:
		return "WPA2-PSK-SHA256"
	case akm == 0x000fac08:
		return "SAE"
	case akm == 0x000fac18:
		return "SAE-EXT-KEY"
	case akm == 0x000fac01 && nw.EAP != nil:
		return "EAP-" + strings.ToUpper(nw.EAP.Method)
	case akm == 0x000fac05:
		return "WPA2-EAP-SHA256"
	}
	return "UNKNOWN"
}

// bssPath returns the path of the BSS object for bssid ("/": there is none),
// after another look at the scan results if it is missing.
func (i *iface) bssPath(bssid net.HardwareAddr) dbus.ObjectPath {
	path := func() dbus.ObjectPath {
		i.mu.Lock()
		defer i.mu.Unlock()
		if b, ok := i.bsses[bssid.String()]; ok {
			return b.path
		}
		return "/"
	}
	if p := path(); p != "/" {
		return p
	}
	i.refresh()
	return path()
}

// networkFromOptions translates what NetworkManager says about a network
// into the supplicant's configuration.
func (i *iface) networkFromOptions(o options) (supplicant.Network, error) {
	nw := supplicant.Network{SSID: o.get("ssid"), Hidden: o.get("scan_ssid") == "1"}
	if nw.SSID == "" {
		return nw, errors.New("no ssid")
	}
	if mode := o.get("mode"); mode != "" && mode != "0" {
		return nw, fmt.Errorf("mode %s: only infrastructure networks (mode 0) are supported", mode)
	}
	keyMgmt := strings.Fields(strings.ToUpper(o.get("key_mgmt")))
	has := func(names ...string) bool {
		return slices.ContainsFunc(names, func(name string) bool { return slices.Contains(keyMgmt, name) })
	}
	switch {
	case has("WPA-EAP", "WPA-EAP-SHA256", "IEEE8021X"):
		var err error
		if nw.EAP, err = i.eapFromOptions(o); err != nil {
			return nw, err
		}
	case has("SAE", "SAE-EXT-KEY", "WPA-PSK", "WPA-PSK-SHA256", "FT-PSK", "FT-SAE"):
		var err error
		if nw.Passphrase, err = o.psk(); err != nil {
			return nw, err
		}
		// NetworkManager sends the password of a profile for WPA3 only
		// as sae_password when it is not a passphrase that WPA2 allows:
		// 64 hexadecimal digits are a password there, not a PSK.
		nw.SAEPassword = o.get("sae_password")
		if nw.Passphrase == "" && nw.SAEPassword == "" {
			return nw, errors.New("no psk or sae_password")
		}
		// A profile for WPA3 only names no AKM with a PSK.
		nw.RequireSAE = !has("WPA-PSK", "WPA-PSK-SHA256", "FT-PSK")
	case has("OWE"):
		return nw, errors.New("OWE is not supported")
	case has("NONE"), len(keyMgmt) == 0:
		// A key in any slot: with only wep_key0 checked,
		// a WEP network with its key in another one would be an open network.
		for _, k := range []string{"wep_key0", "wep_key1", "wep_key2", "wep_key3", "wep_tx_keyidx"} {
			if _, ok := o[k]; ok {
				return nw, errors.New("WEP is not supported")
			}
		}
		if o.get("auth_alg") == "SHARED" {
			return nw, errors.New("WEP is not supported")
		}
		nw.Open = true
	default:
		return nw, fmt.Errorf("key_mgmt %q is not supported", o.get("key_mgmt"))
	}
	// NetworkManager sends ieee80211w only for the profile's
	// wifi-sec.pmf required (2) and disable (0).
	// Optional (1) is the interface's Pmf property, which it sets to 1,
	// and what we do anyway:
	// management frame protection wherever the AP and the driver can.
	// With disable, NetworkManager keeps a profile working
	// with an AP that gets it wrong. We do not turn it off.
	switch v := o.get("ieee80211w"); v {
	case "", "1":
	case "2":
		nw.RequireMFP = true
	case "0":
		i.logf("ieee80211w=0: taken as 1 (optional): the supplicant uses management frame protection whenever the AP and the driver can")
	default:
		return nw, fmt.Errorf("ieee80211w %q: want 0, 1 or 2", v)
	}
	// Refused, not ignored: the profile says that no other AP will do.
	if v := o.get("bssid"); v != "" {
		return nw, fmt.Errorf("bssid %s: a network bound to one AP is not supported (remove the BSSID from the profile: the supplicant chooses the AP itself)", v)
	}
	if v := o.get("freq_list"); v != "" {
		i.logf("ignoring freq_list=%s: the supplicant chooses the AP itself", v)
	}
	return nw, nil
}
