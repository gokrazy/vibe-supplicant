package wpasdbus

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/prop"
	"github.com/gokrazy/vibe-supplicant/internal/supplicant"
)

// maxScanSSIDs is how many SSIDs NetworkManager may ask us to probe for
// in one Scan: those of its profiles for hidden networks.
// The supplicant spreads them over as many scans as the driver needs.
const maxScanSSIDs = 4

func (i *iface) scan(args map[string]dbus.Variant) *dbus.Error {
	var ssids [][]byte
	if v, ok := args["SSIDs"]; ok {
		if ssids, ok = v.Value().([][]byte); !ok {
			return dbusErr(errInvalidArgs, "SSIDs: want aay")
		}
	}
	if t, _ := args["Type"].Value().(string); t != "" && t != "active" && t != "passive" {
		return dbusErr(errInvalidArgs, "Type: want active or passive")
	}
	var freqs []uint32
	// a(uu): the channels' center frequencies and widths.
	chans, _ := args["Channels"].Value().([][]any)
	for _, c := range chans {
		if len(c) != 2 {
			continue
		}
		if f, ok := c[0].(uint32); ok {
			freqs = append(freqs, f)
		}
	}
	ssids = probeSSIDs(ssids)
	i.mu.Lock()
	running := i.scanning
	i.scanning = true
	first := !i.scanned
	i.scanned = true
	i.mu.Unlock()
	if running {
		return nil
	}
	i.set("Scanning", true)
	i.wg.Go(func() {
		ctx, cancel := context.WithTimeout(i.ctx, time.Minute)
		defer cancel()
		err := i.scanKnownFirst(ctx, ssids, freqs, first)
		if err != nil {
			i.logf("scanning: %v", err)
		}
		i.refresh()
		i.mu.Lock()
		i.scanning = false
		i.mu.Unlock()
		i.set("Scanning", false)
		i.s.conn.Emit(i.path, ifaceIface+".ScanDone", err == nil)
	})
	return nil
}

// scanKnownFirst scans the channels freqs (nil: all).
//
// The first Scan after the interface was added (first),
// which NetworkManager asks for right after, also after a suspend,
// first scans only the channels of the networks that we connected to
// (supplicant.KnownChannels), which takes a fraction of a second
// instead of the few seconds of a scan of all channels.
// If that finds one of those networks, the Scan ends there,
// and NetworkManager, which waits for it, connects seconds sooner.
// Otherwise, it scans all channels.
//
// The price: until the next Scan, which scans all channels,
// NetworkManager lists only the networks on those channels.
// It asks for one when somebody wants to see the list.
func (i *iface) scanKnownFirst(ctx context.Context, ssids [][]byte, freqs []uint32, first bool) error {
	scan := func(freqs []uint32) error {
		_, err := i.scanner.Scan(ctx, ssids, freqs)
		return err
	}
	if !first || freqs != nil {
		return scan(freqs)
	}
	known, knownFreqs, err := supplicant.KnownChannels(i.stateFile())
	if err != nil {
		i.logf("reading the channels of known networks: %v", err)
	}
	if len(knownFreqs) == 0 {
		return scan(nil)
	}
	i.logf("scanning %s MHz first, the channels of the networks we connected to", strings.Trim(fmt.Sprint(knownFreqs), "[]"))
	maxAge, err := i.scanner.Scan(ctx, ssids, knownFreqs)
	if ctx.Err() != nil {
		return err
	}
	if err == nil {
		var results []supplicant.ScanResult
		results, err = i.scanner.Results()
		if err == nil {
			if ssid := findKnown(results, known, maxAge); ssid != nil {
				i.logf("found %q there", ssid)
				return nil
			}
		}
	}
	if err != nil {
		i.logf("scanning the channels of known networks: %v; scanning all channels", err)
	} else {
		i.logf("none of the networks we connected to there; scanning all channels")
	}
	return scan(nil)
}

// findKnown returns the first of the SSIDs known
// that results has an AP of, seen no longer than maxAge ago
// (nil: none).
func findKnown(results []supplicant.ScanResult, known [][]byte, maxAge time.Duration) []byte {
	for _, ssid := range known {
		if slices.ContainsFunc(results, func(r supplicant.ScanResult) bool {
			return r.SeenAgo <= maxAge && bytes.Equal(r.SSID, ssid)
		}) {
			return ssid
		}
	}
	return nil
}

// probeSSIDs returns the SSIDs that a Scan probes for, with the wildcard:
// a client that names hidden networks expects all others too.
// NetworkManager puts the wildcard first itself;
// a second one would only make a fifth SSID, for another scan.
func probeSSIDs(ssids [][]byte) [][]byte {
	if len(ssids) == 0 {
		return nil
	}
	ssids = ssids[:min(len(ssids), maxScanSSIDs)]
	if slices.ContainsFunc(ssids, func(s []byte) bool { return len(s) == 0 }) {
		return ssids
	}
	return append([][]byte{{}}, ssids...)
}

func (i *iface) flushBSS(age uint32) *dbus.Error {
	i.refresh()
	return nil
}

// refreshLoop picks up the results of scans that we did not start:
// the supplicant's own, when it connects and roams.
func (i *iface) refreshLoop() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-i.ctx.Done():
			return
		case <-t.C:
			i.refresh()
		}
	}
}

// bss is a scan result on D-Bus (fi.w1.wpa_supplicant1.BSS).
type bss struct {
	path  dbus.ObjectPath
	props *prop.Properties
	r     supplicant.ScanResult
	seen  time.Time // when the AP was last seen, as of r
}

// refresh makes the BSS objects those of the kernel's scan results.
func (i *iface) refresh() {
	results, err := i.scanner.Results()
	if err != nil {
		i.logf("reading scan results: %v", err)
		return
	}
	i.apply(results, i.expire())
}

// hiddenSSID reports whether ssid is that of an AP that hides it:
// empty, or as many zeros as it has characters.
func hiddenSSID(ssid []byte) bool {
	return !slices.ContainsFunc(ssid, func(b byte) bool { return b != 0 })
}

// apply makes the BSS objects those of results.
func (i *iface) apply(results []supplicant.ScanResult, expire time.Duration) {
	// cfg80211 keeps an entry per BSSID, channel and SSID:
	// an AP that hides its SSID has one from its beacons, without it,
	// and one from its probe responses, with it.
	// The BSS object is the AP's: with its SSID, else as last seen.
	best := make(map[string]int) // index in results, by BSSID
	for n, r := range results {
		if r.SeenAgo > expire || r.IBSS() {
			continue
		}
		key := r.BSSID.String()
		if o, ok := best[key]; ok {
			b := results[o]
			if hidden, bHidden := hiddenSSID(r.SSID), hiddenSSID(b.SSID); hidden != bHidden && hidden || hidden == bHidden && r.SeenAgo >= b.SeenAgo {
				continue
			}
		}
		best[key] = n
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.ctx.Err() != nil {
		// close has removed the BSS objects: these would stay.
		return
	}
	seen := make(map[string]bool)
	changed := false
	for n, r := range results {
		key := r.BSSID.String()
		if o, ok := best[key]; !ok || o != n {
			continue
		}
		seen[key] = true
		if b, ok := i.bsses[key]; ok {
			i.update(b, r)
			continue
		}
		b, err := i.addBSS(r)
		if err != nil {
			i.logf("exporting BSS %s: %v", key, err)
			continue
		}
		i.bsses[key] = b
		changed = true
		i.s.conn.Emit(i.path, ifaceIface+".BSSAdded", b.path, getAll(b.props, bssIface))
	}
	for key, b := range i.bsses {
		if seen[key] || i.keeps(b) {
			continue
		}
		delete(i.bsses, key)
		i.s.export(nil, b.path, propsIface)
		changed = true
		i.s.conn.Emit(i.path, ifaceIface+".BSSRemoved", b.path)
	}
	if !changed {
		return
	}
	paths := []dbus.ObjectPath{}
	for _, b := range i.bsses {
		paths = append(paths, b.path)
	}
	slices.Sort(paths)
	i.set("BSSs", paths)
}

// addBSS exports a BSS object for r. i.mu is held.
func (i *iface) addBSS(r supplicant.ScanResult) (*bss, error) {
	b := &bss{path: dbus.ObjectPath(fmt.Sprintf("%s/BSSs/%d", i.path, i.nextBSS)), r: r, seen: time.Now().Add(-r.SeenAgo)}
	i.nextBSS++
	var err error
	if b.props, err = i.s.exportProps(b.path, prop.Map{bssIface: bssProps(r)}); err != nil {
		return nil, err
	}
	if err := i.s.export(ageProps{b.props, i, b}, b.path, propsIface); err != nil {
		i.s.export(nil, b.path, propsIface)
		return nil, err
	}
	return b, nil
}

// ageProps are the properties of a BSS, with Age counted when asked:
// we announce a new Age only when the AP was seen again (see update).
type ageProps struct {
	*prop.Properties
	i *iface
	b *bss
}

func (p ageProps) age() dbus.Variant {
	p.i.mu.Lock()
	defer p.i.mu.Unlock()
	return dbus.MakeVariant(uint32(time.Since(p.b.seen) / time.Second))
}

func (p ageProps) Get(iface, name string) (dbus.Variant, *dbus.Error) {
	if iface == bssIface && name == "Age" {
		return p.age(), nil
	}
	return p.Properties.Get(iface, name)
}

func (p ageProps) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	all, err := p.Properties.GetAll(iface)
	if err == nil && iface == bssIface {
		all["Age"] = p.age()
	}
	return all, err
}

// update brings b up to date with r. i.mu is held.
func (i *iface) update(b *bss, r supplicant.ScanResult) {
	old := b.r
	b.r = r
	if r.Signal != old.Signal {
		i.s.set(b.props, bssIface, "Signal", int16(r.Signal))
	}
	// NetworkManager counts the age on from what we say:
	// it needs to hear of it only when the AP was seen again,
	// not every 10 s for every AP (see refreshLoop).
	// (By more than the rounding of the kernel's age, in jiffies.)
	if seen := time.Now().Add(-r.SeenAgo); seen.Sub(b.seen) > time.Second {
		b.seen = seen
		i.s.set(b.props, bssIface, "Age", uint32(r.SeenAgo/time.Second))
	}
	if string(r.IEs) == string(old.IEs) {
		return
	}
	p := bssProps(r)
	for _, name := range []string{"IEs", "RSN", "Rates", "Privacy", "SSID", "Frequency"} {
		i.s.set(b.props, bssIface, name, p[name].Value)
	}
}

func bssProps(r supplicant.ScanResult) map[string]*prop.Prop {
	ro := func(v any) *prop.Prop { return &prop.Prop{Value: v, Emit: prop.EmitTrue} }
	return map[string]*prop.Prop{
		"BSSID":     ro([]byte(r.BSSID)),
		"SSID":      ro(append([]byte{}, r.SSID...)),
		"WPA":       ro(map[string]dbus.Variant{}),
		"RSN":       ro(rsnDict(r.RSN)),
		"WPS":       ro(map[string]dbus.Variant{}),
		"IEs":       ro(append([]byte{}, r.IEs...)),
		"Privacy":   ro(r.Privacy()),
		"Mode":      ro("infrastructure"), // refresh leaves ad hoc networks out
		"Frequency": ro(uint16(r.FreqMHz)),
		"Rates":     ro(rates(r.IEs)),
		"Signal":    ro(int16(r.Signal)),
		"Age":       ro(uint32(r.SeenAgo / time.Second)),
	}
}

// rsnDict describes an RSN element like wpa_supplicant's RSN property of a BSS
// (wpas_dbus_get_bss_security_prop), from which NetworkManager takes
// what kind of network it is.
func rsnDict(rsn *supplicant.RSN) map[string]dbus.Variant {
	if rsn == nil {
		return map[string]dbus.Variant{}
	}
	names := func(suites []uint32, of map[uint32]string) []string {
		out := []string{}
		for _, s := range suites {
			if name, ok := of[s]; ok {
				out = append(out, name)
			}
		}
		return out
	}
	d := map[string]dbus.Variant{
		"KeyMgmt":  dbus.MakeVariant(names(rsn.AKMs, akmNames)),
		"Pairwise": dbus.MakeVariant(names(rsn.Pairwise, cipherNames)),
		"Group":    dbus.MakeVariant(cipherNames[rsn.Group]),
	}
	if rsn.GroupMgmt != 0 {
		d["MgmtGroup"] = dbus.MakeVariant(cipherNames[rsn.GroupMgmt])
	}
	return d
}

var akmNames = map[uint32]string{
	0x000fac01: "wpa-eap",
	0x000fac02: "wpa-psk",
	0x000fac03: "wpa-ft-eap",
	0x000fac04: "wpa-ft-psk",
	0x000fac05: "wpa-eap-sha256",
	0x000fac06: "wpa-psk-sha256",
	0x000fac08: "sae",
	0x000fac09: "ft-sae",
	0x000fac0b: "wpa-eap-suite-b",
	0x000fac0c: "wpa-eap-suite-b-192",
	0x000fac0d: "wpa-ft-eap-sha384",
	0x000fac0e: "wpa-fils-sha256",
	0x000fac0f: "wpa-fils-sha384",
	0x000fac12: "owe",
	0x000fac18: "sae-ext-key",
}

var cipherNames = map[uint32]string{
	0x000fac01: "wep40",
	0x000fac02: "tkip",
	0x000fac04: "ccmp",
	0x000fac05: "wep104",
	0x000fac06: "aes128cmac",
	0x000fac08: "gcmp",
	0x000fac09: "gcmp-256",
	0x000fac0a: "ccmp-256",
	0x000fac0b: "bip-gmac-128",
	0x000fac0c: "bip-gmac-256",
	0x000fac0d: "bip-cmac-256",
}

// rates returns the rates of the Supported Rates
// and Extended Supported Rates elements, in bits per second, highest first.
func rates(ies []byte) []uint32 {
	const supportedRates, extendedSupportedRates = 1, 50
	out := []uint32{}
	for len(ies) >= 2 {
		id, n := ies[0], int(ies[1])
		if len(ies) < 2+n {
			break
		}
		if id == supportedRates || id == extendedSupportedRates {
			for _, r := range ies[2 : 2+n] {
				// In units of 500 kbit/s; the top bit marks a basic rate.
				out = append(out, uint32(r&0x7f)*500000)
			}
		}
		ies = ies[2+n:]
	}
	slices.Sort(out)
	slices.Reverse(out)
	return out
}
