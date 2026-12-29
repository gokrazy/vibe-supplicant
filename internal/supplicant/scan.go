package supplicant

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// min6GHz is where the 6 GHz band starts, in MHz: 5 GHz ends below.
const min6GHz = 5925

// scanTimeout is arbitrary: a scan of all channels takes a few seconds.
const scanTimeout = 15 * time.Second

// scan has the kernel scan the channels freqs (nil: all),
// with a probe request for each of ssids (see network.probeSSID),
// from a random address if randomAddr (see triggerScan),
// and waits until it is done; scanResults then has the results.
// It returns up to which age a result can be from this scan.
func (nl *nl80211) scan(ctx context.Context, ssids [][]byte, freqs []uint32, randomAddr bool, events <-chan event) (maxAge time.Duration, _ error) {
	start := time.Now()
	busy, err := nl.triggerScan(ssids, freqs, randomAddr)
	if err != nil {
		return 0, fmt.Errorf("starting scan: %w", err)
	}
	defer nl.scanEnded()
	wait := newScanWait(start, busy)
	timeout := time.After(scanTimeout)
	for {
		select {
		case ev := <-events:
			switch {
			case ev.err != nil:
				return 0, fmt.Errorf("waiting for scan results: %w", ev.err)
			case !wait.over(ev.cmd):
			case ev.cmd == unix.NL80211_CMD_SCAN_ABORTED:
				return 0, errors.New("scan aborted")
			default:
				return scanAge(wait.start), nil
			}
		case <-timeout:
			// While it runs, the next attempt's scan would wait for it again.
			if err := nl.abortScan(); err != nil {
				return 0, fmt.Errorf("scan did not complete in time, and aborting it failed: %w", err)
			}
			return 0, errors.New("scan did not complete in time")
		case <-ctx.Done():
			// Ours would run on, and the next scan would wait for it.
			// Another program's (busy) is not ours to end.
			// If aborting fails, the scan still ends by itself.
			if !busy {
				nl.abortScan()
			}
			return 0, ctx.Err()
		}
	}
}

// scanFor scans once for every batch of SSIDs to probe for (see scanBatches).
// The kernel's results accumulate,
// and what the first scan found is, by the end, as old as that scan.
func (nl *nl80211) scanFor(ctx context.Context, batches [][][]byte, freqs []uint32, randomAddr bool, events <-chan event) (maxAge time.Duration, _ error) {
	var firstEnd time.Time
	for i, ssids := range batches {
		age, err := nl.scan(ctx, ssids, freqs, randomAddr, events)
		if err != nil {
			return 0, err
		}
		if i == 0 {
			maxAge, firstEnd = age, time.Now()
		}
	}
	return maxAge + time.Since(firstEnd), nil
}

// scanBatches splits the SSIDs to probe for into those of successive scans:
// a driver probes for at most max SSIDs in one scan
// (NL80211_ATTR_MAX_NUM_SCAN_SSIDS: 4 with mac80211's software scan),
// and the kernel refuses a scan for more (nl80211_trigger_scan, EINVAL).
// With max 0, the driver only listens: one scan without probes,
// which finds no hidden network.
func scanBatches(ssids [][]byte, max int) [][][]byte {
	if max == 0 {
		return [][][]byte{nil}
	}
	return slices.Collect(slices.Chunk(ssids, max))
}

// triggerScan starts a scan of the channels freqs (nil: all),
// and joins the scan group for the events of its progress, until scanEnded.
//
// randomAddr: the probe requests come from a random address,
// new for every scan (get_random_mask_addr in mac80211 and the drivers),
// so that whoever listens cannot follow the device from scan to scan.
// Pass it only if the driver can (wiphyInfo.canRandomizeScanAddr).
// The kernel refuses it while the interface is connected
// (nl80211_check_scan_flags, EOPNOTSUPP),
// and we then scan with the interface's own address,
// which the AP we are connected to knows anyway.
// Whoever sends the scan cannot always know (see Scanner):
// we can disconnect at any moment.
//
// busy: another program is scanning already,
// and the kernel runs one scan at a time (EBUSY).
// Its results will do, and its events are the ones to wait for:
// if it did not probe for our hidden network, we find none, and try again.
func (nl *nl80211) triggerScan(ssids [][]byte, freqs []uint32, randomAddr bool) (busy bool, _ error) {
	if err := nl.joinGroup("scan"); err != nil {
		return false, err
	}
	trigger := func(randomAddr bool) error {
		return nl.command(unix.NL80211_CMD_TRIGGER_SCAN, func(ae *netlink.AttributeEncoder) { encodeScan(ae, ssids, freqs, randomAddr) })
	}
	err := trigger(randomAddr)
	if randomAddr && errors.Is(err, unix.EOPNOTSUPP) {
		err = trigger(false)
	}
	switch {
	case errors.Is(err, unix.EBUSY):
		return true, nil
	case err != nil:
		nl.leaveGroup("scan")
		return false, err
	}
	return false, nil
}

// scanWait tells from the kernel's scan events
// when the scan that we wait for is over.
type scanWait struct {
	// start is when the scan started, at the earliest:
	// its results are no older (see scanAge).
	start time.Time
	// announced: the kernel said that the scan started.
	announced bool
}

// newScanWait is for the scan that triggerScan started at now,
// or found running (busy).
// Another program's scan started before ours would have,
// but less than scanTimeout before: no scan takes that long.
func newScanWait(now time.Time, busy bool) scanWait {
	if busy {
		return scanWait{start: now.Add(-scanTimeout), announced: true}
	}
	return scanWait{start: now}
}

// over reports whether the event cmd ends the scan,
// with results (NL80211_CMD_NEW_SCAN_RESULTS) or without (NL80211_CMD_SCAN_ABORTED).
//
// The kernel announces our scan before triggerScan returns
// (NL80211_CMD_TRIGGER_SCAN, see nl80211_trigger_scan).
// What ended before that is another program's scan,
// which ended between our joining the scan group and our scan's start:
// ours is still running, and its results are not in yet.
func (w *scanWait) over(cmd uint8) bool {
	switch {
	case cmd == unix.NL80211_CMD_TRIGGER_SCAN:
		w.announced = true
	case !w.announced:
	case cmd == unix.NL80211_CMD_NEW_SCAN_RESULTS, cmd == unix.NL80211_CMD_SCAN_ABORTED:
		return true
	}
	return false
}

// In the lists, the attribute type is the position, from 1.
// Without NL80211_ATTR_MAC and NL80211_ATTR_MAC_MASK,
// a random address is random but for the bits
// that make it a locally administered unicast address
// (nl80211_parse_random_mac).
//
// APs on 2.4 and 5 GHz name the APs next to them on 6 GHz
// (Reduced Neighbor Report element).
// With NL80211_SCAN_FLAG_COLOCATED_6GHZ,
// the kernel scans 6 GHz last, and has the driver probe for those,
// besides scanning the preferred scanning channels, every fourth one
// (cfg80211_scan_6ghz).
// Without it, iwlwifi misses most APs on 6 GHz.
// A scan of 6 GHz alone hears no such report,
// and finds more without the flag.
func encodeScan(ae *netlink.AttributeEncoder, ssids [][]byte, freqs []uint32, randomAddr bool) {
	ae.Nested(unix.NL80211_ATTR_SCAN_SSIDS, func(ae *netlink.AttributeEncoder) error {
		for i, ssid := range ssids {
			ae.Bytes(uint16(i+1), ssid)
		}
		return nil
	})
	var flags uint32
	if randomAddr {
		flags |= unix.NL80211_SCAN_FLAG_RANDOM_ADDR
	}
	if len(freqs) == 0 || slices.ContainsFunc(freqs, func(f uint32) bool { return f < min6GHz }) {
		flags |= unix.NL80211_SCAN_FLAG_COLOCATED_6GHZ
	}
	if flags != 0 {
		ae.Uint32(unix.NL80211_ATTR_SCAN_FLAGS, flags)
	}
	if len(freqs) == 0 {
		return
	}
	ae.Nested(unix.NL80211_ATTR_SCAN_FREQUENCIES, func(ae *netlink.AttributeEncoder) error {
		for i, f := range freqs {
			ae.Uint32(uint16(i+1), f)
		}
		return nil
	})
}

// The scans of all interfaces would otherwise
// keep waking us up for the rest of the connection.
func (nl *nl80211) scanEnded() { nl.leaveGroup("scan") }

func (nl *nl80211) abortScan() error { return nl.command(unix.NL80211_CMD_ABORT_SCAN, nil) }

// scanAge returns up to which age a result can be from a scan
// that started at start and has just ended.
// The kernel counts the age in jiffies, which can round up.
func scanAge(start time.Time) time.Duration { return time.Since(start) + time.Second }

// bss is a scan result: an AP ("basic service set").
type bss struct {
	bssid   net.HardwareAddr
	freqMHz uint32
	// capability is the Capability Information field.
	capability uint16
	signal     int32 // mBm (dBm × 100); math.MinInt32: unknown
	seenAgo    time.Duration
	ies        []byte   // all elements, as received
	ssid       []byte   // raw bytes: SSIDs need not be UTF-8
	rsnes      [][]byte // RSN elements (normally one), as the AP sent them
	rsnxe      []byte   // RSN extension element (nil: none)
	// The RSN override elements (see override.go).
	overrides overrides
	mld       *mld   // the AP MLD that the AP is part of (nil: none, see mlo.go)
	siblings  uint16 // the link IDs of its other links, as the AP says (see siblingLinks)
}

// scanResults returns the kernel's scan results for our interface,
// skipping entries it cannot parse.
func (nl *nl80211) scanResults() ([]*bss, error) {
	msgs, err := nl.dump(unix.NL80211_CMD_GET_SCAN, nil)
	if err != nil {
		return nil, err
	}
	var result []*bss
	for _, m := range msgs {
		a, err := parseAttrs(m.Data)
		if err != nil {
			return nil, err
		}
		if b, err := parseBSS(a[unix.NL80211_ATTR_BSS]); err == nil {
			result = append(result, b)
		}
	}
	return result, nil
}

// parseBSS parses the attributes of one scan result (NL80211_BSS_*).
func parseBSS(nested []byte) (*bss, error) {
	a, err := parseAttrs(nested)
	if err != nil {
		return nil, err
	}
	b := &bss{bssid: net.HardwareAddr(a[unix.NL80211_BSS_BSSID]), signal: math.MinInt32}
	if len(b.bssid) != 6 {
		return nil, fmt.Errorf("scan result with BSSID %x", []byte(b.bssid))
	}
	b.freqMHz, _ = a.uint32(unix.NL80211_BSS_FREQUENCY)
	b.capability, _ = a.uint16(unix.NL80211_BSS_CAPABILITY)
	if signal, ok := a.uint32(unix.NL80211_BSS_SIGNAL_MBM); ok {
		b.signal = int32(signal)
	}
	ms, _ := a.uint32(unix.NL80211_BSS_SEEN_MS_AGO)
	b.seenAgo = time.Duration(ms) * time.Millisecond
	// From the probe response if there was one, from the beacon otherwise.
	b.ies = a[unix.NL80211_BSS_INFORMATION_ELEMENTS]
	for e := range elements(b.ies) {
		switch {
		case e.id == elemSSID && b.ssid != nil:
			return nil, fmt.Errorf("scan result for %v with more than one SSID", b.bssid)
		case e.id == elemSSID:
			b.ssid = e.body
		case e.id == elemDSSS && len(e.body) == 1 && e.body[0] <= 14 && b.freqMHz >= 5000:
			// The driver received the frame on 2.4 GHz
			// while the scan was moving to or from this channel:
			// rtw88 does, when it scans while connected on 2.4 GHz.
			// There is no AP here. APs on 5 GHz leave out the element,
			// or give their own channel, from 32.
			return nil, fmt.Errorf("scan result for %v on %d MHz from an AP on channel %d", b.bssid, b.freqMHz, e.body[0])
		case e.id == elemRSN:
			b.rsnes = append(b.rsnes, e.raw)
		case e.id == elemRSNX && b.rsnxe != nil:
			return nil, fmt.Errorf("scan result for %v with more than one RSN extension element", b.bssid)
		case e.id == elemRSNX:
			b.rsnxe = e.raw
		case e.id == elemExtension && b.mld == nil:
			b.mld = parseMLD(e)
		case e.id == elemReducedNeighborReport:
			b.siblings |= siblingLinks(e)
		case e.id == elemVendor:
			if err := b.overrides.add(e); err != nil {
				return nil, fmt.Errorf("scan result for %v with %w", b.bssid, err)
			}
		}
	}
	return b, nil
}

func (b *bss) signalString() string {
	if b.signal == math.MinInt32 {
		return "unknown"
	}
	return fmt.Sprintf("%.0f dBm", float64(b.signal)/100)
}

// negotiateWith negotiates with b.
// Where b has RSN override elements and we can use them,
// we take the first of its offers with which we can join,
// and tell the AP which one.
func negotiateWith(b *bss, can capabilities) (*negotiation, error) {
	encrypts := len(b.rsnes) > 0 || b.capability&capabilityPrivacy != 0
	switch {
	case can.open && encrypts:
		// Not one that offers encryption,
		// which a configuration without credentials could not join,
		// nor one with WEP (Privacy, but no RSN element).
		return nil, errors.New("not an open network: it requires encryption")
	case can.open:
		return &negotiation{akm: akmOpen}, nil
	case !encrypts:
		// Somebody's AP with our network's name:
		// everything we send would be readable.
		return nil, errors.New("an open network, without encryption (configure it as open to join it)")
	case len(b.rsnes) != 1:
		// None: WEP or WPA1.
		// Several: which one would the AP compare ours to?
		return nil, fmt.Errorf("%d RSN elements, want 1", len(b.rsnes))
	}
	vs := b.variants()
	overriding := can.rsnOverriding && len(vs) > 1
	if !overriding {
		vs = vs[len(vs)-1:]
	}
	var firstErr error
	for _, v := range vs {
		ri, err := parseRSNE(v.rsne)
		var n *negotiation
		if err == nil {
			n, err = negotiate(ri, v.rsnxe, can)
		}
		if err != nil {
			// The RSN element's error is the one every station would see.
			if firstErr == nil || v.selection == rsnSelectionRSNE {
				firstErr = err
			}
			continue
		}
		if overriding {
			n.overriding, n.selection = true, v.selection
			n.own = append(n.own, rsnSelectionElement(v.selection)...)
		}
		return n, nil
	}
	return nil, firstErr
}

// candidate is an AP we could join, and what we would use with it.
type candidate struct {
	*bss
	nw      *network
	n       *negotiation
	avoided bool // failed recently
	// fast: on 5 or 6 GHz, with a signal from which we would not roam away
	// (see chooseAP).
	fast bool
	// others: the scan found other APs of the network
	// that did not fail recently (see result.tryOthers).
	others bool
	// freqs are the channels on which the scan found the network's APs.
	freqs []uint32
	// links are the links on which to join the AP's AP MLD,
	// the AP's own first (nil: join only the AP, without MLO).
	links []*bss
}

// chooseAP chooses among the scan results for ssid that we can join,
// skipping results older than maxAge (not from our scan).
// It prefers, in this order:
//
//  1. SAE.
//     Otherwise, anyone could set up an AP with our SSID, only PSK
//     and a stronger signal, and get our message 2/4,
//     against which passphrases can be tried at leisure,
//     although the network uses SAE:
//     a downgrade attack on WPA3 transition mode.
//     Not while SAE keeps failing (see conn.saeFailures):
//     whoever can make SAE fail gets us to use PSK.
//  2. APs that did not fail recently (see conn.avoids).
//     A failure need not be the AP's fault:
//     nothing protects the frames before the association,
//     which is why this does not outrank 1.
//  3. 5 or 6 GHz with a signal from which we would not roam away
//     (see roam.go) over 2.4 GHz:
//     at a few meters from an AP, 2.4 GHz has the stronger signal,
//     but less bandwidth, and more neighbours on its channels.
//     Not 5 or 6 GHz with any signal:
//     we would join an AP there only to look for a better one right away,
//     and go back and forth between the bands.
//     APs that steer clients to the other band refuse us on 2.4 GHz
//     (status 37, request declined).
//  4. The strongest signal.
//  5. The method we prefer (see akms).
//     PSK-SHA256 and PSK expose the passphrase alike,
//     which is why this does not outrank 2 to 4.
func (c *conn) chooseAP(nw *network, bsses []*bss, maxAge time.Duration, can capabilities) (*candidate, error) {
	var best *candidate
	var cands []*candidate
	usable := 0        // that did not fail recently
	var freqs []uint32 // of the network's APs
	now := time.Now()
	of := ""
	if len(c.nets) > 1 {
		of = fmt.Sprintf(" (SSID %q)", nw.ssid)
	}
	// cfg80211 keeps an entry per BSSID, channel and SSID:
	// an AP that moved to another channel has one on each,
	// and only the one seen last is where it is.
	latest := make(map[string]int) // index in bsses, by BSSID
	for i, b := range bsses {
		if !bytes.Equal(b.ssid, nw.ssid) {
			continue
		}
		if l, ok := latest[string(b.bssid)]; !ok || b.seenAgo < bsses[l].seenAgo {
			latest[string(b.bssid)] = i
		}
	}
	for i, b := range bsses {
		if b.seenAgo > maxAge || !bytes.Equal(b.ssid, nw.ssid) || latest[string(b.bssid)] != i {
			continue
		}
		n, err := negotiateWith(b, can)
		if err != nil {
			c.logf("  %v: %v, skipping", b.bssid, err)
			continue
		}
		// The signal (mBm) above which the kernel no longer reports it as weak,
		// once roaming has seen it fall below the threshold (see roam.go).
		notWeak := int32(c.cfg.roamThresholdOn(b.freqMHz)+roamHysteresis) * 100
		cand := &candidate{
			bss: b, nw: nw, n: n,
			avoided: now.Before(c.avoids[string(b.bssid)]),
			fast:    b.freqMHz >= 5000 && b.signal != math.MinInt32 && b.signal >= notWeak,
		}
		failed := ""
		if cand.avoided {
			failed = " (failed recently)"
		}
		c.logf("  %v%s: %d MHz, signal %s%s", b.bssid, of, b.freqMHz, b.signalString(), failed)
		cands = append(cands, cand)
		if best == nil || cand.better(best, can.pskFirst) {
			best = cand
		}
		if !cand.avoided {
			usable++
		}
		if !slices.Contains(freqs, b.freqMHz) {
			freqs = append(freqs, b.freqMHz)
		}
	}
	if best == nil {
		return nil, withCause(causeNoAP, fmt.Errorf("no suitable AP found for SSID %q", nw.ssid))
	}
	if !best.avoided {
		usable--
	}
	best.others, best.freqs = usable > 0, freqs
	// If joining the AP MLD failed recently, we join one of its APs alone.
	// Only with SAE: the kernel's one-step NL80211_CMD_CONNECT,
	// which we use for everything else, does no MLO.
	if can.mlo && best.n.akm.sae && best.mld != nil && !now.Before(c.avoids[string(best.mld.addr)]) {
		best.links = linksWith(best, cands)
	}
	return best, nil
}

func (a *candidate) better(b *candidate, pskFirst bool) bool {
	if a.n.akm.sae != b.n.akm.sae && !pskFirst {
		return a.n.akm.sae
	}
	if a.avoided != b.avoided {
		return !a.avoided
	}
	if a.fast != b.fast {
		return a.fast
	}
	if a.signal != b.signal {
		return a.signal > b.signal
	}
	rank := func(c *candidate) int { return slices.Index(slices.Concat(akms, akmsEAP), c.n.akm) }
	return rank(a) < rank(b)
}
