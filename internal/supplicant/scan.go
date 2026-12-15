package supplicant

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// scanTimeout is arbitrary: a scan of all channels takes a few seconds.
const scanTimeout = 15 * time.Second

// scan has the kernel scan all channels, with a probe request for ssid,
// and waits until it is done; scanResults then has the results.
// It returns up to which age a result can be from this scan.
//
// The empty SSID is the wildcard: every AP answers,
// but hidden networks answer without their SSID.
// Probing for a network's SSID finds it even if it is hidden,
// but tells everyone in range which network we look for, wherever we are.
func (nl *nl80211) scan(ctx context.Context, ssid []byte, events <-chan event) (maxAge time.Duration, _ error) {
	start := time.Now()
	if err := nl.triggerScan(ssid); err != nil {
		return 0, fmt.Errorf("starting scan: %w", err)
	}
	defer nl.scanEnded()
	timeout := time.After(scanTimeout)
	for {
		select {
		case ev := <-events:
			switch {
			case ev.err != nil:
				return 0, fmt.Errorf("waiting for scan results: %w", ev.err)
			case ev.cmd == unix.NL80211_CMD_NEW_SCAN_RESULTS:
				return scanAge(start), nil
			case ev.cmd == unix.NL80211_CMD_SCAN_ABORTED:
				return 0, errors.New("scan aborted")
			}
		case <-timeout:
			return 0, errors.New("scan did not complete in time")
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

// triggerScan starts a scan of all channels,
// and joins the scan group for the events of its progress, until scanEnded.
func (nl *nl80211) triggerScan(ssid []byte) error {
	if err := nl.joinGroup("scan"); err != nil {
		return err
	}
	err := nl.command(unix.NL80211_CMD_TRIGGER_SCAN, func(ae *netlink.AttributeEncoder) {
		ae.Nested(unix.NL80211_ATTR_SCAN_SSIDS, func(ae *netlink.AttributeEncoder) error {
			ae.Bytes(1, ssid) // a list: the type is the position
			return nil
		})
	})
	if err != nil {
		nl.leaveGroup("scan")
	}
	return err
}

// The scans of all interfaces would otherwise
// keep waking us up for the rest of the connection.
func (nl *nl80211) scanEnded() { nl.leaveGroup("scan") }

// scanAge returns up to which age a result can be from a scan
// that started at start and has just ended.
// The kernel counts the age in jiffies, which can round up.
func scanAge(start time.Time) time.Duration { return time.Since(start) + time.Second }

// bss is a scan result: an AP ("basic service set").
type bss struct {
	bssid   net.HardwareAddr
	freqMHz uint32
	signal  int32 // mBm (dBm × 100); math.MinInt32: unknown
	seenAgo time.Duration
	ssid    []byte   // raw bytes: SSIDs need not be UTF-8
	rsnes   [][]byte // RSN elements (normally one), as the AP sent them
	rsnxe   []byte   // RSN extension element (nil: none)
	// The RSN override elements (see override.go).
	overrides overrides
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
	if signal, ok := a.uint32(unix.NL80211_BSS_SIGNAL_MBM); ok {
		b.signal = int32(signal)
	}
	ms, _ := a.uint32(unix.NL80211_BSS_SEEN_MS_AGO)
	b.seenAgo = time.Duration(ms) * time.Millisecond
	// From the probe response if there was one, from the beacon otherwise.
	for e := range elements(a[unix.NL80211_BSS_INFORMATION_ELEMENTS]) {
		switch {
		case e.id == elemSSID && b.ssid != nil:
			return nil, fmt.Errorf("scan result for %v with more than one SSID", b.bssid)
		case e.id == elemSSID:
			b.ssid = e.body
		case e.id == elemRSN:
			b.rsnes = append(b.rsnes, e.raw)
		case e.id == elemRSNX && b.rsnxe != nil:
			return nil, fmt.Errorf("scan result for %v with more than one RSN extension element", b.bssid)
		case e.id == elemRSNX:
			b.rsnxe = e.raw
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
	if len(b.rsnes) != 1 {
		// None: an open network, or WEP or WPA1.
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
	n       *negotiation
	avoided bool // failed recently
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
//  3. The strongest signal.
func (c *conn) chooseAP(bsses []*bss, maxAge time.Duration, can capabilities) (*candidate, error) {
	var best *candidate
	now := time.Now()
	for _, b := range bsses {
		if b.seenAgo > maxAge || !bytes.Equal(b.ssid, c.ssid) {
			continue
		}
		n, err := negotiateWith(b, can)
		if err != nil {
			c.logf("  %v: %v, skipping", b.bssid, err)
			continue
		}
		cand := &candidate{bss: b, n: n, avoided: now.Before(c.avoids[string(b.bssid)])}
		failed := ""
		if cand.avoided {
			failed = " (failed recently)"
		}
		c.logf("  %v: %d MHz, signal %s%s", b.bssid, b.freqMHz, b.signalString(), failed)
		if best == nil || cand.better(best, can.pskFirst) {
			best = cand
		}
	}
	if best == nil {
		return nil, withCause(causeNoAP, fmt.Errorf("no suitable AP found for SSID %q", c.ssid))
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
	return a.signal > b.signal
}
