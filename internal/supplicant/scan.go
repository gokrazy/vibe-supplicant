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
	if err := nl.joinGroup("scan"); err != nil {
		return 0, err
	}
	// The scans of all interfaces would otherwise
	// keep waking us up for the rest of the connection.
	defer nl.leaveGroup("scan")
	start := time.Now()
	err := nl.command(unix.NL80211_CMD_TRIGGER_SCAN, func(ae *netlink.AttributeEncoder) {
		ae.Nested(unix.NL80211_ATTR_SCAN_SSIDS, func(ae *netlink.AttributeEncoder) error {
			ae.Bytes(1, ssid) // a list: the type is the position
			return nil
		})
	})
	if err != nil {
		return 0, fmt.Errorf("starting scan: %w", err)
	}
	timeout := time.After(scanTimeout)
	for {
		select {
		case ev := <-events:
			switch {
			case ev.err != nil:
				return 0, fmt.Errorf("waiting for scan results: %w", ev.err)
			case ev.cmd == unix.NL80211_CMD_NEW_SCAN_RESULTS:
				// The kernel counts the age in jiffies, which can round up.
				return time.Since(start) + time.Second, nil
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

// bss is a scan result: an AP ("basic service set").
type bss struct {
	bssid   net.HardwareAddr
	freqMHz uint32
	signal  int32 // mBm (dBm × 100); math.MinInt32: unknown
	seenAgo time.Duration
	ssid    []byte   // raw bytes: SSIDs need not be UTF-8
	rsnes   [][]byte // RSN elements (normally one), as the AP sent them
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

// usable checks that we can join b.
func (b *bss) usable() error {
	if len(b.rsnes) != 1 {
		// None: an open network, or WEP or WPA1.
		// Several: which one would the AP compare ours to?
		return fmt.Errorf("%d RSN elements, want 1", len(b.rsnes))
	}
	ri, err := parseRSNE(b.rsnes[0])
	if err != nil {
		return err
	}
	return negotiate(ri)
}

// chooseAP chooses among the scan results for ssid that we can join,
// skipping results older than maxAge (not from our scan).
// It prefers APs that did not fail recently (see conn.avoids),
// then the strongest signal.
func (c *conn) chooseAP(bsses []*bss, maxAge time.Duration) (*bss, error) {
	var best *bss
	now := time.Now()
	avoided := func(b *bss) bool { return now.Before(c.avoids[string(b.bssid)]) }
	for _, b := range bsses {
		if b.seenAgo > maxAge || !bytes.Equal(b.ssid, c.ssid) {
			continue
		}
		if err := b.usable(); err != nil {
			c.logf("  %v: %v, skipping", b.bssid, err)
			continue
		}
		failed := ""
		if avoided(b) {
			failed = " (failed recently)"
		}
		c.logf("  %v: %d MHz, signal %s%s", b.bssid, b.freqMHz, b.signalString(), failed)
		switch {
		case best == nil, avoided(best) && !avoided(b):
			best = b
		case avoided(b) != avoided(best):
		case b.signal > best.signal:
			best = b
		}
	}
	if best == nil {
		return nil, withCause(causeNoAP, fmt.Errorf("no suitable AP found for SSID %q", c.ssid))
	}
	return best, nil
}
