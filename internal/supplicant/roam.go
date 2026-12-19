package supplicant

import (
	"bytes"
	"cmp"
	"fmt"
	"math"
	"net"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Roaming: a laptop moves from one AP of a network to another
// (eduroam on a campus has thousands),
// and should move its connection along
// before the first AP's signal is gone, rather than after.
//
// The firmware of FullMAC drivers (brcmfmac) roams on its own
// (see NL80211_CMD_ROAM in session.next).
// With the others, it is up to us:
//
//  1. Once connected, we ask the kernel to tell us
//     when the AP's signal falls below roamThreshold
//     (NL80211_CMD_SET_CQM; mac80211 measures the AP's beacons).
//  2. While it is below, we scan all channels every roamScanInterval,
//     in the background: mac80211 tells the AP that we are dozing,
//     and comes back to its channel between channels.
//  3. If another AP of the network has a signal better by roamMinGain,
//     we end the connection and connect to that AP (break before make).
//     With an Enterprise network, we offer it the PMK
//     of our EAP authentication (see pmksa.go).
//
// Reassociation (instead of a new association)
// and fast transition (IEEE 802.11r) would save little next to the scan,
// and are not implemented.

// The threshold and the scan interval are those of NetworkManager's
// background scan for wpa_supplicant (bgscan "simple:30:-70:86400").
// The others are arbitrary.
const (
	roamThreshold = -70 // dBm
	// The kernel reports the signal as above the threshold again
	// from roamThreshold+roamHysteresis.
	roamHysteresis   = 4 // dB
	roamScanInterval = 30 * time.Second
	// Each scan that finds no other AP of the network doubles the interval,
	// up to roamMaxScanInterval: a device that does not move,
	// on a network of one AP, need not interrupt its connection every 30 s.
	roamMaxScanInterval = 5 * time.Minute
	// beaconLossSignal is what we assume for the AP's signal
	// once its beacons stopped arriving: about the noise floor.
	beaconLossSignal = -100 // dBm
)

// roamMinGain is how much better than the current AP's signal (dBm)
// another AP's needs to be for us to roam to it:
// the weaker the current one, the more any gain matters,
// like in wpa_supplicant (wpa_supplicant_need_to_roam_within_ess).
// Measurements vary by a few dB from one scan to the next:
// with a smaller gain, we would go back and forth
// between two APs of about the same signal.
func roamMinGain(current int) int {
	switch {
	case current < -85:
		return 1
	case current < -80:
		return 2
	case current < -75:
		return 3
	case current < -70:
		return 4
	}
	return 5
}

// roamDriver is what roaming needs from the kernel, besides events.
type roamDriver interface {
	setCQM(thresholdDBm int32, hystDB uint32) error
	// triggerScan also makes us receive scan events.
	// busy: another program's scan is running instead of ours.
	triggerScan(ssids [][]byte, freqs []uint32, randomAddr bool) (busy bool, _ error)
	scanEnded() // stop receiving them
	abortScan() error
	scanResults() ([]*bss, error)
}

// roaming looks for a better AP during a session.
type roaming struct {
	// config
	drv       roamDriver
	logf      func(string, ...any)
	ap        net.HardwareAddr
	probes    [][]byte // the SSIDs to probe for (an empty one: the wildcard)
	threshold int      // dBm (0: roamThreshold)
	// choose returns the best AP of the network among scan results
	// no older than maxAge, like conn.chooseAP, if any.
	choose func(bsses []*bss, maxAge time.Duration) *candidate

	// state
	weak       bool          // the AP's signal is below the threshold
	signal     int           // dBm: the AP's signal, as last reported (0: unknown)
	scanning   *scanWait     // the scan that we wait for (nil: none)
	next       time.Time     // the next scan, or the end of the running one (zero: none)
	nextIsScan bool          // next starts a scan, rather than giving up on one
	interval   time.Duration // between scans while weak (0: roamScanInterval)
}

// roamTo is the error with which a session ends to roam to an AP.
type roamTo struct{ cand *candidate }

func (r *roamTo) Error() string {
	return fmt.Sprintf("roaming to %v (%d MHz, signal %s)", r.cand.bssid, r.cand.freqMHz, r.cand.signalString())
}

func (r *roaming) start() error {
	r.threshold = cmp.Or(r.threshold, roamThreshold)
	if err := r.drv.setCQM(int32(r.threshold), roamHysteresis); err != nil {
		return fmt.Errorf("asking the driver to watch the signal: %w", err)
	}
	return nil
}

func (r *roaming) stop() {
	r.next = time.Time{}
	if r.scanning != nil {
		r.drv.scanEnded()
		r.scanning = nil
	}
}

// due returns when to call timer (zero: never, and without roaming).
func (r *roaming) due() time.Time {
	if r == nil {
		return time.Time{}
	}
	return r.next
}

func (r *roaming) setTimer(d time.Duration, scan bool) {
	r.next, r.nextIsScan = time.Now().Add(d), scan
}

func (r *roaming) timer() {
	r.next = time.Time{}
	if r.nextIsScan {
		r.scan()
		return
	}
	// While it runs, the next scan would wait for it again.
	if err := r.drv.abortScan(); err != nil {
		r.logf("roaming: the scan did not complete in time, and aborting it failed: %v", err)
	} else {
		r.logf("roaming: the scan did not complete in time")
	}
	r.drv.scanEnded()
	r.scanning = nil
	r.afterScan()
}

// cqm reacts to NL80211_CMD_NOTIFY_CQM.
func (r *roaming) cqm(a attrs) {
	nested, err := parseAttrs(a[unix.NL80211_ATTR_CQM])
	if err != nil {
		return
	}
	if l, ok := nested.uint32(unix.NL80211_ATTR_CQM_RSSI_LEVEL); ok {
		r.signal = int(int32(l))
	}
	level := ""
	if r.signal != 0 {
		level = fmt.Sprintf(" (%d dBm)", r.signal)
	}
	event, crossed := nested.uint32(unix.NL80211_ATTR_CQM_RSSI_THRESHOLD_EVENT)
	_, beaconLoss := nested[unix.NL80211_ATTR_CQM_BEACON_LOSS_EVENT]
	switch {
	case crossed && event == unix.NL80211_CQM_RSSI_THRESHOLD_EVENT_LOW:
		if !r.weak {
			r.logf("roaming: the AP's signal fell below %d dBm%s: looking for a better AP", r.threshold, level)
		}
		r.weak = true
		if r.scanning == nil && (r.next.IsZero() || !r.nextIsScan) {
			r.scan()
		}
	case crossed && event == unix.NL80211_CQM_RSSI_THRESHOLD_EVENT_HIGH:
		if r.weak {
			r.logf("roaming: the AP's signal is above %d dBm again%s", r.threshold+roamHysteresis, level)
		}
		r.weak, r.interval = false, 0
		if r.nextIsScan {
			r.next = time.Time{}
		}
	case beaconLoss:
		// mac80211 now probes the AP,
		// and disconnects if it does not answer.
		r.logf("roaming: the AP's beacons stopped arriving: looking for another AP")
		r.weak = true
		// The signal that the kernel reported last
		// is from before the beacons stopped,
		// and an AP that is gone will not be in the scan results.
		r.signal = beaconLossSignal
		if r.scanning == nil {
			r.scan()
		}
	}
}

func (r *roaming) scan() {
	start := time.Now()
	// From our own address: the kernel refuses a random one while connected.
	busy, err := r.drv.triggerScan(r.probes, nil, false)
	if err != nil {
		r.logf("roaming: starting a scan: %v", err)
		r.afterScan()
		return
	}
	r.scanning = new(newScanWait(start, busy))
	r.setTimer(scanTimeout, false)
}

// afterScan schedules the next scan, while the signal is weak.
func (r *roaming) afterScan() {
	if r.weak {
		r.setTimer(cmp.Or(r.interval, roamScanInterval), true)
	}
}

// scanEvent reacts to the end of a scan,
// and returns the AP to roam to if ours found one.
func (r *roaming) scanEvent(cmd uint8) *candidate {
	if r.scanning == nil || !r.scanning.over(cmd) {
		return nil
	}
	maxAge := scanAge(r.scanning.start)
	r.drv.scanEnded()
	r.scanning = nil
	r.next = time.Time{}
	if cmd == unix.NL80211_CMD_SCAN_ABORTED {
		r.logf("roaming: scan aborted")
		r.afterScan()
		return nil
	}
	bsses, err := r.drv.scanResults()
	if err != nil {
		r.logf("roaming: %v", err)
		r.afterScan()
		return nil
	}
	cand := r.better(bsses, maxAge)
	if cand == nil {
		r.afterScan()
	}
	return cand
}

// better returns the best other AP of the network
// if its signal is better than the current AP's by roamMinGain.
func (r *roaming) better(bsses []*bss, maxAge time.Duration) *candidate {
	current := r.signal
	var cur *bss // the current AP's scan result, if fresh
	var others []*bss
	for _, b := range bsses {
		switch {
		case bytes.Equal(b.bssid, r.ap):
			// mac80211 keeps the signal of the connection's AP
			// up to date from its beacons.
			if b.signal != math.MinInt32 && b.seenAgo <= maxAge {
				current, cur = int(b.signal/100), b
			}
		case b.signal != math.MinInt32:
			others = append(others, b)
		}
	}
	if current == 0 {
		r.interval = min(2*cmp.Or(r.interval, roamScanInterval), roamMaxScanInterval)
		r.logf("roaming: the signal of the current AP is unknown; next scan in %v", r.interval)
		return nil
	}
	cand := r.choose(others, maxAge)
	if cand == nil {
		r.interval = min(2*cmp.Or(r.interval, roamScanInterval), roamMaxScanInterval)
		r.logf("roaming: no other AP of the network (current AP: %d dBm); next scan in %v", current, r.interval)
		return nil
	}
	r.interval = 0
	// The current AP may be the better choice whatever the signals,
	// e.g. with SAE against PSK.
	if cur != nil {
		if best := r.choose([]*bss{cur, cand.bss}, maxAge); best != nil && bytes.Equal(best.bssid, r.ap) {
			r.logf("roaming: the current AP is a better choice than the best other one, %v: staying", cand.bssid)
			return nil
		}
	}
	// An AP that failed recently is none to leave a working one for.
	if got, want := int(cand.signal/100), current+roamMinGain(current); got < want || cand.avoided {
		r.logf("roaming: the best other AP, %v, has %d dBm, the current one %d dBm: staying", cand.bssid, got, current)
		return nil
	}
	return cand
}

// newRoaming returns the roaming of a session with the AP cur.
// It chooses with the capabilities as they are when it chooses,
// not as they were when the session started:
// the AP may have disabled transition mode since
// (see conn.disableTransition).
func (c *conn) newRoaming(nl *nl80211, cur *candidate, canNow func() capabilities) *roaming {
	return &roaming{
		drv:       nl,
		logf:      c.logf,
		ap:        cur.bssid,
		probes:    [][]byte{cur.nw.probeSSID()},
		threshold: c.cfg.RoamThreshold,
		choose: func(bsses []*bss, maxAge time.Duration) *candidate {
			can := canNow()
			var usable []*bss
			for _, b := range bsses {
				if b.seenAgo > maxAge || !bytes.Equal(b.ssid, c.ssid) {
					continue // conn.chooseAP takes only the network's, and fresh ones
				}
				if n, err := negotiateWith(b, can); err == nil && !bytes.Equal(b.bssid, cur.bssid) && weaker(n, cur.n) {
					c.logf("  %v: %d MHz, signal %s, %s: weaker security than the current connection's, skipping", b.bssid, b.freqMHz, b.signalString(), n.akm.name)
					continue
				}
				usable = append(usable, b)
			}
			cand, _ := c.chooseAP(cur.nw, usable, maxAge, can)
			return cand
		},
	}
}

// weaker reports whether n is weaker security than cur,
// the negotiation of the current connection:
// whoever can make us roam (with a strong signal)
// must not get us to downgrade.
// Never from SAE to PSK,
// not even while conn.chooseAP prefers PSK (capabilities.pskFirst).
// The connection shows that SAE works,
// and three forged SAE failures must not get it to move to an AP with PSK,
// which would receive our message 2/4:
// enough to guess the passphrase offline.
//
// That is the only downgrade from which
// somebody without the credentials gains.
// Whatever else differs between the APs of a network
// (the ciphers, the AKM variants, management frame protection)
// is no reason to stay:
// an AP that completes SAE, EAP or the 4-way handshake
// is one of the network's,
// and networks with APs of several generations are common.
func weaker(n, cur *negotiation) bool { return cur.akm.sae && !n.akm.sae }

// roamTarget returns the AP that the last session ended to roam to,
// if we can still connect to it:
// the driver may be another one by now.
func (c *conn) roamTarget(can capabilities) *candidate {
	b := c.roamTo
	if c.roamTo = nil; b == nil {
		return nil
	}
	n, err := negotiateWith(b, can)
	if err != nil {
		c.logf("roaming to %v: %v; scanning instead", b.bssid, err)
		return nil
	}
	return &candidate{bss: b, nw: c.network, n: n}
}

// setCQM asks the kernel to report the AP's signal crossing thresholdDBm
// downwards and thresholdDBm+hystDB upwards, as NL80211_CMD_NOTIFY_CQM.
func (nl *nl80211) setCQM(thresholdDBm int32, hystDB uint32) error {
	return nl.command(unix.NL80211_CMD_SET_CQM, func(ae *netlink.AttributeEncoder) {
		ae.Nested(unix.NL80211_ATTR_CQM, func(ae *netlink.AttributeEncoder) error {
			ae.Int32(unix.NL80211_ATTR_CQM_RSSI_THOLD, thresholdDBm)
			ae.Uint32(unix.NL80211_ATTR_CQM_RSSI_HYST, hystDB)
			return nil
		})
	})
}
