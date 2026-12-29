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
//     when the AP's signal falls below a threshold
//     (roamThreshold, on 5 and 6 GHz roamOffset5GHz lower;
//     NL80211_CMD_SET_CQM; mac80211 measures the AP's beacons).
//  2. While it is below, we scan all channels, less and less often
//     (from roamScanInterval to roamMaxScanInterval),
//     and at once whenever it falls by another roamHysteresis.
//     We scan in the background: mac80211 tells the AP that we are dozing,
//     and comes back to its channel between channels.
//  3. If another AP of the network has a signal better by roamMinGain,
//     we end the connection and connect to that AP (break before make).
//     With an Enterprise network, we offer it the PMK
//     of our EAP authentication (see pmksa.go).
//
// On 2.4 GHz, we also scan while the signal is good, just as rarely,
// for an AP on 5 or 6 GHz with a good signal (candidate.fast):
// we may be on 2.4 GHz only because the scan before the connection
// was one of a few channels (see KnownChannels),
// or because the signal on 5 GHz was weak then.
//
// The AP may also ask us to move, with a BTM request (see btm.go):
// we scan, and go where it asks if we find an AP there that we can use
// (see roaming.steered).
// Roaming then does not take us back to the AP we left:
// it would only ask us to move again (see roaming.steeredFrom).
//
// Reassociation (instead of a new association)
// and fast transition (IEEE 802.11r) would save little next to the scan,
// and are not implemented.

// The threshold and the scan interval are those of NetworkManager's
// background scan for wpa_supplicant (bgscan "simple:30:-70:86400").
// The others are arbitrary, except where they say otherwise.
const (
	roamThreshold = -70 // dBm, on 2.4 GHz
	// roamOffset5GHz is how much lower the threshold is on 5 and 6 GHz:
	// with their wider channels, a weaker signal still carries more.
	// The value is iwd's (RoamThreshold -70, RoamThreshold5G -76).
	// On a laptop, 5 GHz (40 MHz wide) at -69 dBm downloaded 99 to 101 Mbit/s,
	// 2.4 GHz (20 MHz wide) at -64 dBm 7 to 10 Mbit/s.
	roamOffset5GHz = 6 // dB
	// The kernel reports the signal as above the threshold again
	// from the threshold plus roamHysteresis.
	roamHysteresis   = 4 // dB
	roamScanInterval = 30 * time.Second
	// Each scan after which we stay with the AP doubles the interval,
	// up to roamMaxScanInterval: a device that does not move
	// need not interrupt its connection every 30 s.
	// One that moves away from the AP does not wait for the interval:
	// the kernel reports each further fall of the signal (see roaming.cqm).
	roamMaxScanInterval = 5 * time.Minute
	// beaconLossSignal is what we assume for the AP's signal
	// once its beacons stopped arriving: about the noise floor.
	beaconLossSignal = -100 // dBm
)

// roamThresholdOn returns the signal (dBm) below which
// we look for a better AP than one on the channel freqMHz.
func (cfg *Config) roamThresholdOn(freqMHz uint32) int {
	threshold := cmp.Or(cfg.RoamThreshold, roamThreshold)
	if freqMHz >= 5000 {
		threshold -= roamOffset5GHz
	}
	return threshold
}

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
	sendFrame(frame []byte) error // a management frame
}

// roaming looks for a better AP during a session.
type roaming struct {
	// config
	drv       roamDriver
	logf      func(string, ...any)
	ap        net.HardwareAddr
	asMLD     bool // ap is an AP MLD: its other links are no other APs
	own       net.HardwareAddr
	probes    [][]byte // the SSIDs to probe for (an empty one: the wildcard)
	threshold int      // dBm (see Config.roamThresholdOn)
	// choose returns the best AP of the network among scan results
	// no older than maxAge, like conn.chooseAP, if any.
	choose func(bsses []*bss, maxAge time.Duration) *candidate
	// steeredFrom is the AP that asked us to move here (nil: none).
	// We do not roam back to it while connected here:
	// it would ask us to move again, and we would go back and forth.
	steeredFrom net.HardwareAddr
	// upward: the AP is on 2.4 GHz,
	// so we also look for one on 5 or 6 GHz while the signal is good.
	upward bool

	// state
	weak        bool          // the AP's signal is below the threshold
	signal      int           // dBm: the AP's signal, as last reported (0: unknown)
	scanning    *scanWait     // the scan that we wait for (nil: none)
	interrupted bool          // the session aborted the scan to renew the pairwise key (see session.handleKey)
	next        time.Time     // the next scan, or the end of the running one (zero: none)
	nextIsScan  bool          // next starts a scan, rather than giving up on one
	interval    time.Duration // between scans while weak or upward (0: roamScanInterval)
	steering    *btmRequest   // the AP's request that the scan is for (nil: none)
}

// roamTo is the error with which a session ends to roam to an AP.
type roamTo struct {
	cand    *candidate
	steered bool // the AP asked us to move there
}

func (r *roamTo) Error() string {
	as := ""
	if r.steered {
		as = ", as the AP asks"
	}
	return fmt.Sprintf("roaming to %v (%d MHz, signal %s)%s", r.cand.bssid, r.cand.freqMHz, r.cand.signalString(), as)
}

func (r *roaming) start() error {
	if err := r.drv.setCQM(int32(r.threshold), roamHysteresis); err != nil {
		return fmt.Errorf("asking the driver to watch the signal: %w", err)
	}
	r.scheduleScan()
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
		// The kernel reports this again
		// each time the signal falls by another roamHysteresis.
		if r.weak {
			r.logf("roaming: the AP's signal fell further%s: looking for a better AP", level)
		} else {
			r.logf("roaming: the AP's signal fell below %d dBm%s: looking for a better AP", r.threshold, level)
		}
		r.weak = true
		if r.scanning == nil {
			r.scan()
		}
	case crossed && event == unix.NL80211_CQM_RSSI_THRESHOLD_EVENT_HIGH:
		if r.weak {
			r.logf("roaming: the AP's signal is above %d dBm again%s", r.threshold+roamHysteresis, level)
		}
		r.weak = false
		if r.upward {
			return // we keep looking for an AP on 5 or 6 GHz
		}
		r.interval = 0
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

// scheduleScan schedules the next scan,
// while the signal is weak or we are on 2.4 GHz.
func (r *roaming) scheduleScan() {
	if r.weak || r.upward {
		r.setTimer(cmp.Or(r.interval, roamScanInterval), true)
	}
}

// afterScan schedules the next scan, if any.
// A scan that failed finds nothing for the AP's request either.
func (r *roaming) afterScan() {
	if r.steering != nil {
		r.logf("roaming: declining the AP's request to move: the scan failed")
		r.answer(btmRejectNoCandidates, nil)
	}
	r.scheduleScan()
}

// scanEvent reacts to the end of a scan,
// and returns where to roam to if ours found an AP.
func (r *roaming) scanEvent(cmd uint8) *roamTo {
	if r.scanning == nil || !r.scanning.over(cmd) {
		return nil
	}
	maxAge := scanAge(r.scanning.start)
	r.drv.scanEnded()
	r.scanning = nil
	r.next = time.Time{}
	interrupted := r.interrupted
	r.interrupted = false
	if cmd == unix.NL80211_CMD_SCAN_ABORTED && interrupted {
		r.logf("roaming: scan aborted to renew the pairwise key; scanning again")
		r.scan()
		return nil
	}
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
	if r.steering != nil {
		if cand := r.steered(bsses, maxAge); cand != nil {
			return r.roamTo(cand, true, bsses, maxAge)
		}
		if !r.weak {
			r.scheduleScan()
			return nil // the scan was for the AP's request only
		}
	}
	cand := r.better(bsses, maxAge)
	if cand == nil {
		r.afterScan()
		return nil
	}
	return r.roamTo(cand, false, bsses, maxAge)
}

// roamTo ends the session to roam to cand.
// The next connection remembers the channels of all the network's APs
// in the scan results (see conn.rememberChannels), not only
// of those that cand was chosen among: the AP we leave is one of them.
func (r *roaming) roamTo(cand *candidate, steered bool, bsses []*bss, maxAge time.Duration) *roamTo {
	if all := r.choose(bsses, maxAge); all != nil {
		cand.freqs = all.freqs
	}
	return &roamTo{cand: cand, steered: steered}
}

// steer reacts to the AP's BTM request (see btm.go):
// it scans, and then answers (see steered).
// A request that arrives while we scan anyway waits for that scan.
//
// Without management frame protection,
// whoever sends a request in the AP's name can make us move.
// That gets them no more than a forged deauthentication does:
// we move to another AP of the network,
// with the same checks as when we roam.
// With it, the kernel passes on only requests that the AP protected.
func (r *roaming) steer(req *btmRequest) {
	r.logf("roaming: the AP asks us %v: scanning", req)
	r.steering = req
	if r.scanning == nil {
		r.scan()
	}
}

// steered answers the AP's request (roaming.steering) with the scan results,
// and returns the AP to move to, if we go.
// We go where the AP asks, within reason:
// of the candidates with the AP's highest preference that we can use
// (the network's, fresh, no weaker security; see conn.newRoaming),
// to the best one by conn.chooseAP, else the same at the next preference.
// Not to one that failed recently (see conn.avoids).
// The AP measures our signal too, and knows its load:
// we apply no minimum signal of our own.
// Without a list, the AP asks us to move to any other AP of the network.
func (r *roaming) steered(bsses []*bss, maxAge time.Duration) *candidate {
	req := r.steering // answer forgets it
	var others []*bss
	for _, b := range bsses {
		if !bytes.Equal(b.addr(r.asMLD), r.ap) && b.signal != math.MinInt32 {
			others = append(others, b)
		}
	}
	levels := [][]*bss{others}
	if req.listed {
		levels = nil
		for i, c := range req.candidates {
			if i == 0 || c.preference != req.candidates[i-1].preference {
				levels = append(levels, nil)
			}
			for _, b := range others {
				if bytes.Equal(b.bssid, c.bssid) {
					levels[len(levels)-1] = append(levels[len(levels)-1], b)
				}
			}
		}
	}
	for _, level := range levels {
		if cand := r.choose(level, maxAge); cand != nil && !cand.avoided {
			r.answer(btmAccept, cand.bssid)
			return cand
		}
	}
	r.logf("roaming: declining the AP's request to move: no AP it asks us to move to is one we can use")
	r.answer(btmRejectNoCandidates, nil)
	return nil
}

// answer answers the AP's request (roaming.steering), and forgets it.
// If sending fails, the AP asks again, or disconnects us.
func (r *roaming) answer(status byte, target net.HardwareAddr) {
	if err := r.drv.sendFrame(btmResponse(r.ap, r.own, r.steering.token, status, target)); err != nil {
		r.logf("roaming: answering the AP's request to move: %v", err)
	}
	r.steering = nil
}

// longer returns the interval between scans that follows interval.
func longer(interval time.Duration) time.Duration {
	return min(2*cmp.Or(interval, roamScanInterval), roamMaxScanInterval)
}

// backOff makes the wait for the next scan longer, and returns it.
func (r *roaming) backOff() time.Duration {
	r.interval = longer(r.interval)
	return r.interval
}

// better returns the best other AP of the network
// if its signal is better than the current AP's by roamMinGain,
// or if it is on 5 or 6 GHz with a good signal and the current one is not:
// then the band is the gain.
// Otherwise, we stay, and the next scan can wait longer.
//
// The current AP itself is better than the connection to it
// if it is an AP MLD with a link on 5 or 6 GHz with a good signal,
// and we joined it only on 2.4 GHz.
func (r *roaming) better(bsses []*bss, maxAge time.Duration) *candidate {
	if r.upward && r.asMLD {
		if all := r.choose(bsses, maxAge); all != nil && all.fast && !all.avoided && bytes.Equal(all.addr(), r.ap) {
			return all
		}
	}
	current := r.signal
	var cur *bss // the current AP's scan result, if fresh
	var others []*bss
	for _, b := range bsses {
		switch {
		case bytes.Equal(b.addr(r.asMLD), r.ap):
			// mac80211 keeps the signal of the connection's AP
			// up to date from its beacons.
			// An AP MLD is as good as its strongest link.
			if b.signal != math.MinInt32 && b.seenAgo <= maxAge && (cur == nil || b.signal > cur.signal) {
				current, cur = int(b.signal/100), b
			}
		case r.steeredFrom != nil && bytes.Equal(b.addr(r.asMLD), r.steeredFrom):
			r.logf("  %v: %d MHz, signal %s: it asked us to move here, skipping", b.bssid, b.freqMHz, b.signalString())
		case b.signal != math.MinInt32:
			others = append(others, b)
		}
	}
	if current == 0 {
		r.logf("roaming: the signal of the current AP is unknown; next scan in %v", r.backOff())
		return nil
	}
	cand := r.choose(others, maxAge)
	if cand == nil {
		r.logf("roaming: no other AP of the network (current AP: %d dBm); next scan in %v", current, r.backOff())
		return nil
	}
	// The current AP may be the better choice whatever the signals,
	// e.g. with SAE against PSK.
	if cur != nil {
		if best := r.choose([]*bss{cur, cand.bss}, maxAge); best != nil && bytes.Equal(best.bssid, cur.bssid) {
			r.logf("roaming: the current AP is a better choice than the best other one, %v: staying; next scan in %v", cand.bssid, r.backOff())
			return nil
		}
	}
	if r.upward && cand.fast && !cand.avoided {
		return cand
	}
	if r.upward && !r.weak {
		// Another AP on 2.4 GHz is not worth the interruption.
		r.logf("roaming: no AP of the network on 5 or 6 GHz with a good signal: staying; next scan in %v", r.backOff())
		return nil
	}
	// An AP that failed recently is none to leave a working one for.
	if got, want := int(cand.signal/100), current+roamMinGain(current); got < want || cand.avoided {
		r.logf("roaming: the best other AP, %v, has %d dBm, the current one %d dBm: staying; next scan in %v", cand.bssid, got, current, r.backOff())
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
	r := &roaming{
		drv:         nl,
		logf:        c.logf,
		ap:          cur.addr(),
		asMLD:       cur.links != nil,
		probes:      [][]byte{cur.nw.probeSSID()},
		threshold:   c.cfg.roamThresholdOn(cur.freqMHz),
		steeredFrom: c.steeredFrom,
		upward:      !cur.above24(),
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
	if r.upward {
		r.interval = c.upInterval
	}
	return r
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
	to := c.roamTo
	if c.roamTo = nil; to == nil {
		return nil
	}
	n, err := negotiateWith(to.bss, can)
	if err != nil {
		c.logf("roaming to %v: %v; scanning instead", to.bssid, err)
		return nil
	}
	ap := &candidate{bss: to.bss, nw: c.network, n: n, freqs: to.freqs}
	if can.mlo {
		ap.links = to.links
	}
	return ap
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
