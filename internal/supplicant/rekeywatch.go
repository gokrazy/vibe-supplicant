package supplicant

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net"
	"slices"
	"time"
)

// rekeyWatch notices when an AP that renews the group key
// at a regular interval stops doing so:
// it has probably dropped us without us noticing.
//
// That happens with FullMAC drivers (brcmfmac).
// An AP that forgets a station
// (it restarted, or the station did not answer while dozing in power save)
// sends it a deauthentication, once.
// If the station misses it, its firmware goes on believing it is connected,
// and until the station sends something
// that the AP answers with another deauthentication, nobody can reach it.
// mac80211 probes an AP it has not heard from, brcmfmac does not,
// and its firmware does not report the unprotected deauthentications
// with which an SA Query would start (see saquery.go).
// So we send the AP a frame every 30 s ourselves (see session.sendAPProbe).
// The watch is for what that does not find:
// where we do not probe (see labor.probesAP),
// and where the AP's answer does not get to us.
//
// Every authentic renewal of the group key proves that the AP still knows us.
// Once three in a row came at the same interval (to within maxRekeyJitter),
// we expect the next one within maxMissedRekeys intervals of the last one,
// and reconnect if it does not arrive.
// An AP that stops renewing the group key costs us one reconnect:
// after it, we have to learn the interval again.
//
// Learning takes three renewals,
// minutes in which a dropped connection goes unnoticed,
// and a reconnect is when the AP is most likely to drop us again
// (it has just restarted, or kicked us).
// So the next connection with the same AP starts with the interval
// learned in the last one (rekeyMemory),
// unless the AP seems to have stopped renewing:
// the group key of the 4-way handshake is still the last one we had,
// though more than an interval has passed since we first got it.
// (If the AP dropped us, it went on renewing.)
type rekeyWatch struct {
	// config
	carried *rekeyMemory // from the last connection with the AP (nil: none)

	// state
	last     []time.Time   // the most recent renewals, at most 3
	interval time.Duration // learned (0: not yet)
	deadline time.Time     // for the next renewal (zero: none)
	// The group key installed last (its hash: we only compare it),
	// and when we first got it (zero: none yet).
	gtk   [sha256.Size]byte
	gtkAt time.Time
}

// rekeyMemory is what the rekeyWatch of a connection
// leaves for the next connection with the same AP.
type rekeyMemory struct {
	ap       net.HardwareAddr
	interval time.Duration
	gtk      [sha256.Size]byte
	gtkAt    time.Time
}

// of returns the memory if it is of ap (nil: it is not).
func (m rekeyMemory) of(ap net.HardwareAddr) *rekeyMemory {
	if !bytes.Equal(m.ap, ap) {
		return nil
	}
	return &m
}

// Arbitrary, and small: a missing renewal ends the connection
// after maxMissedRekeys intervals, and three renewals,
// the fewest that give two intervals to compare, teach the interval.
const (
	maxMissedRekeys = 2
	maxRekeyJitter  = 5 // 1/5: 20%
	minRekeyWatch   = 5 * time.Second
)

// renewed records that the AP renewed the group key.
// It returns a message for the log when it learns a new interval.
func (w *rekeyWatch) renewed(now time.Time) string {
	w.last = append(w.last, now)
	if len(w.last) > 3 {
		w.last = slices.Delete(w.last, 0, 1)
	}
	if len(w.last) < 3 {
		w.reset(now)
		return ""
	}
	d1, d2 := w.last[1].Sub(w.last[0]), w.last[2].Sub(w.last[1])
	longer := max(d1, d2)
	regular := min(d1, d2) >= minRekeyWatch && similar(d1, d2)
	learned := false
	switch {
	case regular && w.interval != 0 && longer < w.interval:
		// Sooner than the interval we learned, twice: early renewals
		// (stations left), after which the AP did not restart its timer.
		// Never shrink the interval,
		// or we would give up on the AP just as its timer comes due.
		// If the AP really renews more often now,
		// we only notice later that it stopped.
	case regular:
		learned = w.interval == 0 || !similar(w.interval, longer)
		w.interval = longer
	case w.interval != 0 && longer <= w.interval:
		// Sooner than expected, e.g. because a station left:
		// keep the interval we learned.
	default:
		w.interval = 0
	}
	w.reset(now)
	if learned {
		return fmt.Sprintf("the AP renews the group key every %v: without a renewal for %v, we reconnect", w.interval.Round(time.Second), w.patience().Round(time.Second))
	}
	return ""
}

// installed records a group key we installed,
// in the 4-way handshake or in a group key handshake.
func (w *rekeyWatch) installed(g *groupKey, now time.Time) {
	if !g.isIGTK() {
		w.gtk, w.gtkAt = sha256.Sum256(g.key), now
	}
}

// authorized starts watching with the interval of the last connection
// with the AP, if there is one and the AP still renews the group key.
// It returns a message for the log.
func (w *rekeyWatch) authorized(now time.Time) string {
	c := w.carried
	if c == nil || c.interval == 0 {
		return ""
	}
	if since := now.Sub(c.gtkAt); w.gtk == c.gtk && since > c.interval+c.interval/maxRekeyJitter {
		return fmt.Sprintf("the AP has not renewed the group key for %v, though it renewed it every %v in the last connection: learning the interval again", since.Round(time.Second), c.interval.Round(time.Second))
	}
	if w.gtk == c.gtk {
		// The same key: its age counts from when we first got it,
		// so that a series of short connections cannot hide
		// that the AP stopped renewing it.
		w.gtkAt = c.gtkAt
	}
	w.interval = c.interval
	w.reset(now)
	return fmt.Sprintf("the AP renewed the group key every %v in the last connection: without a renewal for %v, we reconnect", w.interval.Round(time.Second), w.patience().Round(time.Second))
}

// memory returns what to carry over to the next connection with the AP.
// It is worth keeping only if we installed a group key (see conn.finished).
func (w *rekeyWatch) memory(ap net.HardwareAddr) rekeyMemory {
	return rekeyMemory{ap: ap, interval: w.interval, gtk: w.gtk, gtkAt: w.gtkAt}
}

// similar reports whether a and b differ
// by at most 1/maxRekeyJitter of the larger one.
func similar(a, b time.Duration) bool { return (max(a, b)-min(a, b))*maxRekeyJitter <= max(a, b) }

func (w *rekeyWatch) patience() time.Duration { return maxMissedRekeys * w.interval }

func (w *rekeyWatch) reset(now time.Time) {
	w.deadline = time.Time{}
	if w.interval != 0 {
		w.deadline = now.Add(w.patience())
	}
}

// err says why we give up on the connection.
func (w *rekeyWatch) err() error {
	return fmt.Errorf("no group key renewal for %v, though the AP renewed it every %v: the AP has probably dropped us without the driver noticing",
		w.patience().Round(time.Second), w.interval.Round(time.Second))
}
