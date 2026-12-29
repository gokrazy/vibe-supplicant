package supplicant

import (
	"errors"
	"fmt"
	"math"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// fakeRoamDriver records what roaming asks of the kernel,
// among the calls of a fakeDriver.
type fakeRoamDriver struct {
	drv    *fakeDriver
	events chan<- event
	busy   bool // another program is scanning
	// late: the test sends the kernel's announcement of our scan.
	late    bool
	results []*bss
}

func (d *fakeRoamDriver) setCQM(threshold int32, hyst uint32) error {
	return d.drv.call(fmt.Sprintf("cqm %d %d", threshold, hyst))
}

func (d *fakeRoamDriver) triggerScan(ssids [][]byte, _ []uint32, _ bool) (bool, error) {
	err := d.drv.call(fmt.Sprintf("scan %q", ssids))
	if err == nil && !d.busy && !d.late {
		go func() { d.events <- scanStarted }()
	}
	return d.busy, err
}

func (d *fakeRoamDriver) scanEnded()                   { d.drv.call("scan ended") }
func (d *fakeRoamDriver) abortScan() error             { return d.drv.call("abort scan") }
func (d *fakeRoamDriver) scanResults() ([]*bss, error) { return d.results, nil }
func (d *fakeRoamDriver) sendFrame(frame []byte) error { return d.drv.sendFrame(frame) }

func cqmEvent(encode func(ae *netlink.AttributeEncoder)) event {
	ae := netlink.NewAttributeEncoder()
	encode(ae)
	b, err := ae.Encode()
	if err != nil {
		panic(err)
	}
	return event{cmd: unix.NL80211_CMD_NOTIFY_CQM, attrs: attrs{unix.NL80211_ATTR_CQM: b}}
}

// signalEvent is the kernel's report of the signal crossing the threshold.
func signalEvent(crossing uint32, dBm int32) event {
	return cqmEvent(func(ae *netlink.AttributeEncoder) {
		ae.Uint32(unix.NL80211_ATTR_CQM_RSSI_THRESHOLD_EVENT, crossing)
		ae.Int32(unix.NL80211_ATTR_CQM_RSSI_LEVEL, dBm)
	})
}

func signalLow(dBm int32) event {
	return signalEvent(unix.NL80211_CQM_RSSI_THRESHOLD_EVENT_LOW, dBm)
}

func signalHigh(dBm int32) event {
	return signalEvent(unix.NL80211_CQM_RSSI_THRESHOLD_EVENT_HIGH, dBm)
}

var (
	scanStarted = event{cmd: unix.NL80211_CMD_TRIGGER_SCAN}
	scanDone    = event{cmd: unix.NL80211_CMD_NEW_SCAN_RESULTS}
)

func testBSS(addr net.HardwareAddr, dBm int32) *bss {
	return &bss{bssid: addr, freqMHz: 5180, signal: dBm * 100, ssid: []byte("vibe"), rsnes: [][]byte{apRSNE}}
}

// strongest chooses like conn.chooseAP does among APs that are alike.
func strongest(bsses []*bss, maxAge time.Duration) *candidate {
	var best *candidate
	for _, b := range bsses {
		if b.seenAgo <= maxAge && (best == nil || b.signal > best.signal) {
			best = &candidate{bss: b}
		}
	}
	return best
}

// startRoaming runs a session with roaming (after changes to it)
// up to its authorization.
func startRoaming(t *testing.T, changes ...func(*roaming)) (*sessionTest, *fakeRoamDriver) {
	st := newSessionTest(t)
	rd := &fakeRoamDriver{drv: st.drv, events: st.events}
	st.s.roam = &roaming{drv: rd, logf: t.Logf, ap: st.ap.addr, own: st.ap.sta, probes: [][]byte{{}}, threshold: roamThreshold, choose: strongest}
	for _, change := range changes {
		change(st.s.roam)
	}
	st.start(t.Context())
	st.connected()
	st.frame(st.ap.message1())
	st.ap.receiveMessage2(st.lastSent())
	st.frame(st.ap.message3())
	st.wantCalls("send in clear", "send in clear", "pairwise key", "group key 1", "authorize", "cqm -70 4")
	st.enc = frameEncrypted
	return st, rd
}

var otherAP = net.HardwareAddr{2, 0, 0, 0, 0, 2}

func TestRoam(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, rd := startRoaming(t)

		// Not our scan: we did not ask for one.
		st.events <- scanDone
		st.wantCalls()

		// The other AP is better by 3 dB, not by the 4 that count at -74 dBm.
		rd.results = []*bss{testBSS(st.ap.addr, -74), testBSS(otherAP, -71)}
		st.events <- signalLow(-72)
		st.wantCalls(`scan [""]`)
		st.events <- scanDone
		st.wantCalls("scan ended")

		// The signal is still weak: we look again.
		time.Sleep(2 * roamScanInterval)
		st.wantCalls(`scan [""]`)
		rd.results[1] = testBSS(otherAP, -66)
		st.events <- scanDone
		var err error
		select {
		case err = <-st.errc:
		case <-time.After(time.Minute):
			t.Fatal("run() did not return")
		}
		rt, ok := errors.AsType[*roamTo](err)
		if !ok || !slices.Equal(rt.cand.bssid, otherAP) {
			t.Fatalf("run() = %v, want to roam to %v", err, otherAP)
		}
		if got, want := err.Error(), "roaming to 02:00:00:00:00:02 (5180 MHz, signal -66 dBm)"; got != want {
			t.Errorf("run() = %q, want %q", got, want)
		}
		st.wantCalls("scan ended", "disconnect 3")
	})
}

func TestRoamSignalRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, rd := startRoaming(t)
		rd.results = []*bss{testBSS(st.ap.addr, -75)}

		// A network of one AP: we look less and less often.
		st.events <- signalLow(-75)
		for _, wait := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute} {
			st.wantCalls(`scan [""]`)
			st.events <- scanDone
			st.wantCalls("scan ended")
			time.Sleep(wait - time.Second)
			st.wantCalls()
			time.Sleep(time.Second)
		}
		st.wantCalls(`scan [""]`)
		st.events <- scanDone
		st.wantCalls("scan ended")

		st.events <- signalHigh(-60)
		time.Sleep(time.Hour)
		st.wantCalls()

		// The next time, we start over,
		// and back off just as much with another AP that is no better.
		rd.results = []*bss{testBSS(st.ap.addr, -75), testBSS(otherAP, -75)}
		st.events <- signalLow(-75)
		for _, wait := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute} {
			st.wantCalls(`scan [""]`)
			st.events <- scanDone
			st.wantCalls("scan ended")
			time.Sleep(wait - time.Second)
			st.wantCalls()
			time.Sleep(time.Second)
		}
		st.wantCalls(`scan [""]`)
		st.leave()
	})
}

// Who walks away from the AP does not wait for the next scan:
// the kernel reports each further fall of the signal.
func TestRoamSignalFallsFurther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, rd := startRoaming(t)
		rd.results = []*bss{testBSS(st.ap.addr, -72), testBSS(otherAP, -72)}
		st.events <- signalLow(-72)
		st.wantCalls(`scan [""]`)
		// One scan at a time.
		st.events <- signalLow(-77)
		st.wantCalls()
		st.events <- scanDone
		st.wantCalls("scan ended")

		time.Sleep(time.Second)
		rd.results = []*bss{testBSS(st.ap.addr, -82), testBSS(otherAP, -65)}
		st.events <- signalLow(-82)
		st.wantCalls(`scan [""]`)
		st.events <- scanDone
		st.wantExit("roaming to 02:00:00:00:00:02", causeAP)
	})
}

// On 2.4 GHz with a good signal, we look for an AP on 5 or 6 GHz,
// less and less often, and move to one with a good signal,
// although it is the weaker one.
func TestRoamUpward(t *testing.T) {
	for _, tt := range []struct {
		name     string
		interval time.Duration // what is left of earlier connections
		waits    []time.Duration
	}{
		{name: "after connecting", waits: []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute}},
		{name: "after a roam to 2.4 GHz", interval: 2 * time.Minute, waits: []time.Duration{2 * time.Minute, 4 * time.Minute, 5 * time.Minute}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				st, rd := startRoaming(t, func(r *roaming) {
					r.upward, r.interval = true, tt.interval
					r.choose = func(bsses []*bss, maxAge time.Duration) *candidate {
						for _, b := range bsses {
							if b.freqMHz >= 5000 && b.signal >= -7200 {
								return &candidate{bss: b, fast: true}
							}
						}
						return strongest(bsses, maxAge)
					}
				})
				cur := testBSS(st.ap.addr, -40)
				cur.freqMHz = 2437
				rd.results = []*bss{cur, testBSS(otherAP, -73)}
				// The kernel reports a good signal too: we keep looking.
				st.events <- signalHigh(-40)
				for _, wait := range tt.waits {
					time.Sleep(wait - time.Second)
					st.wantCalls()
					time.Sleep(time.Second)
					st.wantCalls(`scan [""]`)
					st.events <- scanDone
					st.wantCalls("scan ended")
				}
				rd.results[1] = testBSS(otherAP, -72)
				time.Sleep(roamMaxScanInterval)
				st.wantCalls(`scan [""]`)
				st.events <- scanDone
				st.wantExit("roaming to 02:00:00:00:00:02 (5180 MHz, signal -72 dBm)", causeAP)
			})
		})
	}
}

// The AP's request to move takes the place of our scan:
// after declining, we still look for an AP on 5 or 6 GHz.
func TestRoamUpwardAfterDecline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, rd := startRoaming(t, func(r *roaming) { r.upward = true })
		rd.results = []*bss{testBSS(st.ap.addr, -40)}
		st.btmRequest(st.ap.addr, btmCandidate{otherAP, 255})
		st.wantCalls(`scan [""]`)
		st.events <- scanDone
		st.wantCalls("scan ended", "frame")
		time.Sleep(roamScanInterval)
		st.wantCalls(`scan [""]`)
		st.leave()
	})
}

// Which AP is worth leaving a good one on 2.4 GHz for, with conn.chooseAP.
func TestRoamUpwardBetter(t *testing.T) {
	cur := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	on24 := func(b *bss) *bss {
		b.freqMHz = 2437
		return b
	}
	for _, tt := range []struct {
		name    string
		other   *bss
		curSAE  bool
		avoid   bool
		steered bool // the other AP asked us to move here
		want    bool
	}{
		{name: "5 GHz with a good signal", other: testBSS(otherAP, -72), want: true},
		{name: "5 GHz with a weak signal", other: testBSS(otherAP, -73)},
		{name: "a stronger one on 2.4 GHz", other: on24(testBSS(otherAP, -30))},
		{name: "one that failed recently", other: testBSS(otherAP, -50), avoid: true},
		{name: "one that asked us to move", other: testBSS(otherAP, -50), steered: true},
		{name: "PSK, and ours has SAE", other: testBSS(otherAP, -50), curSAE: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			nw := &network{ssid: []byte("vibe")}
			c := &conn{network: nw, avoids: make(map[string]time.Time), logf: t.Logf}
			if tt.avoid {
				c.avoids[string(otherAP)] = time.Now().Add(time.Minute)
			}
			if tt.steered {
				c.steeredFrom = otherAP
			}
			curAP := &candidate{bss: on24(testBSS(cur, -40)), nw: nw, n: &negotiation{akm: akmPSK}}
			if tt.curSAE {
				curAP.n = &negotiation{akm: akmSAE}
			}
			can := capabilities{ciphers: []uint32{cipherCCMP}, psk: true}
			r := c.newRoaming(nil, curAP, func() capabilities { return can })
			if got := r.better([]*bss{curAP.bss, tt.other}, time.Second); (got != nil) != tt.want {
				t.Errorf("better() = %+v, want an AP: %v", got, tt.want)
			}
		})
	}
}

// Going back and forth between the bands gets slower each time,
// until a connection does not come from a roam.
func TestFinishedUpInterval(t *testing.T) {
	nw := &network{}
	c := &conn{network: nw, avoids: make(map[string]time.Time), logf: t.Logf}
	on5 := &candidate{bss: testBSS(otherAP, -70), nw: nw}
	on24 := &candidate{bss: testBSS(thirdAP, -50), nw: nw}
	on24.freqMHz = 2437
	for _, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute} {
		c.finished(result{ap: otherAP, authorized: true, roamTo: on24})
		if r := c.newRoaming(nil, on24, nil); r.interval != want {
			t.Errorf("on 2.4 GHz: interval = %v, want %v", r.interval, want)
		}
		c.finished(result{ap: thirdAP, authorized: true, roamTo: on5})
		if r := c.newRoaming(nil, on5, nil); r.interval != 0 {
			t.Errorf("on 5 GHz: interval = %v, want 0", r.interval)
		}
	}
	c.finished(result{ap: otherAP, authorized: true, lasted: true})
	if r := c.newRoaming(nil, on24, nil); r.interval != 0 {
		t.Errorf("after a new connection: interval = %v, want 0", r.interval)
	}
}

func TestRoamScanTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, rd := startRoaming(t)
		rd.results = []*bss{testBSS(st.ap.addr, -75), testBSS(otherAP, -40)}
		st.events <- signalLow(-75)
		st.wantCalls(`scan [""]`)
		time.Sleep(scanTimeout)
		st.wantCalls("abort scan", "scan ended")

		// What ends later is not the scan we gave up on.
		st.events <- event{cmd: unix.NL80211_CMD_SCAN_ABORTED}
		st.events <- scanDone
		st.wantCalls()

		time.Sleep(roamScanInterval)
		st.wantCalls(`scan [""]`)
		st.events <- event{cmd: unix.NL80211_CMD_SCAN_ABORTED}
		st.wantCalls("scan ended")
		time.Sleep(roamScanInterval)
		st.wantCalls(`scan [""]`)
		st.leave()
	})
}

// Another program's scan keeps ours from starting:
// we take its results, which can be older than ours would be.
func TestRoamScanBusy(t *testing.T) {
	for _, tt := range []struct {
		name string
		busy bool
	}{
		{"another program's scan", true},
		// What was found 10 s before our scan started is not from it.
		{"our scan", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				st, rd := startRoaming(t)
				rd.busy = tt.busy
				other := testBSS(otherAP, -40)
				other.seenAgo = 10 * time.Second
				rd.results = []*bss{testBSS(st.ap.addr, -75), other}
				st.events <- signalLow(-75)
				st.wantCalls(`scan [""]`)
				st.events <- scanDone
				if !tt.busy {
					st.wantCalls("scan ended")
					st.leave()
					return
				}
				st.wantExit("roaming to 02:00:00:00:00:02", causeAP)
				st.wantCalls("scan ended", "disconnect 3")
			})
		})
	}
}

// Another program's scan ended just before ours started:
// its end is not the end of ours.
func TestRoamScanNotOurs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, rd := startRoaming(t)
		rd.late = true
		rd.results = []*bss{testBSS(st.ap.addr, -75), testBSS(otherAP, -40)}
		st.events <- signalLow(-75)
		st.wantCalls(`scan [""]`)
		st.events <- scanDone
		st.wantCalls()

		st.events <- scanStarted
		st.events <- scanDone
		st.wantExit("roaming to 02:00:00:00:00:02", causeAP)
		st.wantCalls("scan ended", "disconnect 3")
	})
}

func TestRoamScanFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, _ := startRoaming(t)
		st.drv.fail[`scan [""]`] = unix.ENETDOWN
		st.events <- signalLow(-75)
		st.wantCalls(`scan [""]`)
		time.Sleep(roamScanInterval)
		st.wantCalls(`scan [""]`)
		st.leave()
	})
}

// A driver that cannot watch the signal goes without roaming.
func TestRoamNoCQM(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := newSessionTest(t)
		rd := &fakeRoamDriver{drv: st.drv, events: st.events}
		st.s.roam = &roaming{drv: rd, logf: t.Logf, ap: st.ap.addr, threshold: -60, choose: strongest}
		st.drv.fail["cqm -60 4"] = unix.EOPNOTSUPP
		st.start(t.Context())
		st.connected()
		st.frame(st.ap.message1())
		st.ap.receiveMessage2(st.lastSent())
		st.frame(st.ap.message3())
		st.wantCalls("send in clear", "send in clear", "pairwise key", "group key 1", "authorize", "cqm -60 4")
		st.events <- signalLow(-75)
		st.wantCalls()
		st.leave()
	})
}

// When the AP's beacons stop arriving, mac80211 tells us
// before it gives up on the AP.
func TestRoamBeaconLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, rd := startRoaming(t)
		// The kernel reports the signal a few beacons into every connection.
		st.events <- signalHigh(-50)
		// The AP is gone, and a weak one is all there is.
		rd.results = []*bss{testBSS(otherAP, -88)}
		st.events <- cqmEvent(func(ae *netlink.AttributeEncoder) {
			ae.Flag(unix.NL80211_ATTR_CQM_BEACON_LOSS_EVENT, true)
		})
		st.wantCalls(`scan [""]`)
		st.events <- scanDone
		st.wantExit("roaming to 02:00:00:00:00:02", causeAP)
	})
}

func TestRoamThresholdOn(t *testing.T) {
	for _, tt := range []struct {
		configured int
		freqMHz    uint32
		want       int
	}{
		{0, 2437, -70},
		{0, 5180, -76},
		{0, 5955, -76},
		{-60, 2437, -60},
		{-60, 5180, -66}, // one setting moves both
	} {
		cfg := Config{RoamThreshold: tt.configured}
		if got := cfg.roamThresholdOn(tt.freqMHz); got != tt.want {
			t.Errorf("RoamThreshold %d: roamThresholdOn(%d) = %d, want %d", tt.configured, tt.freqMHz, got, tt.want)
		}
	}
}

func TestRoamMinGain(t *testing.T) {
	for current, want := range map[int]int{-90: 1, -86: 1, -85: 2, -81: 2, -80: 3, -76: 3, -75: 4, -71: 4, -70: 5, -40: 5} {
		if got := roamMinGain(current); got != want {
			t.Errorf("roamMinGain(%d) = %d, want %d", current, got, want)
		}
	}
}

// The choice among scan results, with conn.chooseAP.
func TestRoamBetter(t *testing.T) {
	cur := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	third := net.HardwareAddr{2, 0, 0, 0, 0, 3}
	with := func(b *bss, change func(*bss)) *bss {
		change(b)
		return b
	}
	wpa3 := unhex(t, "30140100000fac040100000fac040100000fac08cc00")
	sae := func(b *bss) *bss {
		b.rsnes = [][]byte{wpa3}
		return b
	}
	for _, tt := range []struct {
		name     string
		signal   int // as the kernel reported it
		bsses    []*bss
		curSAE   bool // the connection uses SAE
		pskFirst bool // SAE kept failing before (see conn.saeFailures)
		avoid    net.HardwareAddr
		want     net.HardwareAddr
		wantLog  string
		notLog   string // must not be in the log
	}{
		{name: "a better AP", bsses: []*bss{testBSS(cur, -75), testBSS(otherAP, -60)}, want: otherAP},
		{name: "the best of them", bsses: []*bss{testBSS(cur, -75), testBSS(otherAP, -60), testBSS(third, -50)}, want: third},
		{name: "not better by enough", bsses: []*bss{testBSS(cur, -75), testBSS(otherAP, -72)}, wantLog: "has -72 dBm, the current one -75 dBm: staying"},
		{name: "none", bsses: []*bss{testBSS(cur, -75)}, wantLog: "no other AP of the network (current AP: -75 dBm); next scan in 1m0s"},
		{name: "another network's", bsses: []*bss{testBSS(cur, -75), with(testBSS(otherAP, -40), func(b *bss) { b.ssid = []byte("other") })}, wantLog: "no other AP"},
		{name: "an earlier scan's", bsses: []*bss{testBSS(cur, -75), with(testBSS(otherAP, -40), func(b *bss) { b.seenAgo = time.Minute })}, wantLog: "no other AP"},
		{name: "of unknown signal", bsses: []*bss{testBSS(cur, -75), with(testBSS(otherAP, 0), func(b *bss) { b.signal = math.MinInt32 })}, wantLog: "no other AP"},
		// The scan did not see our AP: the kernel's report counts.
		{name: "against the reported signal", signal: -80, bsses: []*bss{testBSS(otherAP, -75)}, want: otherAP},
		{name: "against the reported signal, not enough", signal: -70, bsses: []*bss{testBSS(otherAP, -66)}, wantLog: "staying"},
		{name: "against the scan's signal rather than the reported one", signal: -90, bsses: []*bss{testBSS(cur, -60), testBSS(otherAP, -58)}, wantLog: "staying"},
		// We cannot compare: no use scanning every 30 s.
		{name: "the current signal is unknown", bsses: []*bss{testBSS(otherAP, -40)}, wantLog: "the signal of the current AP is unknown; next scan in 1m0s"},
		// We would leave a working AP for it.
		{name: "one that failed recently", bsses: []*bss{testBSS(cur, -75), testBSS(otherAP, -40)}, avoid: otherAP, wantLog: "staying"},
		// The scan did not see our AP, so nothing compares the two but this.
		{name: "one that failed recently, while ours is gone", signal: -100, bsses: []*bss{testBSS(otherAP, -40)}, avoid: otherAP, wantLog: "has -40 dBm, the current one -100 dBm: staying"},
		// We joined ours with PSK. A new connection would take it again,
		// for the SAE that it offers by now, whatever the signals.
		{name: "ours offers SAE, the stronger one does not", bsses: []*bss{sae(testBSS(cur, -75)), testBSS(otherAP, -40)}, wantLog: "the current AP is a better choice than the best other one"},
		{name: "ours has SAE, the stronger one does not", curSAE: true, bsses: []*bss{sae(testBSS(cur, -75)), testBSS(otherAP, -40)}, wantLog: "weaker security than the current connection's, skipping"},
		// Not ours to judge: no AP of the network.
		{name: "ours has SAE, another network's has PSK", curSAE: true, bsses: []*bss{sae(testBSS(cur, -75)), with(testBSS(otherAP, -40), func(b *bss) { b.ssid = []byte("other") })}, wantLog: "no other AP", notLog: "weaker"},
		{name: "ours has SAE, and so has a stronger one", curSAE: true, bsses: []*bss{sae(testBSS(cur, -75)), testBSS(otherAP, -40), sae(testBSS(third, -50))}, want: third},
		// Three forged SAE failures make PSK the first choice for a new connection.
		// Ours shows that SAE works.
		{name: "ours has SAE, although PSK comes first", curSAE: true, pskFirst: true, bsses: []*bss{sae(testBSS(cur, -75)), testBSS(otherAP, -40)}, wantLog: "weaker security"},
		{name: "ours has SAE and is gone", curSAE: true, pskFirst: true, signal: -100, bsses: []*bss{testBSS(otherAP, -40)}, wantLog: "weaker security"},
		// A new connection would take the AP with SAE.
		{name: "ours has PSK, a weaker one SAE", bsses: []*bss{testBSS(cur, -60), sae(testBSS(otherAP, -65))}, wantLog: "staying"},
		{name: "ours has PSK, a stronger one SAE", bsses: []*bss{testBSS(cur, -75), sae(testBSS(otherAP, -65))}, want: otherAP},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var logged []string
			nw := &network{ssid: []byte("vibe")}
			c := &conn{network: nw, avoids: make(map[string]time.Time), logf: func(format string, args ...any) {
				logged = append(logged, fmt.Sprintf(format, args...))
			}}
			if tt.avoid != nil {
				c.avoids[string(tt.avoid)] = time.Now().Add(time.Minute)
			}
			can := capabilities{ciphers: []uint32{cipherCCMP, cipherBIPCMAC}, psk: true, sae: saeByUs, mfpOptional: true, pskFirst: tt.pskFirst}
			curAP := &candidate{bss: testBSS(cur, -75), nw: nw, n: &negotiation{akm: akmPSK}}
			if tt.curSAE {
				curAP.n = &negotiation{akm: akmSAE}
			}
			r := c.newRoaming(nil, curAP, func() capabilities { return can })
			r.signal = tt.signal
			got := r.better(tt.bsses, time.Second)
			if tt.want == nil && got != nil || tt.want != nil && (got == nil || !slices.Equal(got.bssid, tt.want)) {
				t.Errorf("better() = %+v, want %v", got, tt.want)
			}
			log := strings.Join(logged, "\n")
			if !strings.Contains(log, tt.wantLog) {
				t.Errorf("log %q, want %q in it", log, tt.wantLog)
			}
			if tt.notLog != "" && strings.Contains(log, tt.notLog) {
				t.Errorf("log %q, want no %q in it", log, tt.notLog)
			}
		})
	}
}

// The session that roams does not connect: the next attempt does,
// with the driver as it is then.
func TestRoamTarget(t *testing.T) {
	c := &conn{network: &network{ssid: []byte("vibe")}, logf: t.Logf}
	can := capabilities{ciphers: []uint32{cipherCCMP}, psk: true}
	if got := c.roamTarget(can); got != nil {
		t.Errorf("roamTarget() = %+v without a roam", got)
	}
	target := testBSS(otherAP, -40)
	c.roamTo = &candidate{bss: target}
	got := c.roamTarget(can)
	if got == nil || got.bss != target || got.n == nil || got.n.akm.name != "PSK" {
		t.Errorf("roamTarget() = %+v, want the AP, with PSK", got)
	}
	if c.roamTo != nil || c.roamTarget(can) != nil {
		t.Error("the AP to roam to is still set: the next attempt would not scan")
	}
	// E.g. a USB stick that came back as one that cannot do as much.
	c.roamTo = &candidate{bss: target}
	if got := c.roamTarget(capabilities{ciphers: []uint32{cipherCCMP}, noPSK: "for the test"}); got != nil {
		t.Errorf("roamTarget() = %+v, want none: we cannot connect to it", got)
	}
}

// After roaming, the state file has the channels
// on which the roaming scan saw the network's APs, the new AP's first.
func TestRoamRemembersChannels(t *testing.T) {
	at := func(b *bss, freqMHz uint32) *bss {
		b.freqMHz = freqMHz
		return b
	}
	cur := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	elsewhere := at(testBSS(net.HardwareAddr{2, 0, 0, 0, 0, 9}, -30), 5500)
	elsewhere.ssid = []byte("other")
	bsses := []*bss{
		at(testBSS(cur, -75), 2437),
		at(testBSS(thirdAP, -80), 5180),
		at(testBSS(otherAP, -60), 2462),
		elsewhere,
	}
	for _, tt := range []struct {
		name     string
		steering *btmRequest
	}{
		{name: "on our own"},
		{name: "as the AP asks", steering: &btmRequest{listed: true, candidates: []btmCandidate{{otherAP, 255}}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			nw := &network{ssid: []byte("vibe")}
			c := &conn{cfg: Config{StateFile: filepath.Join(t.TempDir(), "state.json")}, network: nw, logf: t.Logf}
			can := capabilities{ciphers: []uint32{cipherCCMP}, psk: true}
			curAP := &candidate{bss: bsses[0], nw: nw, n: &negotiation{akm: akmPSK}}
			r := c.newRoaming(nil, curAP, func() capabilities { return can })
			r.drv = &fakeRoamDriver{drv: &fakeDriver{}, results: bsses}
			r.weak, r.steering, r.scanning = true, tt.steering, new(newScanWait(time.Now(), true))
			to := r.scanEvent(unix.NL80211_CMD_NEW_SCAN_RESULTS)
			if to == nil {
				t.Fatal("scanEvent() = nil, want to roam")
			}

			c.finished(result{ap: cur, authorized: true, roamTo: to.cand})
			c.roamTo = to.cand
			c.rememberChannels(c.roamTarget(can))
			_, freqs, err := KnownChannels(c.cfg.StateFile)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff([]uint32{2462, 2437, 5180}, freqs); diff != "" {
				t.Errorf("channels mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// Roaming is no failure of the AP that we leave.
func TestFinishedRoam(t *testing.T) {
	c := &conn{network: &network{}, avoids: make(map[string]time.Time), logf: t.Logf}
	ap := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	c.finished(result{ap: ap, authorized: true, roamTo: &candidate{bss: testBSS(otherAP, -40)}})
	if len(c.avoids) != 0 {
		t.Errorf("avoids = %v after roaming, want none", c.avoids)
	}
}

// Renewing the pairwise key aborts the scan (see session.handleKey),
// which must not make us decline the AP's request to move, say.
func TestRoamScanAfterPTKRekey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, rd := startRoaming(t)
		rd.results = []*bss{testBSS(st.ap.addr, -74), testBSS(otherAP, -60)}
		st.events <- signalLow(-72)
		st.wantCalls(`scan [""]`)
		st.ap.anonce[1]++ // for another key
		st.frame(st.ap.message1())
		st.ap.receiveMessage2(st.lastSent())
		st.frame(st.ap.message3())
		st.wantCalls("send", "abort scan", "send", "pairwise key")
		st.events <- event{cmd: unix.NL80211_CMD_SCAN_ABORTED}
		st.wantCalls("scan ended", `scan [""]`)
		st.events <- scanDone
		st.wantExit("roaming to 02:00:00:00:00:02", causeAP)
	})
}
