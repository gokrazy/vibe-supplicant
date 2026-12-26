package supplicant

import (
	"bytes"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/sys/unix"
)

// xyguestBTMRequest is the body of a BTM request
// that a dual-band AP sent every 30 s to a station on its 2.4 GHz BSS
// (fa:9f:c2:69:66:97), before it disconnected the station
// 90 s after the association (captured on 2026-12-21).
// It lists one candidate, its 5 GHz BSS on channel 36, with preference 255.
var xyguestBTMRequest = mustHex("0a070103" + "0000" + "ff" +
	"3415" + "fe9fc2696696" + "1f000000" + "01" + "24" + "09" + "0603000000" + "0301ff")

func neighborReport(bssid net.HardwareAddr, subelements ...byte) []byte {
	body := append(bytes.Clone(bssid), 0, 0, 0, 0, 115, 36, 9)
	body = append(body, subelements...)
	return append([]byte{elemNeighborReport, byte(len(body))}, body...)
}

func TestParseBTMRequest(t *testing.T) {
	a := net.HardwareAddr{2, 0, 0, 0, 0, 0xa}
	b := net.HardwareAddr{2, 0, 0, 0, 0, 0xb}
	c := net.HardwareAddr{2, 0, 0, 0, 0, 0xc}
	header := func(mode byte) []byte { return []byte{categoryWNM, wnmActionBTMRequest, 9, mode, 0, 0, 0xff} }
	pref := func(p byte) []byte { return []byte{subelemCandidatePreference, 1, p} }
	for _, tt := range []struct {
		name string
		body []byte
		want *btmRequest
	}{
		{
			name: "xyguest",
			body: xyguestBTMRequest,
			want: &btmRequest{token: 1, listed: true, candidates: []btmCandidate{
				{bssid: net.HardwareAddr{0xfe, 0x9f, 0xc2, 0x69, 0x66, 0x96}, preference: 255},
			}},
		},
		{
			name: "no list: any other AP",
			body: header(0),
			want: &btmRequest{token: 9},
		},
		{
			name: "by preference, the excluded one left out, the AP's order kept",
			body: bytes.Join([][]byte{
				header(btmModeCandidates),
				neighborReport(a, pref(1)...),
				neighborReport(b, pref(0)...),
				{elemSSID, 1, 'x'}, // not a candidate
				neighborReport(c, pref(200)...),
				neighborReport(b), // no preference
			}, nil),
			want: &btmRequest{token: 9, listed: true, candidates: []btmCandidate{
				{bssid: c, preference: 200},
				{bssid: a, preference: 1},
				{bssid: b, preference: 1},
			}},
		},
		{
			name: "all excluded",
			body: append(header(btmModeCandidates), neighborReport(a, pref(0)...)...),
			want: &btmRequest{token: 9, listed: true},
		},
		{
			name: "after the BSS Termination Duration and the Session Information URL",
			body: bytes.Join([][]byte{
				header(btmModeCandidates | btmModeTermination | btmModeESSDisassoc),
				{4, 10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10},
				{3, 'u', 'r', 'l'},
				neighborReport(a, pref(7)...),
			}, nil),
			want: &btmRequest{token: 9, listed: true, candidates: []btmCandidate{{bssid: a, preference: 7}}},
		},
		{name: "SA Query", body: []byte{categorySAQuery, saQueryActionRequest, 1, 2, 3, 4, 5}},
		{name: "BTM response", body: []byte{categoryWNM, wnmActionBTMResponse, 1, 0, 0, 0, 0}},
		{name: "truncated", body: header(0)[:6]},
		{name: "termination truncated", body: append(header(btmModeTermination), 4, 10, 1)},
		{name: "URL truncated", body: append(header(btmModeESSDisassoc), 5, 'u')},
		{name: "neighbor report truncated", body: append(header(btmModeCandidates), elemNeighborReport, 3, 1, 2, 3)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseBTMRequest(tt.body)
			if tt.want == nil {
				if err == nil {
					t.Fatalf("parseBTMRequest(%x) = %+v, want an error", tt.body, got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, got, cmp.AllowUnexported(btmRequest{}, btmCandidate{})); diff != "" {
				t.Errorf("parseBTMRequest: diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestBTMResponse(t *testing.T) {
	ap := net.HardwareAddr{2, 0, 0, 0, 0, 0}
	own := net.HardwareAddr{2, 0, 0, 0, 1, 0}
	target := net.HardwareAddr{2, 0, 0, 0, 0, 2}
	header := mustHex("d0000000" + "020000000000" + "020000000100" + "020000000000" + "0000")
	if got, want := btmResponse(ap, own, 5, btmAccept, target), append(bytes.Clone(header), mustHex("0a0805"+"00"+"00"+"020000000002")...); !bytes.Equal(got, want) {
		t.Errorf("btmResponse(accept) = %x, want %x", got, want)
	}
	if got, want := btmResponse(ap, own, 5, btmRejectNoCandidates, nil), append(bytes.Clone(header), mustHex("0a0805"+"07"+"00")...); !bytes.Equal(got, want) {
		t.Errorf("btmResponse(reject) = %x, want %x", got, want)
	}
}

func TestExtCapaElement(t *testing.T) {
	for _, tt := range []struct {
		driver, want []byte
	}{
		// mac80211 with iwlwifi: extended channel switching, operating mode notification.
		{mustHex("0400000000000040"), mustHex("7f08" + "0400080000000040")},
		{nil, mustHex("7f03" + "000008")},
		{mustHex("ff"), mustHex("7f03" + "ff0008")},
	} {
		if got := extCapaElement(tt.driver); !bytes.Equal(got, tt.want) {
			t.Errorf("extCapaElement(%x) = %x, want %x", tt.driver, got, tt.want)
		}
	}
}

// btmRequest delivers the AP's BTM request, with token 1,
// from src, that lists candidates with the preferences given.
func (st *sessionTest) btmRequest(src net.HardwareAddr, candidates ...btmCandidate) {
	body := []byte{categoryWNM, wnmActionBTMRequest, 1, 0, 0, 0, 0xff}
	if len(candidates) > 0 {
		body[3] = btmModeCandidates
	}
	for _, c := range candidates {
		body = append(body, neighborReport(c.bssid, subelemCandidatePreference, 1, byte(c.preference))...)
	}
	st.events <- event{cmd: unix.NL80211_CMD_FRAME, attrs: attrs{
		unix.NL80211_ATTR_FRAME: st.mgmtFrame(frameControlAction, src, body...),
	}}
}

// wantBTMResponse checks the last frame we sent: our answer, with status,
// and with btmAccept, target.
func (st *sessionTest) wantBTMResponse(status byte, target net.HardwareAddr) {
	st.t.Helper()
	synctest.Wait()
	st.drv.mu.Lock()
	defer st.drv.mu.Unlock()
	if len(st.drv.frames) == 0 {
		st.t.Fatal("no BTM response sent")
	}
	got := st.drv.frames[len(st.drv.frames)-1]
	if want := btmResponse(st.ap.addr, st.ap.sta, 1, status, target); !bytes.Equal(got, want) {
		st.t.Fatalf("BTM response = %x, want %x", got, want)
	}
}

var thirdAP = net.HardwareAddr{2, 0, 0, 0, 0, 3}

// The AP asks us to move to the AP it prefers most, though its signal
// is weaker than another candidate's: we go where it asks.
func TestSteer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, rd := startRoaming(t)
		// Nothing to look for in a request from anyone else.
		st.btmRequest(thirdAP, btmCandidate{otherAP, 255})
		st.wantCalls()

		rd.results = []*bss{testBSS(st.ap.addr, -50), testBSS(otherAP, -68), testBSS(thirdAP, -40)}
		st.btmRequest(st.ap.addr, btmCandidate{thirdAP, 10}, btmCandidate{otherAP, 255})
		st.wantCalls(`scan [""]`)
		st.events <- scanDone
		st.wantExit("roaming to 02:00:00:00:00:02 (5180 MHz, signal -68 dBm), as the AP asks", causeAP)
		st.wantCalls("scan ended", "frame", "disconnect 3")
		st.wantBTMResponse(btmAccept, otherAP)
	})
}

// Among candidates of the same preference, we choose by our own rules
// (see conn.chooseAP), and a candidate that failed recently is none:
// the next preference's is.
func TestSteerPreferences(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, rd := startRoaming(t)
		fourthAP := net.HardwareAddr{2, 0, 0, 0, 0, 4}
		failed := net.HardwareAddr{2, 0, 0, 0, 0, 5}
		st.s.roam.choose = func(bsses []*bss, maxAge time.Duration) *candidate {
			cand := strongest(bsses, maxAge)
			if cand != nil {
				cand.avoided = bytes.Equal(cand.bssid, failed)
			}
			return cand
		}
		rd.results = []*bss{testBSS(st.ap.addr, -50), testBSS(otherAP, -60), testBSS(thirdAP, -55), testBSS(fourthAP, -40), testBSS(failed, -30)}
		st.btmRequest(st.ap.addr,
			btmCandidate{failed, 255},
			btmCandidate{otherAP, 100}, btmCandidate{thirdAP, 100},
			btmCandidate{fourthAP, 1})
		st.wantCalls(`scan [""]`)
		st.events <- scanDone
		st.wantExit("roaming to 02:00:00:00:00:03", causeAP)
		st.wantCalls("scan ended", "frame", "disconnect 3")
		st.wantBTMResponse(btmAccept, thirdAP)
	})
}

// Without a list, the AP asks us to move to any other AP of the network.
func TestSteerAnywhere(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, rd := startRoaming(t)
		rd.results = []*bss{testBSS(st.ap.addr, -40), testBSS(otherAP, -75)}
		st.btmRequest(st.ap.addr)
		st.wantCalls(`scan [""]`)
		st.events <- scanDone
		st.wantExit("roaming to 02:00:00:00:00:02", causeAP)
		st.wantCalls("scan ended", "frame", "disconnect 3")
		st.wantBTMResponse(btmAccept, otherAP)
	})
}

// When we find none of the APs the AP asks us to move to,
// or the scan fails, we decline and stay.
func TestSteerDecline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, rd := startRoaming(t)
		rd.results = []*bss{testBSS(st.ap.addr, -50), testBSS(thirdAP, -40)}
		st.btmRequest(st.ap.addr, btmCandidate{otherAP, 255})
		st.wantCalls(`scan [""]`)
		st.events <- scanDone
		st.wantCalls("scan ended", "frame")
		st.wantBTMResponse(btmRejectNoCandidates, nil)

		st.btmRequest(st.ap.addr, btmCandidate{otherAP, 255})
		st.wantCalls(`scan [""]`)
		st.events <- event{cmd: unix.NL80211_CMD_SCAN_ABORTED}
		st.wantCalls("scan ended", "frame")
		st.wantBTMResponse(btmRejectNoCandidates, nil)

		// The AP listed only APs it excludes.
		st.btmRequest(st.ap.addr, btmCandidate{otherAP, 0})
		st.wantCalls(`scan [""]`)
		st.events <- scanDone
		st.wantCalls("scan ended", "frame")
		st.wantBTMResponse(btmRejectNoCandidates, nil)
		st.leave()
	})
}

// A request that arrives while we scan for a weak signal
// waits for that scan; the AP's choice comes before ours.
func TestSteerWhileRoaming(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, rd := startRoaming(t)
		rd.results = []*bss{testBSS(st.ap.addr, -75), testBSS(otherAP, -72), testBSS(thirdAP, -40)}
		st.events <- signalLow(-75)
		st.wantCalls(`scan [""]`)
		st.btmRequest(st.ap.addr, btmCandidate{otherAP, 255})
		st.wantCalls()
		st.events <- scanDone
		st.wantExit("roaming to 02:00:00:00:00:02", causeAP)
		st.wantCalls("scan ended", "frame", "disconnect 3")
		st.wantBTMResponse(btmAccept, otherAP)
	})
}

// After the AP asked us to move, roaming does not take us back to it.
func TestRoamNotBackToSteeredFrom(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, rd := startRoaming(t)
		st.s.roam.steeredFrom = otherAP
		rd.results = []*bss{testBSS(st.ap.addr, -75), testBSS(otherAP, -40), testBSS(thirdAP, -60)}
		st.events <- signalLow(-75)
		st.wantCalls(`scan [""]`)
		st.events <- scanDone
		st.wantExit("roaming to 02:00:00:00:00:03", causeAP)
	})
}

// The next connection, to the AP we were asked to move to,
// remembers which AP asked; any other ending forgets it.
func TestFinishedSteered(t *testing.T) {
	c := &conn{network: &network{}, avoids: make(map[string]time.Time), logf: t.Logf}
	ap := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	c.finished(result{ap: ap, authorized: true, roamTo: &candidate{bss: testBSS(otherAP, -40)}, steered: true})
	if !bytes.Equal(c.steeredFrom, ap) {
		t.Errorf("steeredFrom = %v, want %v", c.steeredFrom, ap)
	}
	c.finished(result{ap: otherAP, authorized: true, lasted: true})
	if c.steeredFrom != nil {
		t.Errorf("steeredFrom = %v after a connection ended, want none", c.steeredFrom)
	}
	c.finished(result{ap: ap, authorized: true, roamTo: &candidate{bss: testBSS(otherAP, -40)}})
	if c.steeredFrom != nil {
		t.Errorf("steeredFrom = %v after roaming on our own, want none", c.steeredFrom)
	}
}
