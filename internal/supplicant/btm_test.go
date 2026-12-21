package supplicant

import (
	"bytes"
	"net"
	"testing"

	"github.com/google/go-cmp/cmp"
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
