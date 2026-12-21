package supplicant

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
)

// BSS Transition Management (IEEE 802.11-2020):
// an AP asks a station to move to other APs of the network,
// listing them with a preference each (a BTM request),
// and the station answers whether it goes, and where (a BTM response).
// APs use it to steer stations to another band, or away from a busy AP.
//
// The frames are WNM action frames.
// A request's body is the category, the action, a dialog token,
// the request mode, the disassociation timer (2 octets),
// the validity interval, a BSS Termination Duration subelement
// if the request mode says so, a Session Information URL
// (length and URL) if the request mode says so,
// and the candidate list: Neighbor Report elements.
const (
	categoryWNM          = 10
	wnmActionBTMRequest  = 7
	wnmActionBTMResponse = 8

	btmModeCandidates  = 1 << 0 // Preferred Candidate List Included
	btmModeTermination = 1 << 3 // BSS Termination Included
	btmModeESSDisassoc = 1 << 4 // ESS Disassociation Imminent

	btmTerminationLen = 2 + 8 + 2 // subelement ID and length, TSF, duration

	// Status codes of a BTM response.
	btmAccept             = 0
	btmRejectNoCandidates = 7 // "no suitable BSS transition candidates"

	// A Neighbor Report element has the BSSID, the BSSID Information
	// (4 octets), the operating class, the channel and the PHY type,
	// then subelements, of which one is the candidate's preference.
	elemNeighborReport         = 52
	neighborReportLen          = 6 + 4 + 1 + 1 + 1
	subelemCandidatePreference = 3
)

// btmRequest is an AP's BTM request.
type btmRequest struct {
	token byte
	// listed: the AP lists the APs that it asks us to move to,
	// in candidates, the ones it prefers most first.
	// Otherwise, it asks us to move to any other AP of the network.
	// A list may end up empty: the AP excluded all it listed.
	listed     bool
	candidates []btmCandidate
}

type btmCandidate struct {
	bssid net.HardwareAddr
	// preference is from 1 to 255; 0 would mean "not this one",
	// and such entries are not among btmRequest.candidates.
	// A candidate without a preference gets 1.
	preference int
}

// parseBTMRequest parses the body of an action frame (see mgmtFrameFrom)
// if it is a BTM request.
func parseBTMRequest(body []byte) (*btmRequest, error) {
	if len(body) < 7 || body[0] != categoryWNM || body[1] != wnmActionBTMRequest {
		return nil, errors.New("not a BTM request")
	}
	req := &btmRequest{token: body[2]}
	mode := body[3]
	b := body[7:]
	if mode&btmModeTermination != 0 {
		if len(b) < btmTerminationLen {
			return nil, errors.New("BTM request: BSS Termination Duration truncated")
		}
		b = b[btmTerminationLen:]
	}
	if mode&btmModeESSDisassoc != 0 {
		if len(b) < 1 || len(b) < 1+int(b[0]) {
			return nil, errors.New("BTM request: Session Information URL truncated")
		}
		b = b[1+int(b[0]):]
	}
	if mode&btmModeCandidates == 0 {
		return req, nil
	}
	req.listed = true
	for e := range elements(b) {
		if e.id != elemNeighborReport {
			continue
		}
		if len(e.body) < neighborReportLen {
			return nil, errors.New("BTM request: Neighbor Report element truncated")
		}
		c := btmCandidate{bssid: net.HardwareAddr(e.body[:6]), preference: 1}
		for sub := range elements(e.body[neighborReportLen:]) {
			if sub.id == subelemCandidatePreference && len(sub.body) == 1 {
				c.preference = int(sub.body[0])
			}
		}
		if c.preference > 0 {
			req.candidates = append(req.candidates, c)
		}
	}
	// Stable: of two candidates with the same preference,
	// the AP listed the one first that it prefers.
	slices.SortStableFunc(req.candidates, func(a, b btmCandidate) int { return cmp.Compare(b.preference, a.preference) })
	return req, nil
}

func (r *btmRequest) String() string {
	switch {
	case !r.listed:
		return "to move to another AP"
	case len(r.candidates) == 0:
		return "to move, but excludes all APs it lists"
	}
	var cs []string
	for _, c := range r.candidates {
		cs = append(cs, fmt.Sprintf("%v (preference %d)", c.bssid, c.preference))
	}
	return "to move to " + strings.Join(cs, ", ")
}

// btmResponse returns our answer to the AP's request with token,
// from own to ap: status, and with btmAccept, the AP we move to.
func btmResponse(ap, own net.HardwareAddr, token, status byte, target net.HardwareAddr) []byte {
	b := binary.LittleEndian.AppendUint16(nil, frameControlAction)
	b = append(b, 0, 0) // duration: the driver fills it in
	b = append(append(append(b, ap...), own...), ap...)
	b = append(b, 0, 0) // sequence control: likewise
	// BSS Termination Delay: we do not ask the AP to wait.
	b = append(b, categoryWNM, wnmActionBTMResponse, token, status, 0)
	if status == btmAccept {
		b = append(b, target...)
	}
	return b
}

// extCapaBSSTransition is the bit of the Extended Capabilities element
// that says a station takes part in BSS Transition Management.
const (
	elemExtCapa          = 127
	extCapaBSSTransition = 19
)

// extCapaElement returns an Extended Capabilities element
// with the driver's bits (NL80211_ATTR_EXT_CAPA) and BSS Transition.
// cfg80211 sends ours instead of the driver's, not merged with it
// (cfg80211_sme_get_conn_ies), like wpa_supplicant's.
func extCapaElement(driver []byte) []byte {
	capa := make([]byte, max(len(driver), extCapaBSSTransition/8+1))
	copy(capa, driver)
	capa[extCapaBSSTransition/8] |= 1 << (extCapaBSSTransition % 8)
	return append([]byte{elemExtCapa, byte(len(capa))}, capa...)
}
