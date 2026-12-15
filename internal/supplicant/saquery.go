package supplicant

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

// With management frame protection, the kernel ignores unprotected
// deauthentication and disassociation frames, which anyone could have sent,
// and only tells us about them.
// But the AP might have sent one because it really lost our association,
// e.g. because it restarted.
// The SA Query procedure (IEEE 802.11-2020, 11.13) finds out:
// we ask the AP, protected, whether it still knows us.
// If it does not answer in time, we reconnect.
//
// Like wpa_supplicant, we only ask in reaction to what such an AP sends:
// a frame from the AP's address with reason code 6 or 7
// (it received a frame from a station it does not know),
// and at most every 10 seconds.
// Otherwise, a flood of forged frames would make us flood the AP with queries.

// The defaults of dot11AssociationSAQueryRetryTimeout
// and dot11AssociationSAQueryMaximumTimeout (IEEE 802.11-2020, Annex C).
// They make five requests at most.
const (
	tu                  = 1024 * time.Microsecond // a time unit
	saQueryRetryTimeout = 201 * tu
	saQueryMaxTimeout   = 1000 * tu

	saQueryMinInterval = 10 * time.Second // from wpa_supplicant
)

// A management frame (IEEE 802.11-2020, 9.3.3) starts with frame control,
// duration, three addresses (destination, source, BSSID) and sequence control.
// The body of an action frame starts with its category and action;
// an SA Query's transaction ID follows (9.6.9).
const (
	frameControlAction = 0x00d0 // management frame, subtype action
	mgmtHeaderLen      = 2 + 2 + 3*6 + 2
	sourceAddrOffset   = 2 + 2 + 6

	categorySAQuery       = 8
	saQueryActionRequest  = 0
	saQueryActionResponse = 1
)

// mgmtFrameFrom returns the body of a management frame if ap sent it.
func mgmtFrameFrom(frame []byte, ap net.HardwareAddr) (body []byte, ok bool) {
	if len(frame) < mgmtHeaderLen || !bytes.Equal(frame[sourceAddrOffset:sourceAddrOffset+6], ap) {
		return nil, false
	}
	return frame[mgmtHeaderLen:], true
}

// saQuery is one SA Query procedure.
type saQuery struct {
	// Each request has a new transaction ID.
	// Like for wpa_supplicant, an answer to any of them counts.
	ids [][2]byte
}

// request returns the next SA Query request, from own to ap.
func (q *saQuery) request(ap, own net.HardwareAddr) []byte {
	var id [2]byte
	rand.Read(id[:])
	q.ids = append(q.ids, id)
	b := binary.LittleEndian.AppendUint16(nil, frameControlAction)
	b = append(b, 0, 0) // duration: the driver fills it in
	b = append(append(append(b, ap...), own...), ap...)
	b = append(b, 0, 0) // sequence control: likewise
	return append(b, categorySAQuery, saQueryActionRequest, id[0], id[1])
}

// answeredBy reports whether frame is ap's response to one of q's requests.
// The kernel passes on such frames only if they were protected.
func (q *saQuery) answeredBy(frame []byte, ap net.HardwareAddr) bool {
	body, ok := mgmtFrameFrom(frame, ap)
	return ok && slices.ContainsFunc(q.ids, func(id [2]byte) bool {
		return bytes.HasPrefix(body, []byte{categorySAQuery, saQueryActionResponse, id[0], id[1]})
	})
}

// lostUs reports whether ev, an unprotected deauthentication
// or disassociation that the kernel ignored,
// is what an AP sends that lost our association.
func (s *session) lostUs(ev event) bool {
	// The body of both is the reason code (9.3.3.12, 9.3.3.5).
	body, ok := mgmtFrameFrom(ev.attrs[unix.NL80211_ATTR_FRAME], s.ap)
	if !ok || len(body) < 2 {
		return false
	}
	reason := binary.LittleEndian.Uint16(body)
	return reason == reasonClass2FromNonauth || reason == reasonClass3FromNonassoc
}

// askAP asks the AP, protected, whether it still knows us:
// a request every saQueryRetryTimeout, until the AP answers any of them,
// or until saQueryMaxTimeout has passed, which ends the connection.
// Meanwhile, the connection goes on.
func (s *session) askAP() error {
	s.logf("unprotected deauthentication from %v: asking the AP whether it still knows us (SA query)", s.ap)
	var q saQuery
	deadline := time.Now().Add(saQueryMaxTimeout)
	for !time.Now().After(deadline) {
		// If sending fails, the next request goes out anyway:
		// the AP's answer decides, or its absence.
		if err := s.drv.sendFrame(q.request(s.ap, s.hs.spa)); err != nil {
			s.logf("sending SA query: %v", err)
		}
		retry := time.Now().Add(saQueryRetryTimeout)
		for {
			ev, err := s.next(retry)
			if err == errDeadline {
				break
			}
			if err != nil {
				return err
			}
			if ev.cmd == unix.NL80211_CMD_FRAME && q.answeredBy(ev.attrs[unix.NL80211_ATTR_FRAME], s.ap) {
				s.logf("the AP answered our SA query: it still knows us")
				return nil
			}
			if err := s.whileConnected(ev); err != nil {
				return err
			}
		}
	}
	return leave(reasonDeauthLeaving, errors.New("the AP did not answer our SA query: it no longer knows us"))
}
