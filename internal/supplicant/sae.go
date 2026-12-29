package supplicant

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/gokrazy/vibe-supplicant/internal/sae"
	"golang.org/x/sys/unix"
)

// newSAE starts SAE with the AP: it derives the password element,
// which takes a moment, and computes our commit.
func (c *conn) newSAE(j *joining) (*sae.Exchange, error) {
	var named uint32
	if j.n.akm == akmSAEExtKey {
		named = j.n.akm.suite
	}
	x, err := sae.New(sae.Config{
		SSID:     c.ssid,
		Password: c.password,
		Own:      j.own,
		AP:       j.addr(),
		H2E:      j.n.h2e,
		AKM:      named,
		External: j.n.external,
	})
	return x, local(err)
}

// joinWithSAE runs SAE with the AP, which has our commit (see conn.join),
// and associates.
//
// Until we are associated, NL80211_CMD_DISCONNECT does nothing:
// to the kernel, we are not connected (cfg80211_disconnect),
// and it would go on retransmitting our last frame until its own timeout.
// NL80211_CMD_DEAUTHENTICATE ends an authentication or an association.
// After the kernel's own verdict, there is nothing to end.
func (s *session) joinWithSAE(deadline time.Time) (early *event, err error) {
	if err = s.authenticateSAE(deadline); err == nil {
		s.logf("authenticated with SAE, associating")
		early, err = s.associate(deadline)
	}
	e, ok := errors.AsType[*ending](err)
	if !ok {
		return early, err // nil, or the verdict
	}
	if err := s.drv.deauthenticate(s.ap, e.reason); err != nil {
		return nil, local(fmt.Errorf("%w (and ending the authentication failed: %v)", e.err, err))
	}
	return nil, saeCause(e.err)
}

// saeCause marks a failure of SAE that a wrong password explains.
func saeCause(err error) error {
	if errors.Is(err, sae.ErrPassword) {
		return withCause(causeCredentials, err)
	}
	return err
}

func (s *session) authenticateSAE(deadline time.Time) error {
	for {
		ev, err := s.next(deadline)
		switch {
		case err == errDeadline:
			return leave(reasonUnspecified, s.sae.TimedOut())
		case err != nil:
			return err
		case ev.cmd != unix.NL80211_CMD_AUTHENTICATE:
			continue
		case ev.attrs[unix.NL80211_ATTR_TIMED_OUT] != nil:
			// The kernel gave up retransmitting our frame.
			return leave(reasonUnspecified, s.sae.TimedOut())
		}
		reply, done, err := s.sae.Handle(ev.attrs[unix.NL80211_ATTR_FRAME])
		switch _, ignored := errors.AsType[*sae.Ignored](err); {
		case ignored:
			s.logIgnored("authentication", err)
		case err != nil:
			return leave(reasonUnspecified, err)
		case reply != nil:
			// mac80211 retransmits it.
			if err := s.drv.authenticate(s.join, reply); err != nil {
				return leave(reasonUnspecified, local(err))
			}
		case done:
			pmk := s.sae.PMK()
			s.hs.pmk = pmk[:]
			return nil
		}
	}
}

// associate asks the kernel to associate with the AP we authenticated with,
// and waits for the result.
func (s *session) associate(deadline time.Time) (early *event, err error) {
	if err := s.drv.associate(s.join); err != nil {
		return nil, leave(reasonUnspecified, local(err))
	}
	for {
		ev, err := s.next(deadline)
		switch {
		case err == errDeadline:
			return nil, leave(reasonUnspecified, errors.New("the association did not complete in time"))
		case err != nil:
			return nil, err
		case ev.frame != nil:
			early = &ev
		case ev.cmd == unix.NL80211_CMD_CONNECT:
			return early, s.associated(ev)
		case ev.cmd == unix.NL80211_CMD_ASSOCIATE && ev.attrs[unix.NL80211_ATTR_TIMED_OUT] != nil:
			// The kernel reports the AP's answer as NL80211_CMD_CONNECT, too,
			// but the lack of one only like this.
			return nil, errors.New("the association timed out")
		case ev.cmd == unix.NL80211_CMD_DEAUTHENTICATE:
			// Likewise.
			if reason, ok := s.deauthenticatedBy(ev); ok {
				return nil, fmt.Errorf("deauthenticated by the AP while associating, reason: %v", reason)
			}
		}
	}
}

// deauthenticatedBy returns the reason of a deauthentication by our AP.
// The event also reports the frames we send.
func (s *session) deauthenticatedBy(ev event) (reasonCode, bool) {
	body, ok := mgmtFrameFrom(ev.attrs[unix.NL80211_ATTR_FRAME], s.ap)
	if !ok || len(body) < 2 {
		return 0, false
	}
	return reasonCode(binary.LittleEndian.Uint16(body)), true
}

const (
	frameControlAuth = 0x00b0 // management frame, subtype authentication
	authAlgSAE       = 3      // authentication algorithm number

	statusUnspecifiedFailure = 1 // what we tell the driver when SAE failed, like wpa_supplicant
)

// Retransmission of our SAE frames with SAE for the firmware.
// hostapd answers within milliseconds, and retransmits its own frames
// every second (dot11RSNASAERetransPeriod): the interval is borrowed from it.
// The number of transmissions is arbitrary,
// and ends SAE well before handshakeTimeout.
const (
	saeRetransmitInterval = time.Second
	maxSAETransmissions   = 5 // of each frame
)

// joinWithSAEForFirmware does SAE for the firmware of a FullMAC driver
// (external authentication, negotiation.external)
// whenever the driver asks for it, until the firmware has associated.
// It differs from SAE with a mac80211 driver in how the frames travel,
// and in who retransmits them:
//
//   - We connect with NL80211_CMD_CONNECT, and the driver asks us to do SAE
//     with an NL80211_CMD_EXTERNAL_AUTH event,
//     once the firmware has chosen the AP.
//     brcmfmac pauses the association until we report the result
//     (brcmf_notify_start_auth). It may ask again: we start over.
//     So this is a loop over what happens, not a sequence.
//   - Our SAE frames go out as management frames (sendSAE),
//     the AP's arrive as NL80211_CMD_FRAME events (see nl80211.listen).
//   - Neither the driver nor the kernel retransmits our frames:
//     we do, until the AP answers.
//     That covers a lost commit, and a lost confirm of ours:
//     the AP goes on retransmitting its commit, which we ignore,
//     and we go on sending our confirm until the AP's arrives.
//     If the AP's confirm is lost, the AP does not answer ours again:
//     we start over once, with a new commit.
//   - Once the AP confirmed, we tell the driver, the firmware associates,
//     and the 4-way handshake follows with the PMK from SAE.
//   - If SAE fails, we tell the driver that, too, like wpa_supplicant
//     (sme_send_external_auth_status): brcmfmac passes it on to the firmware,
//     which otherwise goes on waiting for our result.
func (s *session) joinWithSAEForFirmware(deadline time.Time) (early *event, err error) {
	var (
		asked  bool      // the driver asked for SAE
		last   []byte    // our last SAE message…
		sent   int       // …how often we sent it…
		resend time.Time // …and when to send it again (zero: not)
		// restarted: we started over once, after the AP left our confirm unanswered;
		// unanswered is why, which counts if the new exchange gets no further.
		restarted  bool
		unanswered error
	)
	// failed ends the attempt after SAE failed, and tells the driver.
	failed := func(err error) error {
		if err := s.drv.externalAuthDone(s.join, statusUnspecifiedFailure); err != nil {
			s.logf("telling the driver that SAE failed: %v", err)
		}
		return leave(reasonUnspecified, saeCause(err))
	}
	transmit := func() error {
		sent++
		resend = time.Now().Add(saeRetransmitInterval)
		if err := s.drv.sendSAE(s.join, last); err != nil {
			return failed(local(err))
		}
		return nil
	}
	for {
		wake := deadline
		if !resend.IsZero() && resend.Before(deadline) {
			wake = resend
		}
		ev, err := s.next(wake)
		switch {
		case err == errDeadline && wake != deadline && sent < maxSAETransmissions:
			if err := transmit(); err != nil {
				return nil, err
			}
		case err == errDeadline && wake != deadline && !restarted && binary.LittleEndian.Uint16(last) == 2:
			// Our confirm went unanswered. If the AP accepted it
			// and its own confirm got lost, hostapd answers no confirm again:
			// one like ours it ignores, and it can no longer verify another
			// (handle_auth_sae, sae_accept_sta). A new commit starts over.
			s.logf("%v did not confirm: starting over", s.ap)
			unanswered = s.sae.TimedOut()
			if s.sae, err = s.newSAE(); err != nil {
				return nil, failed(err)
			}
			restarted, last, sent = true, s.sae.Commit(), 0
			if err := transmit(); err != nil {
				return nil, err
			}
		case err == errDeadline && s.sae != nil:
			err := s.sae.TimedOut()
			if unanswered != nil && !errors.Is(err, sae.ErrPassword) {
				err = unanswered
			}
			return nil, failed(err)
		case err == errDeadline && !asked:
			return nil, leave(reasonUnspecified, errors.New("the driver did not ask us to do SAE in time"))
		case err == errDeadline:
			return nil, leave(reasonUnspecified, errors.New("the association did not complete in time"))
		case err != nil:
			return nil, err
		case ev.frame != nil:
			early = &ev
		case ev.cmd == unix.NL80211_CMD_CONNECT:
			return early, s.associated(ev)

		case ev.cmd == unix.NL80211_CMD_EXTERNAL_AUTH:
			action, _ := ev.attrs.uint32(unix.NL80211_ATTR_EXTERNAL_AUTH_ACTION)
			bssid := net.HardwareAddr(ev.attrs[unix.NL80211_ATTR_BSSID])
			switch {
			case action == unix.NL80211_EXTERNAL_AUTH_ABORT:
				return nil, leave(reasonUnspecified, fmt.Errorf("the driver aborted SAE with %v", bssid))
			case action != unix.NL80211_EXTERNAL_AUTH_START:
				return nil, leave(reasonUnspecified, fmt.Errorf("the driver asked for SAE with action %d", action))
			case !bytes.Equal(bssid, s.ap):
				// The firmware chose another AP of the network:
				// the handshake expects the RSN element of ours.
				return nil, leave(reasonUnspecified, fmt.Errorf("the driver asked for SAE with %v, not with %v", bssid, s.ap))
			}
			// A repeated request starts over, with new random numbers.
			if s.sae, err = s.newSAE(); err != nil {
				return nil, leave(reasonUnspecified, err)
			}
			if asked {
				s.logf("the driver asks again for SAE with %v: starting over", s.ap)
			} else {
				s.logf("the driver asks us to do SAE with %v", s.ap)
			}
			asked, last, sent, restarted, unanswered = true, s.sae.Commit(), 0, false, nil
			if err := transmit(); err != nil {
				return nil, err
			}

		case ev.cmd == unix.NL80211_CMD_FRAME && s.sae != nil && sae.IsAuthFrame(ev.attrs[unix.NL80211_ATTR_FRAME]):
			reply, done, err := s.sae.Handle(ev.attrs[unix.NL80211_ATTR_FRAME])
			switch _, ignored := errors.AsType[*sae.Ignored](err); {
			case ignored:
				s.logIgnored("authentication", err)
			case err != nil:
				return nil, failed(err)
			case reply != nil:
				last, sent = reply, 0
				if err := transmit(); err != nil {
					return nil, err
				}
			case done:
				pmk := s.sae.PMK()
				s.hs.pmk = pmk[:]
				s.sae, resend = nil, time.Time{}
				s.logf("authenticated with SAE, the firmware associates")
				if err := s.drv.externalAuthDone(s.join, statusSuccess); err != nil {
					return nil, leave(reasonUnspecified, local(err))
				}
			}
		}
	}
}
