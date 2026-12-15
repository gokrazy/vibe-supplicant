package supplicant

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/gokrazy/vibe-supplicant/internal/sae"
	"golang.org/x/sys/unix"
)

// newSAE starts SAE with the AP: it derives the password element,
// which takes a moment, and computes our commit.
func (c *conn) newSAE(j *joining) (*sae.Exchange, error) {
	x, err := sae.New(sae.Config{
		SSID:     c.ssid,
		Password: c.password,
		Own:      j.own,
		AP:       j.bssid,
		H2E:      j.n.h2e,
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
	if errors.Is(e.err, sae.ErrPassword) {
		return nil, withCause(causeCredentials, e.err)
	}
	return nil, e.err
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
