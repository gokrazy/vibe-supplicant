package supplicant

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/gokrazy/vibe-supplicant/internal/eap"
	"github.com/gokrazy/vibe-supplicant/internal/sae"
	"golang.org/x/sys/unix"
)

// driver is what a session needs from nl80211.
type driver interface {
	installPairwiseKey(ap net.HardwareAddr, cipher uint32, tk []byte) error
	installGroupKey(cipher uint32, g *groupKey) error
	authorize(ap net.HardwareAddr) error
	authenticate(j *joining, body []byte) error
	associate(j *joining) error
	deauthenticate(ap net.HardwareAddr, reason uint16) error
	sendSAE(j *joining, body []byte) error // for the firmware, see joinWithSAEForFirmware
	externalAuthDone(j *joining, status uint16) error
	disconnect(reason uint16) error
	sendFrame(frame []byte) error // a management frame
	abortScan() error
	associated(ap net.HardwareAddr) (bool, error)
}

// session is one connection, from the request to connect until it ends.
//
// run is written in the order in which a connection happens:
// associate, get the connection authorized (the 4-way handshake),
// then stay connected until something ends it.
// Where the connection is, is where run is.
// All waiting goes through next: the next event, or a deadline.
type session struct {
	// config
	drv  driver
	ap   net.HardwareAddr
	hs   *handshake
	send func(frame []byte, inClear bool) error
	logf func(string, ...any)
	// authorized is called once the connection is authorized (nil: nothing).
	authorized func()
	// status is called with the State constants
	// as the session gets there (nil: nothing).
	status func(state string)
	// clockRight is called when the session finds the clock right
	// (see recheckCert; nil: nothing).
	clockRight func()
	// disableTransition is called, with every 4-way handshake,
	// when the AP disabled WPA3 transition mode (see conn.saeOnly).
	disableTransition func()
	// saQuery: we use management frame protection,
	// and the kernel passes us the AP's SA Query responses.
	// Without them, every query would end the connection,
	// and anyone could make us reconnect with one frame.
	saQuery bool
	// stationCheck is how often to ask the driver
	// whether we are still associated (0: never), see checkStation.
	stationCheck time.Duration
	// probeAP sends a frame that an AP which forgot us
	// answers with a deauthentication (nil: we send none), see sendAPProbe.
	probeAP func() error

	// eap is our side of EAP with the network's RADIUS server
	// (nil: not a WPA2/WPA3-Enterprise network).
	// eapMethod and eapIdentity (the one sent in the clear) are for messages.
	eap                    eapPeer
	eapMethod, eapIdentity string

	// sae is our SAE exchange with the AP, before we associate
	// (nil: none, the kernel or the firmware authenticates).
	// newSAE starts one each time the firmware asks us to do SAE for it.
	sae    *sae.Exchange
	newSAE func() (*sae.Exchange, error)
	join   *joining

	// state
	authorizedAt time.Time // zero: not yet
	// roam looks for a better AP once we are connected (nil: not; see roam.go).
	roam   *roaming
	roamed bool // the driver roamed to another AP
	// cached is the PMK that we offered the AP (nil: none; see pmksa.go).
	cached *pmksa
	eapAt  time.Time // when EAP last succeeded (zero: not in this session)
	// recheck is the RADIUS server's certificate
	// if EAP accepted it while the clock was wrong (nil: it was right).
	// We check it again at recheckAt, until the clock is right.
	recheck   *eap.Recheck
	recheckAt time.Time
	ignored   int // frames, to log them ever more rarely
	// eapGivenUp counts EAP conversations that failed
	// after the connection was authorized, for the same.
	eapGivenUp int
	rekeys     rekeyWatch
	ctx        context.Context
	events     <-chan event
}

// eapPeer is what the session needs of *eap.Peer.
type eapPeer interface {
	Handle(packet []byte) (resp []byte, _ eap.Result, _ error)
	MSK() []byte
	Started() bool
	Nakked() bool
	ServerRecheck() *eap.Recheck
	LowerLayerSuccess() bool
	Close()
}

const (
	// For the association and the first 4-way handshake,
	// the AP's retransmissions included. Arbitrary.
	handshakeTimeout = 15 * time.Second
	// With EAP, that includes the conversation with the RADIUS server:
	// a dozen round trips, with eduroam to the user's institution,
	// and a server that may take its time to check a password.
	// wpa_supplicant allows 70 s as well.
	eapHandshakeTimeout = 70 * time.Second
	// How long after the association we wait for the AP to start EAP
	// before we ask it to with an EAPOL-Start (hostapd starts at once),
	// and how long between those, of which we send up to maxEAPOLStarts.
	// The count is 802.1X's (maxStart).
	// Its interval of 30 s would not fit eapHandshakeTimeout three times.
	eapolStartDelay = 2 * time.Second
	maxEAPOLStarts  = 3
	// For the kernel to confirm our disconnect. Arbitrary.
	disconnectWait = time.Second
)

// run follows the connection until it ends, or until ctx is canceled.
func (s *session) run(ctx context.Context, events <-chan event) error {
	s.ctx, s.events = ctx, events
	timeout := handshakeTimeout
	if s.eap != nil {
		timeout = eapHandshakeTimeout
		defer s.eap.Close()
	}
	if s.roam != nil {
		defer s.roam.stop()
	}
	deadline := time.Now().Add(timeout)
	join := s.untilAssociated
	switch {
	case s.join.n.external:
		join = s.joinWithSAEForFirmware
	case s.sae != nil:
		join = s.joinWithSAE
	}
	early, err := join(deadline)
	if err == nil {
		err = s.untilAuthorized(deadline, early)
	}
	if err == nil {
		err = s.untilDisconnected()
	}
	return s.end(err)
}

// ending is how a session ends when we end it:
// run disconnects with the reason code (see end).
// Any other error means that the connection is gone already.
type ending struct {
	reason uint16
	err    error
}

func (e *ending) Error() string { return e.err.Error() }
func (e *ending) Unwrap() error { return e.err }

func leave(reason uint16, err error) error { return &ending{reason: reason, err: err} }

var errDeadline = errors.New("deadline passed")

// soonest returns the earliest of the times that are set (zero: none is).
func soonest(times ...time.Time) time.Time {
	var at time.Time
	for _, t := range times {
		if !t.IsZero() && (at.IsZero() || t.Before(at)) {
			at = t
		}
	}
	return at
}

// due reports whether t is set and has come.
func due(t time.Time) bool { return !t.IsZero() && !time.Now().Before(t) }

// next returns the next event,
// or errDeadline once deadline (zero: none) has passed.
// What can end a connection at any time, it returns as the error that ends it.
func (s *session) next(deadline time.Time) (event, error) {
	for {
		ev, err := s.receive(soonest(deadline, s.recheckAt))
		switch {
		case err == errDeadline && due(s.recheckAt):
			if err := s.recheckCert(); err != nil {
				return event{}, leave(reasonDeauthLeaving, err)
			}
		case err != nil:
			return event{}, err
		case ev.err != nil:
			// The kernel refused a command of ours, or events got lost:
			// nothing the AP did.
			return event{}, local(ev.err)
		case ev.frame != nil && !bytes.Equal(ev.from, s.ap):
			// Not from our AP.
		case ev.frame != nil && s.join.n.offload:
			s.logIgnored("EAPOL", errors.New("the firmware does the key handshakes"))
		case ev.cmd == unix.NL80211_CMD_DISCONNECT:
			return event{}, s.disconnected(ev)
		case ev.cmd == unix.NL80211_CMD_ROAM:
			// The firmware of some drivers (brcmfmac) moves
			// to another AP of the network on its own.
			// That AP starts a new handshake,
			// for which ours has the wrong address and elements.
			s.roamed = true
			return event{}, leave(reasonDeauthLeaving, fmt.Errorf("the driver roamed to %v: starting over", net.HardwareAddr(ev.attrs[unix.NL80211_ATTR_MAC])))
		default:
			return ev, nil
		}
	}
}

func (s *session) receive(deadline time.Time) (event, error) {
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		t := time.NewTimer(time.Until(deadline))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case <-s.ctx.Done():
		return event{}, leave(reasonDeauthLeaving, s.ctx.Err())
	case <-timeout:
		return event{}, errDeadline
	case ev := <-s.events:
		return ev, nil
	}
}

// disconnected says why the kernel disconnected us.
func (s *session) disconnected(ev event) error {
	reason, _ := ev.attrs.uint16(unix.NL80211_ATTR_REASON_CODE)
	// With EAP, the PMK is not ours to get wrong.
	if reason == reason4WayHandshakeTimeout && s.authorizedAt.IsZero() && s.eap == nil {
		// The AP could not verify the MIC of our message 2/4.
		return withCause(causeCredentials, errors.New("the AP gave up on the 4-way handshake: wrong passphrase?"))
	}
	// Not by the AP is still about the AP, not a failure on our side:
	// mostly mac80211 giving up on an AP it no longer hears (reason 4),
	// and whoever is in range can bring that about.
	// So we prefer other APs for a while, and Run does not give up over it.
	by := "the kernel or the driver"
	if _, ok := ev.attrs[unix.NL80211_ATTR_DISCONNECTED_BY_AP]; ok {
		by = "the AP"
	}
	return fmt.Errorf("disconnected by %s, reason: %v", by, reasonCode(reason))
}

// end ends the connection if we are the ones who end it (an *ending),
// and returns why it ended.
// It waits briefly for the kernel to confirm,
// so that whatever comes next does not start
// while the old connection is being taken down.
func (s *session) end(err error) error {
	e, ok := errors.AsType[*ending](err)
	if !ok {
		return err
	}
	if err := s.drv.disconnect(e.reason); err != nil {
		return local(fmt.Errorf("%w (and disconnecting failed: %v)", e.err, err))
	}
	timeout := time.After(disconnectWait)
	for {
		select {
		case ev := <-s.events:
			if ev.err != nil || ev.cmd == unix.NL80211_CMD_DISCONNECT {
				return e.err
			}
		case <-timeout:
			return e.err
		}
	}
}

// untilAssociated waits until the kernel reports the association.
// It returns the latest EAPOL frame that arrived before (nil: none).
//
// Message 1/4 can overtake the kernel's report,
// which comes from a workqueue,
// and the kernel refuses keys until it has made the report.
// Like wpa_supplicant and iwd, we keep the frame for later.
func (s *session) untilAssociated(deadline time.Time) (early *event, err error) {
	for {
		ev, err := s.next(deadline)
		switch {
		case err == errDeadline && s.join.n.offload:
			return nil, leave(reasonUnspecified, errors.New("the firmware did not connect in time (SAE, association and 4-way handshake)"))
		case err == errDeadline:
			return nil, leave(reasonUnspecified, errors.New("the association did not complete in time"))
		case err != nil:
			return nil, err
		case ev.frame != nil:
			early = &ev
		case ev.cmd == unix.NL80211_CMD_CONNECT:
			return early, s.associated(ev)
		}
	}
}

// associated checks the kernel's report of the association.
func (s *session) associated(ev event) error {
	if _, ok := ev.attrs[unix.NL80211_ATTR_TIMED_OUT]; ok {
		return errors.New("the association timed out")
	}
	status, _ := ev.attrs.uint16(unix.NL80211_ATTR_STATUS_CODE)
	switch {
	case status != statusSuccess && s.join.n.offload:
		// brcmfmac reports every failure of the firmware
		// (SAE, the association, the 4-way handshake)
		// as an authentication timeout (brcmf_bss_connect_done).
		// A wrong password is one cause among others
		// (an AP out of reach, the firmware), so we do not back off
		// as for one, and after maxSAEFailures try PSK if the network allows it.
		return fmt.Errorf("the firmware could not connect (SAE, association or 4-way handshake; wrong passphrase?), status: %v", statusCode(status))
	case status != statusSuccess && s.join.n.external && s.sae != nil:
		// The same, during our SAE for the firmware.
		// With a wrong password, we never see the AP reject our confirm:
		// on the 43430b0 (firmware 9.88.4.77) in the lab,
		// hostapd sent that 40 to 60 ms after our confirm,
		// and the firmware reported status 16 instead.
		return fmt.Errorf("the firmware ended SAE (wrong passphrase?), status: %v", statusCode(status))
	case status != statusSuccess:
		return fmt.Errorf("could not associate (no AP in range?), status: %v", statusCode(status))
	}
	// The firmware of a FullMAC driver can pick another AP of the network
	// than the one we asked for, whose RSN element the handshake expects.
	if bssid, ok := ev.attrs[unix.NL80211_ATTR_MAC]; ok && !bytes.Equal(bssid, s.ap) {
		return leave(reasonDeauthLeaving, local(fmt.Errorf("the driver connected to %v, not to %v", net.HardwareAddr(bssid), s.ap)))
	}
	if s.join.links != nil {
		return s.linksAssociated(ev)
	}
	return nil
}

// untilAuthorized runs the first 4-way handshake.
func (s *session) untilAuthorized(deadline time.Time, early *event) error {
	s.report(StateAssociated)
	switch {
	case s.join.n.akm == akmOpen:
		// No key handshakes: the kernel passes data frames at once.
		// And no rekeyWatch: there are no group keys.
		s.logf("associated with %v, an open network: no encryption", s.ap)
		s.authorizedNow()
		return nil
	case s.join.n.offload:
		return s.untilFirmwareAuthorized(deadline)
	}
	// With EAP: when to ask the AP to start it (zero: not),
	// how often we did, and whether the AP sent an EAP packet.
	var startAt time.Time
	starts, heard := 0, false
	keying := false // we reported StateFourWay
	switch {
	case s.cached != nil:
		s.logf("associated with %v, waiting for the 4-way handshake with the cached PMK, or for EAP", s.ap)
		startAt = time.Now().Add(eapolStartDelay)
	case s.eap != nil:
		s.logf("associated with %v, waiting for EAP", s.ap)
		startAt = time.Now().Add(eapolStartDelay)
	default:
		s.logf("associated with %v, waiting for the 4-way handshake", s.ap)
	}
	for {
		ev := early
		if ev == nil {
			got, err := s.next(soonest(deadline, startAt))
			switch {
			case err == errDeadline && due(startAt):
				startAt = time.Time{}
				if starts == maxEAPOLStarts {
					continue
				}
				// EAPOL version 1, which every AP accepts
				// (wpa_supplicant's default, too).
				s.logf("the AP has not started EAP: sending EAPOL-Start")
				if err := s.send(eapolFrame(1, eapolStart, nil), true); err != nil {
					return leave(reasonUnspecified, local(fmt.Errorf("sending EAPOL-Start: %w", err)))
				}
				starts++
				startAt = time.Now().Add(eapolStartDelay)
				continue
			case err == errDeadline:
				return leave(reason4WayHandshakeTimeout, s.keysTimedOut(heard))
			case err != nil:
				return err
			}
			ev = &got
		}
		early = nil
		if ev.frame == nil {
			continue
		}
		if version, typ, packet, err := parseEAPOL(ev.frame); err == nil && typ == eapolEAP {
			if s.cached != nil && !heard {
				// Or somebody else sent this, and the AP does have it:
				// then its message 1/4 names it.
				s.logf("the AP started EAP: it may not have the cached PMK")
				s.hs.pmkByPMKID = true
			}
			heard, startAt = true, time.Time{}
			if err := s.handleEAP(version, packet, ev.enc); err != nil {
				return err
			}
			continue
		}
		if s.cached != nil {
			// The AP took our PMKID, and starts the 4-way handshake:
			// asking it to start EAP would start over.
			startAt = time.Time{}
		}
		// Not for a message 1/4 that anyone can send before EAP is done.
		if !keying && s.hs.pmk != nil {
			keying = true
			s.report(StateFourWay)
		}
		done, err := s.handleKey(ev)
		if err != nil {
			return err
		}
		if done {
			s.logf("4-way handshake completed, connection authorized")
			// The AP proved with message 3/4 that it has the PMK:
			// when it renews the pairwise key, it need not name it.
			s.hs.pmkByPMKID = false
			s.authorizedNow()
			if msg := s.rekeys.authorized(s.authorizedAt); msg != "" {
				s.logf("%s", msg)
			}
			return nil
		}
	}
}

// keysTimedOut says how far we got
// when the time for EAP and the 4-way handshake ran out.
func (s *session) keysTimedOut(heard bool) error {
	switch {
	case s.cached != nil && !heard:
		return errors.New("the 4-way handshake with the cached PMK did not complete in time")
	case s.eap != nil && !heard:
		return errors.New("the AP did not start EAP in time")
	case s.eap != nil && s.eapAt.IsZero() && !s.eap.Started():
		return errors.New("EAP did not complete in time (the RADIUS server did not answer?)")
	case s.eap != nil && s.eapAt.IsZero():
		return fmt.Errorf("%s did not complete in time (the RADIUS server did not answer?)", s.eapMethod)
	}
	return errors.New("the 4-way handshake did not complete in time")
}

// handleEAP reacts to an EAP packet from the AP,
// which relays between us and the RADIUS server.
// Our response goes back in the EAPOL version of the request.
func (s *session) handleEAP(version byte, packet []byte, enc frameEncryption) error {
	switch {
	case s.eap == nil:
		s.logIgnored("EAP", errors.New("not a WPA2/WPA3-Enterprise network"))
		return nil
	case s.hs.installedTK != nil && enc == frameUnencrypted:
		// The AP encrypts what it sends us once the keys are in place,
		// like message 1/4 when it renews the pairwise key.
		s.logIgnored("EAP", errors.New("unencrypted EAP packet although a pairwise key is installed"))
		return nil
	}
	resp, res, err := s.eap.Handle(packet)
	if _, fatal := errors.AsType[*eap.FatalError](err); fatal {
		return s.eapFailed(fmt.Errorf("EAP: %w", err))
	}
	if err != nil {
		s.logIgnored("EAP", err)
		return nil
	}
	if resp != nil {
		if err := s.send(eapolFrame(version, eapolEAP, resp), s.hs.inClear(enc)); err != nil {
			return leave(reasonUnspecified, local(fmt.Errorf("sending the EAP response: %w", err)))
		}
	}
	switch res {
	case eap.Succeeded:
		s.eapSucceeded("")
	case eap.Failed:
		// Only once the method started can the failure be about our credentials:
		// before, the server has seen nothing but the outer identity.
		switch {
		case !s.eap.Started() && s.eap.Nakked():
			return s.eapFailed(fmt.Errorf("EAP-Failure after we asked for %s instead of the server's method: does the RADIUS server offer it?", s.eapMethod))
		case !s.eap.Started():
			return s.eapFailed(fmt.Errorf("EAP-Failure before any method: did the RADIUS server reject the outer identity %q?", s.eapIdentity))
		case !s.authorizedAt.IsZero():
			return s.eapFailed(fmt.Errorf("the RADIUS server rejected our reauthentication (%s)", s.eapMethod))
		}
		return leave(reason8021XAuthFailed, withCause(causeCredentials, fmt.Errorf("the RADIUS server rejected us (%s): wrong identity, password or certificate?", s.eapMethod)))
	}
	return nil
}

// eapFailed ends the EAP conversation that failed with err.
// Before the connection is authorized, that ends the attempt.
// After, the connection stays, with the keys it has:
// where the kernel does not tell us whether a frame was encrypted
// (see packetEAPOL), anyone in range can send in the AP's name
// what makes a conversation fail.
// An AP that means it disconnects us.
func (s *session) eapFailed(err error) error {
	if s.authorizedAt.IsZero() {
		return leave(reason8021XAuthFailed, err)
	}
	// Ever more rarely: anyone in range may be able to cause this.
	if s.eapGivenUp++; s.eapGivenUp&(s.eapGivenUp-1) == 0 {
		s.logf("%v: giving up this EAP conversation (%d so far), the connection stays", err, s.eapGivenUp)
	}
	// The peer ignores an identity request while its method runs:
	// the AP's next one has to start a new conversation.
	s.eap.Close()
	return nil
}

// eapSucceeded takes the key of the EAP conversation that succeeded.
// how says so for the log, if it was not by an EAP-Success.
func (s *session) eapSucceeded(how string) {
	// The first half of the MSK is the PMK (IEEE 802.11-2020, 12.7.1.3).
	s.hs.pmk, s.hs.pmkByPMKID = s.eap.MSK()[:pmkLen], false
	s.eapAt = time.Now()
	s.setRecheck(s.eap.ServerRecheck())
	if s.authorizedAt.IsZero() {
		s.logf("EAP authentication (%s) succeeded%s, waiting for the 4-way handshake", s.eapMethod, how)
	} else {
		s.logf("EAP reauthentication (%s) succeeded%s", s.eapMethod, how)
	}
}

// keyAsEAPSuccess takes a message 1/4 for the EAP-Success
// if the method has finished on our side:
// the AP sends one right after the other,
// and the EAP-Success, which nobody retransmits, got lost (RFC 3748, 4.2).
// Without this, we would answer with no key, or with the last one,
// and the AP would give up on us.
// Only a message 1/4 that the handshake would answer counts.
func (s *session) keyAsEAPSuccess(ev *event) {
	if s.eap == nil || s.hs.installedTK != nil && ev.enc == frameUnencrypted {
		return
	}
	if _, kind, err := s.hs.receive(ev.frame); err != nil || kind != message1 {
		return
	}
	if s.eap.LowerLayerSuccess() {
		s.eapSucceeded(" (message 1/4 came instead of the EAP-Success, which must have been lost)")
	}
}

// pmksa returns the PMK to offer the network's APs next time:
// that of the session's latest EAP authentication, or the one it used.
func (s *session) pmksa() *pmksa {
	switch {
	case s.recheck != nil && s.recheck.Err() != nil:
		return nil // see recheckCert
	case s.eapAt.IsZero():
		return s.cached
	}
	return &pmksa{pmk: s.hs.pmk, akm: s.hs.akm, aa: s.ap, expires: s.eapAt.Add(pmksaLifetime), recheck: s.recheck}
}

// clockCheckInterval is how often a session looks whether the clock is right
// (see recheckCert): NTP sets it seconds after the connection is up. Arbitrary.
const clockCheckInterval = 10 * time.Second

// setRecheck makes r the certificate to check again (nil: none).
// A reauthentication with the clock right leaves nothing to check,
// and a cached PMK's certificate may have been checked already.
func (s *session) setRecheck(r *eap.Recheck) {
	s.recheck = r
	switch {
	case r == nil || r.Done():
		s.recheckAt = time.Time{}
	case s.recheckAt.IsZero():
		s.recheckAt = time.Now().Add(clockCheckInterval)
	}
}

// recheckCert checks the RADIUS server's certificate again
// once the clock is right.
// A device that starts in 1970 gets its time over the network,
// so EAP accepted the certificate as of a time it could only assume.
// If the certificate is not valid now, the connection ends:
// the next attempt checks it with the right clock from the start.
func (s *session) recheckCert() error {
	done, err := s.recheck.Check(time.Now())
	if !done {
		s.recheckAt = time.Now().Add(clockCheckInterval)
		return nil
	}
	s.recheckAt = time.Time{}
	if s.clockRight != nil {
		s.clockRight()
	}
	if err != nil {
		return fmt.Errorf("the clock is right now, and the RADIUS server's certificate, accepted while it was not, is not valid: %w", err)
	}
	s.logf("the clock is right now: the RADIUS server's certificate %q is still valid", s.recheck.Subject())
	return nil
}

func (s *session) report(state string) {
	if s.status != nil {
		s.status(state)
	}
}

func (s *session) authorizedNow() {
	s.authorizedAt = time.Now()
	if s.authorized != nil {
		s.authorized()
	}
}

// untilFirmwareAuthorized waits for a firmware that does SAE
// and the key handshakes itself: brcmfmac reports the association
// once they are done, then that the port is authorized.
func (s *session) untilFirmwareAuthorized(deadline time.Time) error {
	s.logf("associated with %v, waiting for the firmware to authorize the connection", s.ap)
	for {
		ev, err := s.next(deadline)
		switch {
		case err == errDeadline:
			return leave(reason4WayHandshakeTimeout, errors.New("the firmware did not authorize the connection in time"))
		case err != nil:
			return err
		case ev.cmd == unix.NL80211_CMD_PORT_AUTHORIZED:
			s.logf("SAE and 4-way handshake completed in firmware, connection authorized")
			s.authorizedNow()
			return nil
		}
	}
}

// untilDisconnected keeps the connection's keys current.
func (s *session) untilDisconnected() error {
	if s.roam != nil {
		if err := s.roam.start(); err != nil {
			s.logf("not roaming: %v", err)
			s.roam = nil
		}
	}
	// The checks that find a connection that died silently,
	// each at its interval (zero: not done).
	var checkAt, probeAt time.Time
	if s.stationCheck != 0 {
		checkAt = time.Now().Add(s.stationCheck)
	}
	mlo := s.hs.links != nil // see apProbeTimeout
	if s.probeAP != nil || mlo {
		probeAt = time.Now().Add(apProbeInterval)
	}
	var checkFailed, probeFailed bool // the last one failed (and we logged it)
	var asked time.Time
	for {
		ev, err := s.next(soonest(s.rekeys.deadline, checkAt, probeAt, s.roam.due()))
		switch {
		case err == errDeadline && due(s.roam.due()):
			s.roam.timer()
			continue
		case err == errDeadline && due(probeAt):
			probeAt = probeAt.Add(apProbeInterval)
			if !mlo {
				s.sendAPProbe(&probeFailed)
			} else if err := s.askAP(apProbeTimeout); err != nil {
				return err
			}
			continue
		case err == errDeadline && due(s.rekeys.deadline):
			return leave(reasonDeauthLeaving, s.rekeys.err())
		case err == errDeadline && due(checkAt):
			checkAt = checkAt.Add(s.stationCheck)
			if err := s.checkStation(&checkFailed); err != nil {
				return leave(reasonDeauthLeaving, err)
			}
			continue
		case err != nil:
			return err
		}
		unprotected := ev.cmd == unix.NL80211_CMD_UNPROT_DEAUTHENTICATE || ev.cmd == unix.NL80211_CMD_UNPROT_DISASSOCIATE
		if unprotected && s.saQuery && s.lostUs(ev) && time.Since(asked) >= saQueryMinInterval {
			asked = time.Now()
			s.logf("unprotected deauthentication from %v: asking the AP whether it still knows us (SA query)", s.ap)
			if err = s.askAP(saQueryMaxTimeout); err == nil {
				s.logf("the AP answered our SA query: it still knows us")
			}
		} else {
			err = s.whileConnected(ev)
		}
		if err != nil {
			return err
		}
	}
}

// whileConnected reacts to what happens to an authorized connection:
// the AP renews keys.
func (s *session) whileConnected(ev event) error {
	switch {
	case ev.frame != nil:
		// The AP may ask us to authenticate again at any time.
		if version, typ, packet, err := parseEAPOL(ev.frame); err == nil && typ == eapolEAP {
			return s.handleEAP(version, packet, ev.enc)
		}
		_, err := s.handleKey(&ev)
		return err
	case ev.cmd == unix.NL80211_CMD_UNPROT_BEACON:
		// Only with a BIGTK installed (see handshake.beaconProt),
		// at most every 10 s.
		s.logf("the kernel dropped a beacon in the AP's name without a valid signature: forged, or the AP's beacon protection is broken")
	case ev.cmd == unix.NL80211_CMD_LINKS_REMOVED:
		s.linksRemoved(ev)
	case s.roam == nil:
	case ev.cmd == unix.NL80211_CMD_NOTIFY_CQM:
		s.roam.cqm(ev.attrs)
	case ev.cmd == unix.NL80211_CMD_TRIGGER_SCAN, ev.cmd == unix.NL80211_CMD_NEW_SCAN_RESULTS, ev.cmd == unix.NL80211_CMD_SCAN_ABORTED:
		if rt := s.roam.scanEvent(ev.cmd); rt != nil {
			return leave(reasonDeauthLeaving, rt)
		}
	case ev.cmd == unix.NL80211_CMD_FRAME:
		body, ok := mgmtFrameFrom(ev.attrs[unix.NL80211_ATTR_FRAME], s.ap)
		if !ok || !bytes.HasPrefix(body, []byte{categoryWNM, wnmActionBTMRequest}) {
			return nil
		}
		if req, err := parseBTMRequest(body); err != nil {
			s.logIgnored("BTM request", err)
		} else {
			s.roam.steer(req)
		}
	}
	return nil
}

// handleKey reacts to an EAPOL-Key frame from the AP.
// It reports whether the first 4-way handshake completed with it.
func (s *session) handleKey(ev *event) (authorized bool, err error) {
	s.keyAsEAPSuccess(ev)
	hadKey := s.hs.installedTK != nil
	resp, err := s.hs.handle(ev.frame, ev.enc)
	if fatal, ok := errors.AsType[*fatalError](err); ok {
		return false, leave(fatal.reason, err)
	}
	if err != nil {
		s.logIgnored("EAPOL", err)
		return false, nil
	}
	if hadKey && resp.pairwiseKey != nil {
		// During a scan, message 4/4 can wait in the kernel's queue
		// until the radio is back on the AP's channel.
		// The kernel encrypts a frame when it leaves the queue:
		// with the new key, which the AP does not use before it has message 4/4.
		// So no scan may run, whoever started it:
		// another scan costs less than the connection.
		// The error is mostly that there was none to abort.
		if err := s.drv.abortScan(); err == nil && s.roam != nil && s.roam.scanning != nil {
			s.roam.interrupted = true
		}
	}
	if err := s.apply(resp); err != nil {
		return false, err
	}
	if resp.renewed {
		if msg := s.rekeys.renewed(time.Now()); msg != "" {
			s.logf("%s", msg)
		}
	}
	return resp.authorize, nil
}

// logIgnored logs a frame we ignore, the first ones and then ever fewer:
// anyone in range can send as many as they like.
func (s *session) logIgnored(kind string, err error) {
	if s.ignored++; s.ignored&(s.ignored-1) == 0 {
		s.logf("ignoring %s frame (%d so far): %v", kind, s.ignored, err)
	}
}

// apply carries out a handshake response.
// The reply goes out before the pairwise key is installed:
// the AP starts to decrypt only once it has seen message 4/4.
func (s *session) apply(resp *response) error {
	if err := s.send(resp.reply, resp.replyInClear); err != nil {
		return leave(reasonUnspecified, local(fmt.Errorf("sending EAPOL frame: %w", err)))
	}
	// Our own mistakes only: the handshake hands out no such keys.
	// wpa_supplicant 2.4 to 2.6 did, for a replayed message 3/4.
	zero := func(g *groupKey) bool { return isZero(g.key) }
	if resp.pairwiseKey != nil && isZero(resp.pairwiseKey) || slices.ContainsFunc(resp.groupKeys, zero) {
		return leave(reasonUnspecified, local(errors.New("refusing to install a key of all zeros")))
	}
	if resp.pairwiseKey != nil {
		if err := s.drv.installPairwiseKey(s.ap, s.hs.ciphers.pairwise, resp.pairwiseKey); err != nil {
			return leave(reasonUnspecified, local(fmt.Errorf("installing the pairwise key: %w", err)))
		}
		s.logf("installed the pairwise key")
	}
	for _, g := range resp.groupKeys {
		cipher := s.hs.ciphers.mgmt // IGTK, BIGTK
		if g.isGTK() {
			cipher = s.hs.ciphers.group
		}
		if err := s.drv.installGroupKey(cipher, g); err != nil {
			return leave(reasonUnspecified, local(fmt.Errorf("installing %v: %w", g, err)))
		}
		s.logf("installed %v", g)
		if s.hs.watched(g) {
			s.rekeys.installed(g, time.Now())
		}
	}
	if resp.authorize {
		if err := s.drv.authorize(s.ap); err != nil {
			return leave(reasonUnspecified, local(fmt.Errorf("authorizing the connection: %w", err)))
		}
	}
	if resp.saeOnly && s.disableTransition != nil {
		s.disableTransition()
	}
	return nil
}

// stationCheckInterval is how often a session asks
// whether the firmware still has us associated (see checkStation).
// Arbitrary, and measured in the lab:
// it found each of the Pi 4B's silent drops (one 9 s after it happened),
// and asking costs nothing on the air.
const stationCheckInterval = 10 * time.Second

// checkStation asks the driver whether we are still associated with the AP.
// With FullMAC drivers (brcmfmac), the firmware associates,
// and it can also drop the association without the driver telling the kernel.
// In the lab, after the AP dropped the Pi 4B (SAE in firmware),
// no event arrived, and for 15 minutes, until the supplicant was restarted,
// the kernel and we believed to be connected while nothing got through.
// The firmware still had the AP's entry, with its counters frozen,
// but no longer associated.
// (Without SAE in firmware, rekeyWatch would have noticed too,
// but only after two intervals.)
//
// A query that fails does not end the connection.
// failed says whether the last one failed (and we logged it).
func (s *session) checkStation(failed *bool) error {
	ok, err := s.drv.associated(s.ap)
	if err != nil {
		if !*failed {
			s.logf("asking the driver whether we are still associated: %v", err)
			*failed = true
		}
		return nil
	}
	if *failed {
		s.logf("asking the driver whether we are still associated works again")
		*failed = false
	}
	if !ok {
		return fmt.Errorf("the driver no longer has us associated with %v, though it did not report a disconnect", s.ap)
	}
	return nil
}

// apProbeInterval is how often a session sends the AP a frame
// to find out whether it still knows us (see sendAPProbe).
// It is borrowed from mac80211, which probes an AP
// it has not heard from for 30 s (IEEE80211_CONNECTION_IDLE_TIME).
const apProbeInterval = 30 * time.Second

// apProbeTimeout is how long an AP MLD may take to answer
// whether it still knows us, with an SA query (see askAP).
// A data frame, as in sendAPProbe, does not get an answer there:
// hostapd 2.12 forgets a station on one link only,
// and for the sake of the others stays silent.
// SAE always comes with management frame protection, so we can always ask.
//
// Longer than saQueryMaxTimeout, as nothing hints that the AP forgot us:
// in the lab, all frames between an MT7925 and a Flint 4 got lost
// for up to 4.5 s.
const apProbeTimeout = 5 * time.Second

// sendAPProbe sends the AP a data frame.
// An AP that forgot us answers it with a deauthentication,
// which ends the session; one that knows us drops it.
// That is how mac80211 notices that an AP dropped it without telling it,
// or that it missed the AP's deauthentication while dozing.
// brcmfmac does not: in the lab, a dozing Pi Zero 2 W sent nothing
// on its own, and stayed unreachable until rekeyWatch noticed,
// after up to two of the AP's group key intervals, by default a day each.
// failed says whether the last probe could not be sent (and we logged it).
func (s *session) sendAPProbe(failed *bool) {
	if err := s.probeAP(); err != nil {
		if !*failed {
			s.logf("sending the AP a frame to see whether it still knows us: %v", err)
			*failed = true
		}
		return
	}
	*failed = false
}
