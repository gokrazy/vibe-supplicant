// Package supplicant is a WPA supplicant:
// it joins a WiFi network, keeps the keys of the connection current,
// and joins again when the connection is lost.
//
// The kernel scans, associates, and encrypts all frames once it has keys.
// We choose the AP, do the key handshakes with it (see handshake)
// and hand the keys to the kernel (see session.apply).
// With WPA3, we first prove to the AP that we know the password,
// and it to us (SAE, see session.joinWithSAE).
//
// What it does not do, and what stays open:
//
//   - SAE only with group 19 (P-256),
//     without password identifiers and without SAE-PK.
//   - Where the firmware has us do SAE (brcmfmac's external authentication),
//     only by hunting and pecking:
//     an AP that offers SAE only with hash to element cannot be joined there.
//   - Nothing authenticates a rejection of our SAE confirm:
//     a forged one reads as a wrong password.
//   - In transition mode, three failures of SAE in a row,
//     which anyone in range can forge, make us try WPA2 as well,
//     unless Config.RequireSAE.
//   - Of Transition Disable, we honour only the bit for WPA3-Personal,
//     not the one for WPA3-Enterprise.
//   - EAP-TLS takes no encrypted client key.
//   - Nothing asks whether the server's certificate was revoked
//     (OCSP, CRL).
//   - PEAP's crypto binding is optional: a server can leave it out,
//     and so can a man in the middle.
//   - Where EAPOL frames come over a packet socket (brcmfmac),
//     forged EAP packets can hold up or break a reauthentication,
//     after which the AP disconnects us.
//   - Roaming without IEEE 802.11r, k or v:
//     we find other APs by scanning, and connect to them anew.
//   - The last time we saw the clock right, which the state file keeps,
//     has no upper bound: after a clock that ran ahead,
//     every certificate is refused as expired until the file is corrected.
package supplicant

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/gokrazy/vibe-supplicant/internal/eap"
	"github.com/gokrazy/vibe-supplicant/internal/sae"
	"golang.org/x/sys/unix"
)

type Config struct {
	Interface string
	SSID      string
	// Passphrase is the network's passphrase, for WPA2 and WPA3,
	// or the PSK as 64 hexadecimal digits, which only WPA2 can use.
	// WPA3 (SAE) takes a password of any length, WPA2 one of 8 to 63 bytes.
	Passphrase string

	// EAP, if not nil, makes the network one with WPA2/WPA3-Enterprise
	// (IEEE 802.1X), like eduroam:
	// we authenticate to the network's RADIUS server as it says,
	// and there is no passphrase.
	EAP *eap.Config

	// Hidden says that the network does not announce its SSID:
	// we then ask for it by name when scanning,
	// which tells everyone in range which network we look for.
	Hidden bool

	// RequireSAE allows only WPA3 (SAE), never WPA2 (PSK),
	// which exposes the passphrase to guessing by whoever records a handshake
	// or runs an AP with the network's name.
	RequireSAE bool

	// RequireMFP refuses APs with which
	// we cannot use management frame protection.
	RequireMFP bool

	// StateFile, if not empty, is where we remember (as JSON)
	// the networks that disabled WPA3 transition mode:
	// that we must never use WPA2 with them again (see conn.saeOnly).
	// Without it, we remember that only until Run returns.
	StateFile string

	// EAPOLTransport is how EAPOL frames are exchanged:
	// "nl80211", "packet" (a packet socket on the interface),
	// or "" for what the driver supports. For testing.
	EAPOLTransport string

	// RoamThreshold is the AP's signal (dBm) below which we look
	// for a better AP of the network (see roam.go; 0: -70 dBm).
	// Setting it is only useful for testing.
	RoamThreshold int

	// NoPTKRekey treats the driver as one
	// that cannot replace the pairwise key safely, as most cannot:
	// we then reconnect when the AP renews the key. For testing.
	NoPTKRekey bool

	// Logf is where the log goes (nil: log.Printf).
	Logf func(format string, v ...any)
}

// Timing policy. None of it comes from the standard: all arbitrary.
const (
	reconnectDelay  = time.Second      // after losing a connection that lasted
	minBackoff      = 5 * time.Second  // after a failed attempt; doubles with every further failure…
	maxBackoff      = 5 * time.Minute  // …up to this if the passphrase seems wrong, so that we do not hammer the AP;
	maxRetryBackoff = 30 * time.Second // …or up to this otherwise: we notice soon when the AP is back
	// A connection lost sooner than this counts as a failed attempt.
	// As long as maxRetryBackoff: an AP that drops us right away
	// then sees us no more often than one that refuses us.
	minSessionTime = maxRetryBackoff
	avoidFailedAP  = 2 * time.Minute // prefer other APs over one that failed

	// After this many attempts in a row that failed on our side, Run gives up:
	// a restart of the process gets a fresh start.
	maxLocalFailures = 10

	// After this many failed attempts with SAE in a row, we also try PSK
	// (see conn.saeFailures), and SAE again once this time has passed.
	maxSAEFailures = 3
	retrySAEAfter  = time.Hour

	// The longest password that the kernel passes to a firmware that does SAE.
	maxFirmwareSAEPassword = 128

	radioOffPoll = 2 * time.Second // while the radio is switched off
)

// Run joins the network and stays connected until ctx is canceled.
// It returns early if cfg is invalid,
// and when attempts keep failing on our side
// (the interface is gone, the driver does not respond):
// the caller should then exit, so that the process starts afresh.
func Run(ctx context.Context, cfg Config) error {
	c, err := newConn(cfg)
	if err != nil {
		return err
	}
	return c.run(ctx)
}

func newConn(cfg Config) (*conn, error) {
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	switch cfg.EAPOLTransport {
	case "", "nl80211", "packet":
	default:
		return nil, fmt.Errorf("unknown EAPOL transport %q, want nl80211 or packet", cfg.EAPOLTransport)
	}
	c := &conn{
		cfg:    cfg,
		ssid:   []byte(cfg.SSID),
		logf:   cfg.Logf,
		avoids: make(map[string]time.Time),
	}
	if err := c.credentials(); err != nil {
		return nil, err
	}
	st, err := readState(cfg.StateFile)
	if err != nil {
		c.logf("reading %s: %v", cfg.StateFile, err)
	}
	c.floor, c.knownTime = eap.BuildFloor(), st.KnownTime
	if c.knownTime.After(c.floor) {
		c.floor = c.knownTime
	}
	if c.eap != nil {
		c.eap.SetFloor(c.floor)
	}
	if slices.Contains(st.SAEOnly, hex.EncodeToString(c.ssid)) {
		c.saeOnly, c.saeOnlySaved = true, true
		c.logf("the network disabled WPA3 transition mode earlier: using only SAE (to allow WPA2 again, delete %s)", cfg.StateFile)
	}
	return c, nil
}

// credentials takes the passphrase or the EAP configuration.
func (c *conn) credentials() error {
	cfg := c.cfg
	switch {
	case cfg.EAP != nil && (cfg.Passphrase != "" || cfg.RequireSAE):
		return errors.New("EAP (WPA2/WPA3-Enterprise) goes without a passphrase, and without SAE")
	case cfg.EAP != nil:
		if err := cfg.EAP.Validate(); err != nil {
			return err
		}
		var err error
		c.eap, err = cfg.EAP.Load()
		return err
	case cfg.Passphrase == "":
		return errors.New("no passphrase")
	}
	var err error
	c.pmk, err = pmkFromPassphrase(cfg.Passphrase, cfg.SSID)
	if !isHexPSK(cfg.Passphrase) {
		c.password = []byte(cfg.Passphrase)
	}
	switch {
	case c.pmk == nil && c.password == nil:
		return err
	case cfg.RequireSAE && c.password == nil:
		return errors.New("SAE, which the configuration requires, needs the passphrase, not the PSK")
	}
	if err != nil && !cfg.RequireSAE {
		// SAE takes passwords of any length.
		c.logf("passphrase not usable for WPA2 (%v): connecting only with WPA3 (SAE)", err)
	}
	return nil
}

// conn holds what persists across connection attempts.
type conn struct {
	// config
	cfg      Config
	ssid     []byte
	pmk      []byte        // for PSK (nil: the passphrase is not one WPA2 allows)
	password []byte        // for SAE (nil: we only have the PSK)
	eap      *eap.Settings // for WPA2/WPA3-Enterprise (nil: a network with a passphrase)
	logf     func(string, ...any)
	// floor is a time before which the clock cannot be right.
	floor time.Time

	// state
	knownTime time.Time // the last one in the state file (see rememberTime)
	pmksa     *pmksa    // of the last EAP authentication, to offer the network's APs
	// roamTo is the AP to connect to next, without a scan:
	// the last connection ended to roam to it (see roam.go).
	roamTo  *bss
	avoids  map[string]time.Time // BSSID → until when to prefer other APs
	ifindex int                  // 0: none yet
	// saeOnly is set once an AP of the network disabled WPA3 transition mode
	// (Transition Disable KDE in a message 3/4 of a connection with SAE):
	// the network's operator says that all its APs do SAE.
	// From then on, we use only SAE with this network, never PSK,
	// whatever an AP in range announces.
	// We remember it in Config.StateFile;
	// saeOnlySaved is whether that worked (or it comes from there).
	saeOnly, saeOnlySaved bool
	// saeFailures counts the attempts with SAE
	// that failed before the connection was authorized,
	// since the last connection with SAE that lasted.
	// From maxSAEFailures on, we stop preferring SAE (see capabilities.pskFirst):
	// an AP whose SAE does not work must not keep us off a network
	// that still offers WPA2.
	// A failed attempt with PSK, or retrySAEAfter, starts the count again.
	saeFailures int
	pskSince    time.Time // when saeFailures reached maxSAEFailures
	// rekeys is how the AP of the last connection renewed the group key
	// (see rekeyWatch).
	rekeys       rekeyMemory
	operstateErr error // the last one, to log it once
}

func (c *conn) run(ctx context.Context) error {
	// For whatever uses the interface after us.
	defer func() {
		if c.ifindex != 0 {
			c.setOperstate(linkModeDefault, operUp)
		}
	}()
	b := newBackoff()
	radioOff := false
	for local := 0; ; {
		res, err := c.connect(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, unix.ERFKILL) {
			// Not a failure: someone switched the radio off,
			// e.g. with a laptop's airplane mode.
			if !radioOff {
				c.logf("%v: waiting for it to be switched on", err)
			}
			radioOff = true
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(radioOffPoll):
			}
			continue
		}
		if radioOff {
			c.logf("the radio is switched on again")
			radioOff = false
		}
		c.finished(res)
		if res.roamTo != nil {
			c.logf("%v", err)
			c.roamTo, local = res.roamTo, 0
			if res.lasted {
				// As after any connection that lasted:
				// should the new AP fail, the failures before do not count.
				*b = *newBackoff()
			}
			continue
		}
		if failedOnOurSide(res, err) {
			if local++; local >= maxLocalFailures {
				return fmt.Errorf("%d connection attempts in a row failed on our side, the last one with: %w", local, err)
			}
		} else {
			local = 0
		}
		delay := b.after(res)
		c.logf("%v; reconnecting in %v", err, delay)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

// cause is why a connection attempt failed, or a connection ended,
// as far as we can tell.
// It decides how long we wait before the next attempt (see backoff).
//
// Nothing an AP sends before the 4-way handshake completes is authenticated:
// anyone in radio range can make an attempt fail,
// with any of these causes but causeLocal.
type cause int

const (
	// The AP did not answer, refused, or dropped us,
	// or we could not make sense of what it sent. The default.
	causeAP cause = iota
	// We found no AP of the network that we can join.
	causeNoAP
	// The AP seems to have another passphrase.
	causeCredentials
	// The interface, the driver or the kernel failed us.
	causeLocal
)

// causeError is an error with a cause other than causeAP.
type causeError struct {
	cause cause
	err   error
}

func (e *causeError) Error() string { return e.err.Error() }
func (e *causeError) Unwrap() error { return e.err }

func local(err error) error { return withCause(causeLocal, err) }

// withCause marks err (if not nil, and not marked yet).
func withCause(c cause, err error) error {
	if _, ok := errors.AsType[*causeError](err); err == nil || ok {
		return err
	}
	return &causeError{cause: c, err: err}
}

func causeOf(err error) cause {
	if ce, ok := errors.AsType[*causeError](err); ok {
		return ce.cause
	}
	return causeAP
}

// result is how a connection attempt went.
type result struct {
	ap         net.HardwareAddr // the AP we tried (nil: we did not get that far)
	sae        bool             // with SAE
	cause      cause            // why it ended
	authorized bool             // the 4-way handshake completed
	lasted     bool             // the connection was authorized for minSessionTime or longer
	rekeys     rekeyMemory      // for the next connection with ap
	// With EAP: the PMK to offer next time (nil: none new),
	// and whether we offered one this time.
	pmksa      *pmksa
	offeredPMK bool
	roamTo     *bss // the connection ended to roam to this AP (see roam.go)
}

// backoff decides how long Run waits before the next attempt:
// longer after each failure, counted separately by cause.
type backoff struct {
	credentials, retry, scan time.Duration // the next delay for causeCredentials, causeAP, and the others
}

func newBackoff() *backoff {
	return &backoff{credentials: minBackoff, retry: minBackoff, scan: minBackoff}
}

func (b *backoff) after(res result) time.Duration {
	next := func(d *time.Duration, limit time.Duration) time.Duration {
		delay := *d
		*d = min(2**d, limit)
		return delay
	}
	switch {
	case res.lasted:
		*b = *newBackoff()
		return reconnectDelay
	case res.cause == causeCredentials:
		return next(&b.credentials, maxBackoff)
	case res.cause == causeAP:
		// We found the AP: the next time we do not, start over.
		b.scan = minBackoff
		return next(&b.retry, maxRetryBackoff)
	}
	return next(&b.scan, maxRetryBackoff)
}

// failedOnOurSide tells whether an attempt counts towards maxLocalFailures.
// Lost events (ENOBUFS) do not, though they end the session:
// frames in the AP's name are events, too,
// so anyone in range can make the kernel run out of room for them.
func failedOnOurSide(res result, err error) bool {
	return res.cause == causeLocal && !res.lasted && !errors.Is(err, unix.ENOBUFS)
}

// finished takes note of how a connection attempt went.
func (c *conn) finished(res result) {
	now := time.Now()
	maps.DeleteFunc(c.avoids, func(_ string, until time.Time) bool { return now.After(until) })
	failedWithAP := res.ap != nil && !res.lasted && res.cause != causeLocal && res.roamTo == nil
	if failedWithAP {
		c.avoids[string(res.ap)] = now.Add(avoidFailedAP)
	}
	// Only after a connection that got a group key:
	// an attempt that did not (no AP found, or an AP that failed us)
	// has learned nothing, and must not make us forget
	// what we learned about the AP before.
	if !res.rekeys.gtkAt.IsZero() {
		c.rekeys = res.rekeys
	}
	switch {
	case res.pmksa != nil:
		c.pmksa = res.pmksa
	case res.offeredPMK && !res.authorized && c.pmksa != nil:
		// Whatever went wrong, the next attempt authenticates afresh.
		c.logf("forgetting the cached PMK")
		c.pmksa = nil
	}
	switch wasPSKFirst := c.pskFirst(); {
	case res.sae && res.lasted:
		c.saeFailures = 0
	case res.sae && failedWithAP && !res.authorized:
		// Once the connection was authorized, SAE has worked:
		// whoever can end a connection (by jamming, say)
		// must not get us to use PSK.
		if c.saeFailures++; c.saeFailures == maxSAEFailures {
			c.pskSince = now
			if c.pmk != nil && !c.cfg.RequireSAE && !c.saeOnly {
				c.logf("SAE failed %d times in a row: trying WPA2 (PSK) as well, if the network offers it", c.saeFailures)
			}
		}
	case wasPSKFirst && failedWithAP:
		c.saeFailures = 0 // PSK does not work either
	}
}

// pskFirst reports whether SAE failed so often that we stop preferring it
// (see conn.saeFailures).
func (c *conn) pskFirst() bool {
	if c.saeFailures >= maxSAEFailures && time.Since(c.pskSince) >= retrySAEAfter {
		c.saeFailures = 0
	}
	return c.saeFailures >= maxSAEFailures
}

// connect makes one connection attempt
// and follows the connection until it is lost or ctx is canceled.
func (c *conn) connect(ctx context.Context) (res result, err error) {
	// Whatever fails before we chose an AP failed on our side.
	defer func() {
		if res.cause = causeOf(err); res.ap == nil && res.cause == causeAP {
			res.cause = causeLocal
		}
	}()
	ifi, err := net.InterfaceByName(c.cfg.Interface)
	if err != nil {
		return res, err
	}
	if err := linkUp(ifi.Name); err != nil {
		return res, fmt.Errorf("bringing %s up: %w", ifi.Name, err)
	}
	// Every time: the interface may be a new one,
	// e.g. a USB stick that came back.
	c.ifindex = ifi.Index
	c.setOperstate(linkModeDormant, operDormant)
	nl, err := dialNL80211(ifi.Index)
	if err != nil {
		return res, err
	}
	// Closing the sockets makes the goroutines return,
	// for which we wait: none outlives the attempt.
	events := make(chan event)
	done := make(chan struct{})
	var forwarding sync.WaitGroup
	defer forwarding.Wait()
	defer nl.close()
	defer close(done)

	left, err := nl.checkStation()
	if err != nil {
		return res, fmt.Errorf("%s: %w", ifi.Name, err)
	}
	if left != nil {
		c.logf("%s is connected to %q, by another program: disconnecting", ifi.Name, left)
		if err := nl.takeOver(ctx); err != nil {
			return res, err
		}
	}
	w, err := nl.wiphy()
	if err != nil {
		return res, err
	}
	if err := nl.listen(w); err != nil {
		return res, err
	}
	forwarding.Go(func() { nl.forwardEvents(events, done) })
	labor := newLabor(w, nl, c.cfg)

	ap := c.roamTarget(c.capabilities(w, labor))
	if ap == nil {
		c.logf("scanning for SSID %q", c.ssid)
		probe := []byte{}
		if c.cfg.Hidden {
			probe = c.ssid
		}
		maxAge, err := nl.scan(ctx, probe, events)
		if err != nil {
			return res, err
		}
		bsses, err := nl.scanResults()
		if err != nil {
			return res, err
		}
		if ap, err = c.chooseAP(bsses, maxAge, c.capabilities(w, labor)); err != nil {
			return res, err
		}
	}

	send := func(frame []byte, inClear bool) error {
		return nl.sendEAPOL(ap.bssid, frame, inClear)
	}
	var probeAP func() error
	if labor.eapolOnPacketSocket(ap.n) {
		// Before we connect, so that no frame gets lost.
		p, err := listenEAPOL(ifi)
		if err != nil {
			return res, err
		}
		defer p.close()
		forwarding.Go(func() { p.forwardEvents(events, done) })
		send = func(frame []byte, _ bool) error { return p.send(ap.bssid, frame) }
		c.logf("exchanging EAPOL frames via a packet socket")
	}

	if labor.probesAP() {
		p, err := dialAPProbe(ifi)
		if err != nil {
			return res, err
		}
		defer p.close()
		probeAP = func() error { return p.send(ap.bssid) }
	}

	if ap.n.mfp && labor.saQueryErr != nil {
		c.logf("cannot receive SA query responses (%v): we will not notice when the AP lost our association until it disconnects us", labor.saQueryErr)
	}
	c.logf("connecting to %v (%d MHz, %v)", ap.bssid, ap.freqMHz, ap.n)
	cached := c.offerPMK(ap, ifi.HardwareAddr, labor)
	s := &session{
		drv:  nl,
		ap:   ap.bssid,
		send: send,
		logf: c.logf,
		authorized: func() {
			c.setOperstate(linkModeDormant, operUp)
			c.rememberTime(time.Now())
		},
		clockRight: func() { c.rememberTime(time.Now()) },

		disableTransition: c.disableTransition,
		saQuery:           ap.n.mfp && labor.asksSAQuery(),
		stationCheck:      labor.stationCheck(),
		probeAP:           probeAP,
		join:              &joining{candidate: ap, own: ifi.HardwareAddr, overNL80211: labor.eapolOverNL80211},
		hs: &handshake{
			akm:     ap.n.akm,
			ciphers: ap.n.ciphers,
			aa:      ap.bssid,
			spa:     ifi.HardwareAddr,
			rsne:    ap.n.own,
			apRSNE:  ap.rsnes[0],
			apRSNXE: ap.rsnxe,
			mfp:     ap.n.mfp,

			rsnOverriding: labor.rsnOverriding(),
			apOverrides:   ap.overrides,
			noPTKRekey:    labor.noPTKRekey,
		},
	}
	if ap.n.akm.eap {
		// The PMK comes from EAP, after the association.
		s.eap, s.eapMethod, s.eapIdentity = eap.NewPeer(c.eap, c.logf), c.eap.Method(), c.eap.OuterIdentity()
	}
	if labor.roams() {
		s.roam = c.newRoaming(nl, ap, func() capabilities { return c.capabilities(w, labor) })
	}
	if cached != nil {
		// Unless the AP starts EAP: it then no longer has the PMK.
		s.hs.pmk, s.cached = cached.pmk, cached
		s.setRecheck(cached.recheck)
	}
	s.rekeys.carried = c.rekeys.of(ap.bssid)
	if err := c.join(nl, s); err != nil {
		return res, fmt.Errorf("connecting: %w", err)
	}
	res.ap, res.sae = ap.bssid, ap.n.akm.sae
	err = s.run(ctx, events)
	if rt, ok := errors.AsType[*roamTo](err); ok {
		res.roamTo = rt.cand.bss
	}
	c.rememberTime(time.Now())
	res.rekeys = s.rekeys.memory(ap.bssid)
	res.authorized = !s.authorizedAt.IsZero()
	res.lasted = res.authorized && time.Since(s.authorizedAt) >= minSessionTime
	if s.eap != nil {
		res.offeredPMK = s.cached != nil
		if res.authorized {
			res.pmksa = s.pmksa()
		}
	}
	return res, err
}

// offerPMK names the PMK of the last EAP authentication, if we may use it,
// in the RSN element that we send ap (see pmksa.go), and returns it.
func (c *conn) offerPMK(ap *candidate, own net.HardwareAddr, labor labor) *pmksa {
	if !ap.n.akm.eap || !labor.cachesPMKs() || !c.pmksa.usable(ap.n.akm, time.Now()) {
		return nil
	}
	id := pmkid(ap.n.akm, c.pmksa.pmk, ap.bssid, own)
	n := *ap.n
	n.own = withPMKID(n.own, id)
	ap.n = &n
	c.logf("offering the PMK of the EAP authentication through %v (PMKID %x)", c.pmksa.aa, id)
	return c.pmksa
}

// setOperstate sets the interface's operational state (see operstate.go).
// A failure is not worth ending a connection for.
func (c *conn) setOperstate(linkMode, state uint8) {
	err := setOperstate(c.ifindex, linkMode, state)
	if err != nil && (c.operstateErr == nil || err.Error() != c.operstateErr.Error()) {
		c.logf("setting the operational state of %s: %v", c.cfg.Interface, err)
	}
	c.operstateErr = err
}

// join starts joining the session's AP.
// With SAE, we authenticate first (see session.joinWithSAE), then associate.
// Otherwise, the kernel authenticates (open system) and associates in one step.
func (c *conn) join(nl *nl80211, s *session) error {
	switch {
	case s.join.n.akm.eap:
		return nl.connect(s.join)
	case !s.join.n.akm.sae:
		s.hs.pmk = c.pmk
		return nl.connect(s.join)
	case s.join.n.offload:
		s.join.saePassword = c.password
		return nl.connect(s.join)
	case s.join.n.external:
		// The driver asks for SAE once the firmware is ready for it.
		s.newSAE = func() (*sae.Exchange, error) { return c.newSAE(s.join) }
		return nl.connect(s.join)
	}
	var err error
	if s.sae, err = c.newSAE(s.join); err != nil {
		return err
	}
	return nl.authenticate(s.join, s.sae.Commit())
}

// disableTransition makes us use only SAE with the network from now on.
func (c *conn) disableTransition() {
	name := c.cfg.StateFile
	if !c.saeOnly {
		c.saeOnly = true
		if name == "" {
			c.logf("the network disabled WPA3 transition mode: using only SAE from now on")
		} else {
			c.logf("the network disabled WPA3 transition mode: using only SAE from now on (to allow WPA2 again, delete %s)", name)
		}
	}
	if name == "" || c.saeOnlySaved {
		return
	}
	// Also if an earlier attempt failed: the AP says so with every
	// 4-way handshake, and the file may be readable by now.
	if err := c.rememberSAEOnly(name); err != nil {
		c.logf("remembering that in %s: %v (using only SAE until the process exits)", name, err)
		return
	}
	c.saeOnlySaved = true
}

// capabilities is what we can do with the driver, the configuration
// and what we learned about the network.
func (c *conn) capabilities(w *wiphyInfo, labor labor) capabilities {
	can := capabilities{
		ciphers:       w.ciphers,
		mfpOptional:   labor.mfpOptional(),
		rsnOverriding: labor.rsnOverriding(),
		requireMFP:    c.cfg.RequireMFP,
		eap:           c.eap != nil,
		psk:           c.pmk != nil && !c.cfg.RequireSAE && !c.saeOnly,
		noPSK:         "needs a passphrase of 8 to 63 characters, or the PSK",
		pskFirst:      c.pskFirst(),
		sae:           labor.sae,
		noSAE:         labor.noSAE,
	}
	switch {
	case labor.sae != saeNone && c.password == nil:
		can.sae, can.noSAE = saeNone, "needs the passphrase, not the PSK"
	case labor.sae == saeInFirmware && len(c.password) > maxFirmwareSAEPassword:
		// nl80211 refuses a longer NL80211_ATTR_SAE_PASSWORD
		// (SAE_PASSWORD_MAX_LEN), and so would brcmfmac.
		can.sae, can.noSAE = saeNone, fmt.Sprintf("the firmware takes a password of up to %d bytes", maxFirmwareSAEPassword)
	}
	switch {
	case c.cfg.RequireSAE:
		can.noPSK = "the configuration requires SAE"
	case c.saeOnly:
		can.noPSK = "the network disabled WPA3 transition mode"
	}
	return can
}
