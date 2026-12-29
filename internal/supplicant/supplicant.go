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
//   - Beacon protection only where the driver checks beacons,
//     and without saying so in our association request
//     (Extended Capabilities bit 84), like wpa_supplicant:
//     hostapd sends the BIGTK to every station with management frame protection.
//   - Multi-Link Operation (Wi-Fi 7, see mlo.go) only with SAE,
//     on the links the AP had when we associated,
//     and without choosing among them: we ask for all.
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
	"strings"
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

	// Networks, if not empty, are the networks to connect to,
	// instead of the one that SSID, Passphrase, EAP, Hidden,
	// RequireSAE and RequireMFP describe:
	// e.g. the one at home and eduroam, on a laptop.
	// Each scan looks for all of them,
	// and we connect to the first one in this list
	// that has an AP we can use (see chooseNetwork).
	Networks []Network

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
	// for a better AP of the network (see roam.go; 0: -70 dBm),
	// for an AP on 2.4 GHz. On 5 and 6 GHz, it is 6 dB lower.
	// Setting it is only useful for testing.
	RoamThreshold int

	// NoPTKRekey treats the driver as one
	// that cannot replace the pairwise key safely, as most cannot:
	// we then reconnect when the AP renews the key. For testing.
	NoPTKRekey bool

	// NoBeaconProtection leaves the AP's BIGTK uninstalled
	// (see handshake.beaconProt):
	// the kernel then takes any beacon in the AP's name, forged or not.
	// For an AP whose beacon protection is broken,
	// whose beacons the kernel would otherwise drop, and with them the connection.
	NoBeaconProtection bool

	// Logf is where the log goes (nil: log.Printf).
	Logf func(format string, v ...any)

	// Authorized, if not nil, is called with true
	// once the connection is ready for data frames,
	// and with false when that connection is lost.
	// It is called from the goroutine of Run, and must not block.
	Authorized func(bool)

	// Status, if not nil, is called as connection attempts progress,
	// for programs that show it.
	// It is called from the goroutine of Run, and must not block.
	Status func(Status)
}

// Network is a network to connect to:
// the fields of the same name in Config.
type Network struct {
	SSID       string
	Passphrase string
	// SAEPassword, if set, is the password for WPA3 (SAE)
	// in place of Passphrase, like wpa_supplicant's sae_password.
	// It is always a password, also when it is 64 hexadecimal digits.
	SAEPassword string
	EAP         *eap.Config
	Hidden      bool
	RequireSAE  bool
	RequireMFP  bool
	// Open says that the network has no encryption:
	// no passphrase, no EAP.
	// Everyone in range reads what we send and receive,
	// and anyone can run an AP with its name.
	Open bool
}

// String leaves the passphrase out,
// so that printing a configuration, as with %v, cannot leak it into a log.
func (n Network) String() string {
	switch {
	case n.Open:
		return fmt.Sprintf("{SSID:%q Hidden:%v Open:true}", n.SSID, n.Hidden)
	case n.EAP != nil:
		return fmt.Sprintf("{SSID:%q Hidden:%v RequireMFP:%v EAP:%v}", n.SSID, n.Hidden, n.RequireMFP, n.EAP)
	}
	return fmt.Sprintf("{SSID:%q Hidden:%v RequireSAE:%v RequireMFP:%v}", n.SSID, n.Hidden, n.RequireSAE, n.RequireMFP)
}

// String leaves the passphrases out, like Network.String.
func (c Config) String() string {
	nets := c.Networks
	if len(nets) == 0 {
		nets = []Network{{SSID: c.SSID, Passphrase: c.Passphrase, EAP: c.EAP, Hidden: c.Hidden, RequireSAE: c.RequireSAE, RequireMFP: c.RequireMFP}}
	}
	return fmt.Sprintf("{Interface:%s Networks:%v}", c.Interface, nets)
}

// Validate reports what Run would refuse about the configuration
// before it tries to connect.
func (c Config) Validate() error {
	c.Logf = func(string, ...any) {}
	_, err := newConn(c)
	return err
}

// networks returns the configured networks, in order of preference.
func (c Config) networks() ([]Network, error) {
	one := Network{SSID: c.SSID, Passphrase: c.Passphrase, EAP: c.EAP, Hidden: c.Hidden, RequireSAE: c.RequireSAE, RequireMFP: c.RequireMFP}
	switch {
	case len(c.Networks) == 0:
		return []Network{one}, nil
	case one != Network{}:
		return nil, errors.New("networks go either in Networks, or in SSID, Passphrase, EAP, Hidden, RequireSAE and RequireMFP, not in both")
	}
	return c.Networks, nil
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
	if cfg.Authorized == nil {
		cfg.Authorized = func(bool) {}
	}
	if cfg.Status == nil {
		cfg.Status = func(Status) {}
	}
	switch cfg.EAPOLTransport {
	case "", "nl80211", "packet":
	default:
		return nil, fmt.Errorf("unknown EAPOL transport %q, want nl80211 or packet", cfg.EAPOLTransport)
	}
	c := &conn{
		cfg:    cfg,
		logf:   cfg.Logf,
		avoids: make(map[string]time.Time),
	}
	st, err := readState(cfg.StateFile)
	if err != nil {
		c.logf("reading %s: %v", cfg.StateFile, err)
	}
	c.floor, c.knownTime = eap.BuildFloor(), st.KnownTime
	if c.knownTime.After(c.floor) {
		c.floor = c.knownTime
	}
	nets, err := cfg.networks()
	if err != nil {
		return nil, err
	}
	for _, n := range nets {
		nw, err := c.newNetwork(n, st)
		if err == nil && slices.ContainsFunc(c.nets, func(other *network) bool { return other.config.SSID == n.SSID }) {
			err = errors.New("configured twice")
		}
		if err != nil && len(cfg.Networks) > 0 {
			return nil, fmt.Errorf("network %q: %w", n.SSID, err)
		}
		if err != nil {
			return nil, err
		}
		c.nets = append(c.nets, nw)
	}
	c.network = c.nets[0]
	return c, nil
}

const maxSSIDLen = 32 // IEEE 802.11-2020, 9.4.2.2

// newNetwork makes a configured network, with what the state file
// has about it. It turns the configuration into what the methods need:
// the PMK for WPA2, the password for WPA3,
// or the certificates and settings for EAP.
func (c *conn) newNetwork(n Network, st state) (*network, error) {
	nw := &network{config: n, ssid: []byte(n.SSID)}
	// An empty SSID would match the APs that hide theirs.
	if len(n.SSID) < 1 || len(n.SSID) > maxSSIDLen {
		return nil, fmt.Errorf("SSID %q: want 1 to %d bytes", n.SSID, maxSSIDLen)
	}
	about := ""
	if len(c.cfg.Networks) > 0 {
		about = fmt.Sprintf("network %q: ", n.SSID)
	}
	switch {
	case n.Open && (n.EAP != nil || n.Passphrase != "" || n.SAEPassword != "" || n.RequireSAE || n.RequireMFP):
		return nil, errors.New("an open network goes without a passphrase, EAP, SAE and management frame protection")
	case n.Open:
		return nw, nil
	case n.EAP != nil && (n.Passphrase != "" || n.SAEPassword != "" || n.RequireSAE):
		return nil, errors.New("EAP (WPA2/WPA3-Enterprise) goes without a passphrase, and without SAE")
	case n.EAP != nil:
		if err := n.EAP.Validate(); err != nil {
			return nil, err
		}
		var err error
		if nw.eap, err = n.EAP.Load(); err != nil {
			return nil, err
		}
		nw.eap.SetFloor(c.floor)
		return nw, nil
	case n.Passphrase == "" && n.SAEPassword == "":
		return nil, errors.New("no passphrase")
	}
	var err error
	if n.Passphrase != "" {
		nw.pmk, err = pmkFromPassphrase(n.Passphrase, n.SSID)
	}
	switch {
	case n.SAEPassword != "":
		nw.password = []byte(n.SAEPassword)
	case !isHexPSK(n.Passphrase):
		nw.password = []byte(n.Passphrase)
	}
	switch {
	case nw.pmk == nil && nw.password == nil:
		return nil, err
	case n.RequireSAE && nw.password == nil:
		return nil, errors.New("SAE, which the configuration requires, needs the passphrase, not the PSK")
	}
	if err != nil && !n.RequireSAE {
		// SAE takes passwords of any length.
		c.logf("%spassphrase not usable for WPA2 (%v): connecting only with WPA3 (SAE)", about, err)
	}
	if slices.Contains(st.SAEOnly, hex.EncodeToString(nw.ssid)) {
		nw.saeOnly, nw.saeOnlySaved = true, true
		c.logf("%sthe network disabled WPA3 transition mode earlier: using only SAE (to allow WPA2 again, delete %s)", about, c.cfg.StateFile)
	}
	return nw, nil
}

// conn holds what persists across connection attempts.
type conn struct {
	// config
	cfg  Config
	nets []*network // the configured networks, in order of preference
	logf func(string, ...any)
	// floor is a time before which the clock cannot be right.
	floor time.Time

	// state
	// network is the one of the current connection attempt, or of the last:
	// one of nets. Its fields are the conn's, e.g. c.ssid.
	*network
	knownTime time.Time // the last one in the state file (see rememberTime)
	// lastFreqs are the channels of the AP of a connection
	// that lasted and just ended: the next attempt scans it first (see findAP).
	// lastN is what we had negotiated with that AP.
	lastFreqs []uint32
	lastN     *negotiation
	// roamTo is the AP to connect to next, without a scan:
	// the last connection ended to roam to it (see roam.go).
	roamTo *candidate
	// steeredFrom is the AP that the last connection left
	// because it asked us to (see roaming.steeredFrom; nil: none).
	steeredFrom net.HardwareAddr
	// upInterval is how long the next connection on 2.4 GHz waits
	// before it looks for an AP on 5 or 6 GHz (0: roamScanInterval).
	// It grows with each roam to 2.4 GHz, also with connections
	// on 5 or 6 GHz in between: where the signal there is at the edge,
	// we must not go back and forth between the bands every 30 s.
	// A roam comes from a scan of all channels,
	// so there is no hurry to look again.
	// Any other connection may come from a scan of a few channels,
	// and starts over.
	upInterval time.Duration
	avoids     map[string]time.Time // BSSID → until when to prefer other APs
	ifindex    int                  // 0: none yet
	// rekeys is how the AP of the last connection renewed the group key
	// (see rekeyWatch).
	rekeys       rekeyMemory
	operstateErr error // the last one, to log it once
}

// network is a configured network, and what we learned about it.
type network struct {
	// config
	config   Network
	ssid     []byte
	pmk      []byte        // for PSK (nil: the passphrase is not one WPA2 allows)
	password []byte        // for SAE (nil: we only have the PSK)
	eap      *eap.Settings // for WPA2/WPA3-Enterprise (nil: a network with a passphrase)

	// state
	pmksa *pmksa // of the last EAP authentication, to offer the network's APs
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
		c.ended(res, err)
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
		if res.tryOthers() {
			// Without waiting, and without a scan (see findAP):
			// the scan that found the AP is fresh.
			// It counts as no failure for the backoff:
			// every AP gets one such attempt (see conn.avoids).
			c.logf("%v; trying another AP", err)
			continue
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
	roamTo     *candidate // the connection ended to roam to this AP (see roam.go)
	steered    bool       // the AP we left asked us to move there
	freqs      []uint32   // the AP's channels (nil: it is not where the connection ended)
	// others: the scan that found ap found other APs of the network
	// that did not fail recently.
	others bool
	n      *negotiation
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

// tryOthers reports whether, after res, we try another AP of the network
// right away: the AP failed us before the connection was authorized,
// as one does that steers us to another band
// (status 37, "request declined", on 2.4 GHz),
// and the scan had found others.
// Not when the passphrase seems wrong: it is the network's.
func (res result) tryOthers() bool {
	return res.ap != nil && !res.authorized && res.cause == causeAP && res.others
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
	c.steeredFrom = nil
	if res.roamTo != nil && res.steered {
		c.steeredFrom = res.ap
	}
	switch {
	case res.roamTo == nil:
		c.upInterval = 0
	case !res.roamTo.above24():
		c.upInterval = longer(c.upInterval)
	}
	c.lastFreqs, c.lastN = nil, nil
	if res.lasted {
		c.lastFreqs, c.lastN = res.freqs, res.n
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
			if c.pmk != nil && !c.config.RequireSAE && !c.saeOnly {
				c.logf("SAE failed %d times in a row: trying WPA2 (PSK) as well, if the network offers it", c.saeFailures)
			}
		}
	case wasPSKFirst && failedWithAP:
		c.saeFailures = 0 // PSK does not work either
	}
}

// pskFirst reports whether SAE failed so often that we stop preferring it
// (see conn.saeFailures).
func (nw *network) pskFirst() bool {
	if nw.saeFailures >= maxSAEFailures && time.Since(nw.pskSince) >= retrySAEAfter {
		nw.saeFailures = 0
	}
	return nw.saeFailures >= maxSAEFailures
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
		c.cfg.Status(Status{State: StateScanning})
		can := func(nw *network) capabilities { return nw.capabilities(w, labor) }
		fresh := func() (*candidate, error) {
			bsses, err := nl.scanResults()
			if err != nil {
				return nil, err
			}
			return c.chooseNetwork(bsses, scanTimeout, can)
		}
		ap, err = c.findAP(ctx, fresh, func(freqs []uint32) (*candidate, error) {
			maxAge, err := nl.scanFor(ctx, scanBatches(c.probeSSIDs(), w.maxScanSSIDs), freqs, w.canRandomizeScanAddr(), events)
			if err != nil {
				return nil, err
			}
			bsses, err := nl.scanResults()
			if err != nil {
				return nil, err
			}
			return c.chooseNetwork(bsses, maxAge, can)
		})
		if err != nil {
			return res, err
		}
	}
	c.network = ap.nw

	send := func(frame []byte, inClear bool) error {
		return nl.sendEAPOL(ap.addr(), frame, inClear)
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
		send = func(frame []byte, _ bool) error { return p.send(ap.addr(), frame) }
		c.logf("exchanging EAPOL frames via a packet socket")
	}

	if labor.probesAP() {
		p, err := dialAPProbe(ifi)
		if err != nil {
			return res, err
		}
		defer p.close()
		probeAP = func() error { return p.send(ap.addr()) }
	}

	if ap.n.mfp && labor.saQueryErr != nil {
		c.logf("cannot receive SA query responses (%v): we will not notice when the AP lost our association until it disconnects us", labor.saQueryErr)
	}
	c.logf("connecting to %v (%d MHz, %v)", ap.bssid, ap.freqMHz, ap.n)
	if ap.links != nil {
		c.logf("as part of the AP MLD %v, on links %s", ap.addr(), linksString(ap.links))
	}
	var apRSNE []byte // none: an open network
	if len(ap.rsnes) > 0 {
		apRSNE = ap.rsnes[0]
	}
	cached := c.offerPMK(ap, ifi.HardwareAddr, labor)
	var extCapa []byte
	if labor.answersBTM() {
		extCapa = extCapaElement(w.extCapa)
	}
	s := &session{
		drv:  nl,
		ap:   ap.addr(),
		send: send,
		logf: c.logf,
		authorized: func() {
			c.setOperstate(linkModeDormant, operUp)
			c.rememberTime(time.Now())
			c.cfg.Status(Status{State: StateCompleted, BSSID: ap.bssid, AKM: ap.n.akm.suite})
			c.cfg.Authorized(true)
			c.rememberChannels(ap)
		},
		status:     func(state string) { c.cfg.Status(Status{State: state, BSSID: ap.bssid, AKM: ap.n.akm.suite}) },
		clockRight: func() { c.rememberTime(time.Now()) },

		disableTransition: c.disableTransition,
		saQuery:           ap.n.mfp && labor.asksSAQuery(),
		stationCheck:      labor.stationCheck(),
		probeAP:           probeAP,
		join:              &joining{candidate: ap, own: ifi.HardwareAddr, overNL80211: labor.eapolOverNL80211, extCapa: extCapa},
		hs: &handshake{
			akm:        ap.n.akm,
			ciphers:    ap.n.ciphers,
			aa:         ap.addr(),
			spa:        ifi.HardwareAddr,
			rsne:       ap.n.own,
			apLink:     apLink{apRSNE: apRSNE, apRSNXE: ap.rsnxe, apOverrides: ap.overrides},
			mfp:        ap.n.mfp,
			beaconProt: labor.beaconProt,

			rsnOverriding: labor.rsnOverriding(),
			noPTKRekey:    labor.noPTKRekey,
		},
	}
	if ap.n.akm.eap {
		// The PMK comes from EAP, after the association.
		s.eap, s.eapMethod, s.eapIdentity = eap.NewPeer(c.eap, c.logf), c.eap.Method(), c.eap.OuterIdentity()
	}
	if labor.roams() {
		s.roam = c.newRoaming(nl, ap, func() capabilities { return ap.nw.capabilities(w, labor) })
		s.roam.probes = scanBatches(s.roam.probes, w.maxScanSSIDs)[0]
		s.roam.own = ifi.HardwareAddr
	}
	if cached != nil {
		// Unless the AP starts EAP: it then no longer has the PMK.
		s.hs.pmk, s.cached = cached.pmk, cached
		s.setRecheck(cached.recheck)
	}
	s.rekeys.carried = c.rekeys.of(ap.addr())
	state := StateAssociating
	if ap.n.akm.sae && !ap.n.offload {
		state = StateAuthenticating
	}
	c.cfg.Status(Status{State: state, BSSID: ap.bssid, AKM: ap.n.akm.suite})
	if err := c.join(nl, s); err != nil {
		return res, fmt.Errorf("connecting: %w", err)
	}
	res.ap, res.sae, res.freqs, res.n, res.others = ap.addr(), ap.n.akm.sae, ap.linkFreqs(), ap.n, ap.others
	err = s.run(ctx, events)
	if s.roam != nil && s.roam.upward {
		c.upInterval = s.roam.interval
	}
	if s.roamed {
		res.freqs = nil
	}
	if rt, ok := errors.AsType[*roamTo](err); ok {
		res.roamTo, res.steered = rt.cand, rt.steered
	}
	c.rememberTime(time.Now())
	res.rekeys = s.rekeys.memory(ap.addr())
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

// ended tells Config.Authorized and Config.Status
// that an attempt to connect, or the connection it led to, ended.
func (c *conn) ended(res result, err error) {
	if res.authorized {
		c.cfg.Authorized(false)
	}
	c.cfg.Status(Status{State: StateDisconnected, BSSID: res.ap, Err: err, Credentials: res.cause == causeCredentials})
}

// findAP chooses an AP with scan,
// which scans the channels freqs (nil: all) and chooses.
//
// First, it chooses with fresh,
// among the kernel's scan results no older than a scan can take
// (scanTimeout), whoever scanned: when NetworkManager selects a network,
// it has just scanned, and found the network.
// A scan of our own would take seconds more.
// Not after a connection that lasted: the AP that we lost
// is in those results, and may be gone.
//
// After a connection that lasted,
// it first scans only the channel of that connection's AP,
// which takes a fraction of a second instead of a few seconds:
// the AP usually is still there (it dropped us, or we lost a few beacons),
// or it is back on the same channel.
// The price: if another AP of the network, on another channel,
// would be better by now, we find it only the next time, or by roaming.
//
// Only an AP of that connection's network ends the search.
// An AP of another network on the channel says nothing
// about the networks before it in Config.Networks:
// their APs may be on other channels.
// Likewise, from the fresh results, only an AP of the first network,
// and an AP MLD only with all of its links:
// they may come from a scan of a few channels,
// or from one that is still running (NetworkManager does not wait for it).
//
// An AP of the same network with weaker security than that connection's
// (see weaker) is no reason to stop looking:
// whoever jams our AP and sends beacons on its channel
// would otherwise get us from SAE to PSK,
// while an AP of the network with SAE is on another channel.
func (c *conn) findAP(ctx context.Context, fresh func() (*candidate, error), scan func(freqs []uint32) (*candidate, error)) (*candidate, error) {
	what := fmt.Sprintf("SSID %q", c.nets[0].ssid)
	if len(c.nets) > 1 {
		var ssids []string
		for _, nw := range c.nets {
			ssids = append(ssids, string(nw.ssid))
		}
		what = fmt.Sprintf("SSIDs %q", ssids)
	}
	if c.lastFreqs == nil {
		c.logf("looking for %s in the scan results of the last %v", what, scanTimeout)
		ap, err := fresh()
		switch {
		case err != nil:
		case ap.nw != c.nets[0]:
			c.logf("%v: another network (SSID %q) than the first one", ap.bssid, ap.nw.ssid)
		case c.shortOf(ap) != "":
			c.logf("%v: %s", ap.bssid, c.shortOf(ap))
		case ap.missingLinks() > 0:
			c.logf("%v: its AP MLD has %d more links", ap.bssid, ap.missingLinks())
		default:
			return ap, nil
		}
	}
	if freqs := c.lastFreqs; freqs != nil {
		if len(freqs) == 1 {
			c.logf("scanning for %s on %d MHz, the channel of the last connection", what, freqs[0])
		} else {
			c.logf("scanning for %s on %d MHz, the channels of the last connection", what, freqs)
		}
		ap, err := scan(freqs)
		switch {
		case ctx.Err() != nil:
			return ap, err
		case err != nil:
			c.logf("%v; scanning all channels", err)
		case ap.nw != c.network:
			c.logf("%v: another network (SSID %q) than the last connection's; scanning all channels", ap.bssid, ap.nw.ssid)
		case c.shortOf(ap) != "":
			c.logf("%v: %s; scanning all channels", ap.bssid, c.shortOf(ap))
		default:
			return ap, nil
		}
	}
	c.logf("scanning for %s", what)
	return scan(nil)
}

// shortOf tells why ap, found in a scan of fewer than all channels,
// is no reason to stop looking for an AP ("": it is one).
func (c *conn) shortOf(ap *candidate) string {
	switch {
	case c.lastN != nil && weaker(ap.n, c.lastN):
		return fmt.Sprintf("weaker security (%v) than the last connection's (%v)", ap.n.akm.name, c.lastN.akm.name)
	case ap.avoided:
		return "failed recently"
	}
	return ""
}

// probeSSID is the SSID to probe for when scanning for the network.
// The empty SSID is the wildcard: every AP answers,
// but hidden networks answer without their SSID.
// Probing for a network's SSID finds it even if it is hidden,
// but tells everyone in range which network we look for, wherever we are.
func (nw *network) probeSSID() []byte {
	if nw.config.Hidden {
		return nw.ssid
	}
	return []byte{}
}

// probeSSIDs are the SSIDs to probe for when scanning for all our networks.
func (c *conn) probeSSIDs() [][]byte {
	if len(c.nets) == 1 {
		return [][]byte{c.nets[0].probeSSID()}
	}
	probes := [][]byte{{}}
	for _, nw := range c.nets {
		if nw.config.Hidden {
			probes = append(probes, nw.ssid)
		}
	}
	return probes
}

// chooseNetwork chooses among the scan results for all our networks:
// the best AP (see chooseAP) of the first network in Config.Networks
// whose best AP did not fail recently,
// or else of the first network with an AP that we can use at all.
func (c *conn) chooseNetwork(bsses []*bss, maxAge time.Duration, canFor func(*network) capabilities) (*candidate, error) {
	var fallback *candidate
	var errs []string
	for _, nw := range c.nets {
		cand, err := c.chooseAP(nw, bsses, maxAge, canFor(nw))
		switch {
		case err != nil:
			errs = append(errs, err.Error())
		case !cand.avoided:
			return cand, nil
		case fallback == nil:
			fallback = cand
		}
	}
	if fallback != nil {
		return fallback, nil
	}
	return nil, withCause(causeNoAP, errors.New(strings.Join(errs, "; ")))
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
	case s.join.n.akm.eap, s.join.n.akm == akmOpen:
		// The PMK comes from EAP; or there are no keys at all.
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
func (nw *network) capabilities(w *wiphyInfo, labor labor) capabilities {
	can := capabilities{
		ciphers:       w.ciphers,
		open:          nw.config.Open,
		mfpOptional:   labor.mfpOptional(),
		rsnOverriding: labor.rsnOverriding(),
		requireMFP:    nw.config.RequireMFP,
		eap:           nw.eap != nil,
		psk:           nw.pmk != nil && !nw.config.RequireSAE && !nw.saeOnly,
		noPSK:         "needs a passphrase of 8 to 63 characters, or the PSK",
		pskFirst:      nw.pskFirst(),
		sae:           labor.sae,
		noSAE:         labor.noSAE,
		mlo:           labor.mlo,
	}
	switch {
	case labor.sae != saeNone && nw.password == nil:
		can.sae, can.noSAE = saeNone, "needs the passphrase, not the PSK"
	case labor.sae == saeInFirmware && len(nw.password) > maxFirmwareSAEPassword:
		// nl80211 refuses a longer NL80211_ATTR_SAE_PASSWORD
		// (SAE_PASSWORD_MAX_LEN), and so would brcmfmac.
		can.sae, can.noSAE = saeNone, fmt.Sprintf("the firmware takes a password of up to %d bytes", maxFirmwareSAEPassword)
	}
	switch {
	case nw.config.RequireSAE:
		can.noPSK = "the configuration requires SAE"
	case nw.saeOnly:
		can.noPSK = "the network disabled WPA3 transition mode"
	}
	return can
}
