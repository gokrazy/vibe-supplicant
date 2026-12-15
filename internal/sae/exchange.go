package sae

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	"filippo.io/nistec"
)

// SAE travels in authentication frames (9.3.3.12, 12.4.7):
// commits in transaction 1, then confirms in transaction 2.
const (
	frameControlAuth = 0x00b0 // management frame, subtype authentication
	mgmtHeaderLen    = 2 + 2 + 3*6 + 2
	sourceOffset     = 2 + 2 + 6
	authAlg          = 3     // SAE
	authHeaderLen    = 3 * 2 // algorithm, transaction, status

	txCommit       = 1
	txConfirm      = 2
	groupLen       = 2
	sendConfirm    = 1 // we send one confirm
	sendConfirmLen = 2

	maxTokenRequests = 3 // requests for an anti-clogging token that we answer
	// A token container element holds 254 bytes; hostapd's tokens are 32.
	// A longer one could make our commit too long for the driver.
	maxTokenLen = 254
)

// Elements with an extension ID (9.4.2.1) in commits.
const (
	elemExtension     = 255
	extPasswordID     = 33
	extTokenContainer = 93
	extAKMSuite       = 114
)

// status is the status code of an authentication frame (table 9-50).
type status uint16

const (
	statusSuccess           status = 0
	statusChallengeFailure  status = 15 // the AP rejects our confirm: the password differs
	statusTokenRequired     status = 76 // the AP wants its token in our commit
	statusGroupNotSupported status = 77
	statusHashToElement     status = 126 // success, with a PWE from hash to element
)

var statusNames = map[status]string{
	1:                       "unspecified failure",
	13:                      "authentication algorithm not supported",
	statusChallengeFailure:  "challenge failure",
	17:                      "the AP has too many stations",
	30:                      "refused temporarily, try again later",
	statusTokenRequired:     "anti-clogging token required",
	statusGroupNotSupported: "finite cyclic group not supported",
	123:                     "unknown password identifier",
	statusHashToElement:     "SAE hash to element",
}

func (s status) String() string {
	if name, ok := statusNames[s]; ok {
		return fmt.Sprintf("%d (%s)", uint16(s), name)
	}
	return fmt.Sprintf("%d", uint16(s))
}

// ErrPassword is wrapped by errors that a wrong password explains best.
var ErrPassword = errors.New("wrong passphrase?")

// Ignored is the error for a frame that does not end the exchange:
// the AP's own frame can still follow.
type Ignored struct{ Err error }

func (e *Ignored) Error() string { return e.Err.Error() }
func (e *Ignored) Unwrap() error { return e.Err }

func ignoref(format string, a ...any) error {
	return &Ignored{Err: fmt.Errorf(format, a...)}
}

type Config struct {
	SSID     []byte // for H2E
	Password []byte
	Own, AP  net.HardwareAddr

	// H2E: both sides announced hash to element,
	// which replaces hunting and pecking.
	H2E bool

	// AKM is named in our commit and must be named in the AP's:
	// 00-0F-AC:24 with SAE-EXT-KEY, 0 (no element) with SAE.
	AKM uint32

	// External: SAE for the firmware of a FullMAC driver,
	// where no mac80211 sorts out frames that do not fit the exchange.
	External bool
}

func (c *Config) pwe() (*nistec.P256Point, error) {
	if !c.H2E {
		return huntAndPeck(c.Password, c.Own, c.AP)
	}
	pt, err := passwordPoint(c.SSID, c.Password, nil)
	if err != nil {
		return nil, err
	}
	return pweFromPT(pt, c.Own, c.AP)
}

// Exchange is our side of SAE with an AP.
type Exchange struct {
	// config
	ap       net.HardwareAddr
	h2e      bool
	akm      uint32
	external bool

	// state
	side       *side
	token      []byte // anti-clogging token, sent with our commit
	tokens     int    // token requests answered
	twoCommits bool   // a commit other than the one we answered came, too (see explained)
}

// New derives the password element and computes our commit.
func New(c Config) (*Exchange, error) {
	pwe, err := c.pwe()
	if err != nil {
		return nil, err
	}
	return newExchange(c, pwe), nil
}

func newExchange(c Config, pwe *nistec.P256Point) *Exchange {
	return &Exchange{ap: c.AP, h2e: c.H2E, akm: c.AKM, external: c.External, side: newSide(pwe)}
}

// PMK returns the pairwise master key, once Handle reported done.
func (x *Exchange) PMK() [32]byte { return x.side.pmk }

// The status code of both commits says how the PWE was derived.
func (x *Exchange) commitStatus() status {
	if x.h2e {
		return statusHashToElement
	}
	return statusSuccess
}

func (x *Exchange) akmSelector() []byte { return binary.BigEndian.AppendUint32(nil, x.akm) }

// Commit returns our commit message (12.4.7.4),
// from the transaction sequence number on.
func (x *Exchange) Commit() []byte {
	b := binary.LittleEndian.AppendUint16(nil, txCommit)
	b = binary.LittleEndian.AppendUint16(b, uint16(x.commitStatus()))
	b = binary.LittleEndian.AppendUint16(b, group)
	if x.token != nil && !x.h2e {
		b = append(b, x.token...)
	}
	b = append(b, x.side.own.bytes()...)
	if x.token != nil && x.h2e {
		b = append(b, elemExtension, byte(1+len(x.token)), extTokenContainer)
		b = append(b, x.token...)
	}
	if x.akm != 0 {
		// An AKM Suite Selector element (IEEE 802.11-2024, 9.4.2.315).
		b = append(b, elemExtension, 1+4, extAKMSuite)
		b = append(b, x.akmSelector()...)
	}
	return b
}

func (x *Exchange) confirm() []byte {
	b := binary.LittleEndian.AppendUint16(nil, txConfirm)
	b = binary.LittleEndian.AppendUint16(b, uint16(statusSuccess))
	b = binary.LittleEndian.AppendUint16(b, sendConfirm)
	return append(b, x.side.ownConfirm(sendConfirm)...)
}

// committed reports whether we have the AP's commit,
// and so have sent our confirm.
func (x *Exchange) committed() bool { return x.side.peer != nil }

// Handle takes an authentication frame from the AP, header included.
// It returns our next message, if any, like Commit does,
// and whether the AP authenticated us.
//
// Anyone can send such a frame.
// One that mac80211 goes on waiting after (ieee80211_rx_mgmt_auth)
// gets an Ignored error, so that a forged one does not end the attempt:
// the transaction and status we wait for, but content we cannot use.
func (x *Exchange) Handle(frame []byte) (reply []byte, done bool, err error) {
	if len(frame) < mgmtHeaderLen+authHeaderLen ||
		!bytes.Equal(frame[sourceOffset:sourceOffset+6], x.ap) {
		return nil, false, ignoref("SAE: invalid authentication frame")
	}
	alg := binary.LittleEndian.Uint16(frame[mgmtHeaderLen:])
	tx := binary.LittleEndian.Uint16(frame[mgmtHeaderLen+2:])
	st := status(binary.LittleEndian.Uint16(frame[mgmtHeaderLen+4:]))
	body := frame[mgmtHeaderLen+authHeaderLen:]
	switch {
	case alg != authAlg:
		return nil, false, ignoref("SAE: authentication frame for algorithm %d", alg)
	case tx == txCommit:
		reply, err := x.handleCommit(st, body)
		return reply, false, err
	case tx == txConfirm:
		err := x.handleConfirm(st, body)
		return nil, err == nil, x.explained(err)
	}
	return nil, false, ignoref("SAE: authentication frame with transaction %d", tx)
}

func (x *Exchange) handleCommit(st status, body []byte) ([]byte, error) {
	switch {
	case x.committed():
		// hostapd retransmits its commit, and a forged one
		// must not replace the keys: only the first counts,
		// whatever the status, as with wpa_supplicant (sme_sae_auth).
		// A commit other than the first, though, we note:
		// the one we answered may not have been the AP's.
		if !x.answered(body) {
			x.twoCommits = true
		}
		return nil, nil
	case st == statusTokenRequired:
		return x.retryWithToken(body)
	case st == statusGroupNotSupported:
		return nil, errors.New("SAE: the AP does not support group 19 (P-256)")
	case st != x.commitStatus():
		// Also the other way to derive the PWE: a downgrade.
		return nil, fmt.Errorf("SAE: the AP rejected our commit, status: %v", st)
	}
	if len(body) < groupLen+commitLen || binary.LittleEndian.Uint16(body) != group {
		return nil, ignoref("SAE: commit from the AP is too short or not for group 19")
	}
	peer, err := parseCommit(body[groupLen : groupLen+commitLen])
	if err != nil {
		return nil, &Ignored{err}
	}
	if err := x.checkCommitElements(body[groupLen+commitLen:]); err != nil {
		return nil, &Ignored{err}
	}
	if err := x.side.process(peer); err != nil {
		return nil, &Ignored{err}
	}
	return x.confirm(), nil
}

// answered reports whether a commit from the AP's address
// has the scalar and the element of the one we answered,
// as when hostapd retransmits it.
// The status does not count: these two are the commit,
// and whoever sends them again with another status tells us nothing new.
func (x *Exchange) answered(body []byte) bool {
	first := append(binary.LittleEndian.AppendUint16(nil, group), x.side.peer.bytes()...)
	return bytes.HasPrefix(body, first)
}

// explained returns err, unless it blames the password
// after a second, different commit came in the AP's name:
// we answered the first, and do not know which one is the AP's,
// or whether both are. A commit takes no password to forge,
// so the password explains nothing then.
func (x *Exchange) explained(err error) error {
	if !x.twoCommits || !errors.Is(err, ErrPassword) {
		return err
	}
	return fmt.Errorf("SAE: %v did not confirm what we confirmed, and a second, different commit came in its name: we answered only the first, which may not have been the AP's", x.ap)
}

func nextElement(b []byte) (id byte, body, rest []byte, err error) {
	if len(b) < 2 || len(b) < 2+int(b[1]) {
		return 0, nil, nil, errors.New("truncated element")
	}
	return b[0], b[2 : 2+int(b[1])], b[2+int(b[1]):], nil
}

// checkCommitElements refuses a password identifier (12.4.7.4),
// with which the AP derives another PWE than we do,
// and with SAE-EXT-KEY, an AKM other than ours.
func (x *Exchange) checkCommitElements(b []byte) error {
	var akm []byte
	for len(b) > 0 {
		id, body, rest, err := nextElement(b)
		if err != nil {
			return fmt.Errorf("SAE: commit from the AP: %w", err)
		}
		if id == elemExtension && len(body) > 0 {
			switch body[0] {
			case extPasswordID:
				return errors.New("SAE: the AP uses a password identifier, which we do not support")
			case extAKMSuite:
				akm = body[1:]
			}
		}
		b = rest
	}
	if x.akm != 0 && !bytes.Equal(akm, x.akmSelector()) {
		return fmt.Errorf("SAE: commit from the AP names AKM %x, want %x", akm, x.akmSelector())
	}
	return nil
}

// retryWithToken returns our commit again,
// with the anti-clogging token that the AP sent (12.4.6).
func (x *Exchange) retryWithToken(body []byte) ([]byte, error) {
	switch {
	case len(body) < groupLen || binary.LittleEndian.Uint16(body) != group:
		return nil, ignoref("SAE: anti-clogging token request not for group 19")
	case x.tokens >= maxTokenRequests:
		return nil, errors.New("SAE: the AP keeps asking for an anti-clogging token")
	}
	token := body[groupLen:]
	if x.h2e {
		id, container, _, err := nextElement(token)
		if err != nil || id != elemExtension || len(container) < 1 || container[0] != extTokenContainer {
			return nil, ignoref("SAE: anti-clogging token request without a token container")
		}
		token = container[1:]
	}
	switch {
	case len(token) == 0:
		return nil, ignoref("SAE: anti-clogging token request with an empty token")
	case len(token) > maxTokenLen:
		return nil, ignoref("SAE: anti-clogging token request with a token of %d bytes, more than %d", len(token), maxTokenLen)
	}
	x.tokens++
	x.token = bytes.Clone(token)
	return x.Commit(), nil
}

func (x *Exchange) handleConfirm(st status, body []byte) error {
	const confirmLen = sendConfirmLen + sha256.Size
	switch {
	case !x.committed() && x.external:
		// The Committed state takes no confirm (12.4.8.6.4).
		// With mac80211, the kernel has ended the authentication
		// if the status is not success, and so it ends here.
		return ignoref("SAE: confirm from the AP before its commit, status: %v", st)
	case !x.committed() && st != statusSuccess:
		return fmt.Errorf("SAE: the AP refused before its commit, status: %v", st)
	case st == statusChallengeFailure:
		return fmt.Errorf("SAE: the AP rejected our confirm: %w", ErrPassword)
	case st != statusSuccess:
		return fmt.Errorf("SAE: the AP did not confirm, status: %v", st)
	case !x.committed():
		// mac80211 goes on waiting for a commit.
		return ignoref("SAE: confirm from the AP before its commit")
	case len(body) < confirmLen && x.external:
		return ignoref("SAE: confirm from the AP has %d bytes, want at least %d", len(body), confirmLen)
	case len(body) < confirmLen:
		return fmt.Errorf("SAE: confirm from the AP has %d bytes, want at least %d", len(body), confirmLen)
	}
	if !x.side.verifies(binary.LittleEndian.Uint16(body), body[sendConfirmLen:confirmLen]) {
		if x.external {
			// The Confirmed state discards it (12.4.8.6.5): it may be forged.
			// The AP's own answer is status 15 or silence, see TimedOut.
			return ignoref("SAE: the AP's confirm does not verify")
		}
		return fmt.Errorf("SAE: the AP's confirm does not verify: %w", ErrPassword)
	}
	// Elements may follow, as wpa_supplicant accepts.
	for rest := body[confirmLen:]; len(rest) > 0; {
		var err error
		if _, _, rest, err = nextElement(rest); err != nil {
			return fmt.Errorf("SAE: confirm from the AP: %w", err)
		}
	}
	return nil
}

// TimedOut says how far the exchange got when its time ran out.
func (x *Exchange) TimedOut() error {
	if x.committed() {
		// hostapd does not answer a confirm that does not verify.
		return x.explained(fmt.Errorf("SAE: %v did not confirm in time: %w", x.ap, ErrPassword))
	}
	return fmt.Errorf("SAE authentication with %v did not complete in time", x.ap)
}

// AuthFrame returns the authentication frame from own to ap
// with a message from Commit or Handle,
// for drivers that take whole frames.
func AuthFrame(ap, own net.HardwareAddr, body []byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, frameControlAuth)
	b = append(b, 0, 0) // duration: the driver fills it in
	b = append(append(append(b, ap...), own...), ap...)
	b = append(b, 0, 0) // sequence control: the driver fills it in
	b = binary.LittleEndian.AppendUint16(b, authAlg)
	return append(b, body...)
}

func IsAuthFrame(frame []byte) bool {
	const typeSubtypeMask = 0x00fc // frame control without version and flags
	return len(frame) >= mgmtHeaderLen+2 &&
		binary.LittleEndian.Uint16(frame)&typeSubtypeMask == frameControlAuth &&
		binary.LittleEndian.Uint16(frame[mgmtHeaderLen:]) == authAlg
}
