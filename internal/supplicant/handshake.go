package supplicant

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"slices"
)

// handshake is the station's side of the two key handshakes.
// The AP always sends first; we only ever react.
//
// The 4-way handshake (IEEE 802.11-2020, 12.7.6) runs after association,
// and again whenever the AP renews the pairwise key:
//
//	AP → us  message 1/4  ANonce (the AP's random number)
//	us → AP  message 2/4  SNonce (ours), our RSN element; MIC
//	         Both sides can now compute the PTK.
//	         The MIC proves to the AP that we know the PMK.
//	AP → us  message 3/4  group key (encrypted); MIC
//	         The MIC proves to us that the AP knows the PMK.
//	us → AP  message 4/4  MIC
//	         Both sides install the keys.
//
// The group key handshake (12.7.7) brings a new group key:
//
//	AP → us  group message 1/2  group key (encrypted); MIC
//	us → AP  group message 2/2  MIC
//
// handshake does no I/O:
// handle turns a received frame into a reply and keys to install.
type handshake struct {
	// config
	pmk  []byte
	aa   net.HardwareAddr // authenticator address: the AP
	spa  net.HardwareAddr // supplicant address: us
	rsne []byte           // our RSN element, for message 2/4
	// The AP's RSN element, from its beacon or probe response.
	apRSNE []byte

	// state
	snonce     [nonceLen]byte
	ptk        *ptk
	counter    uint64 // the replay counter of the last message with a valid MIC
	authentic  bool   // there was one
	authorized bool   // the first 4-way handshake completed

	// The keys we handed out for installation most recently.
	// Installing a key again resets its packet number.
	// For the pairwise key, with which we send, that means reusing nonces;
	// for the group key, accepting replayed broadcast frames.
	// The key reinstallation attacks (KRACK, CVE-2017-13077 and following)
	// get a station to do that by replaying message 3/4 or group message 1/2.
	// mac80211 refuses to install the same key again (since Linux 4.14),
	// but drivers that do not use it (brcmfmac) rely on us.
	installedTK  []byte
	installedGTK *groupKey
}

func newHandshake(pmk []byte, aa, spa net.HardwareAddr, rsne, apRSNE []byte) *handshake {
	h := &handshake{pmk: pmk, aa: aa, spa: spa, rsne: rsne, apRSNE: apRSNE}
	rand.Read(h.snonce[:])
	return h
}

// response says what to do about a message, in this order:
// send the reply, install the keys, authorize the connection.
type response struct {
	reply       []byte
	pairwiseKey []byte    // nil: none
	groupKey    *groupKey // nil: none
	authorize   bool
}

// A fatalError ends the connection.
type fatalError struct {
	reason uint16 // the reason code to disconnect with
	err    error
}

func (e *fatalError) Error() string { return e.err.Error() }
func (e *fatalError) Unwrap() error { return e.err }

func fatalf(reason uint16, format string, a ...any) error {
	return &fatalError{reason: reason, err: fmt.Errorf(format, a...)}
}

// handle processes an EAPOL-Key frame from the AP.
// It returns a *fatalError if the connection must end,
// and any other error if the frame is to be ignored.
func (h *handshake) handle(frame []byte) (*response, error) {
	msg, err := parseKeyFrame(frame)
	if err != nil {
		return nil, err
	}
	if h.authentic && msg.ReplayCounter <= h.counter {
		return nil, fmt.Errorf("replayed message: counter %d, want more than %d", msg.ReplayCounter, h.counter)
	}
	switch msg.Info {
	case infoHMACSHA1 | infoPairwise | infoAck,
		infoHMACSHA1 | infoPairwise | infoAck | infoSecure: // hostapd, when it renews the pairwise key
		return h.message1(msg)
	case infoHMACSHA1 | infoPairwise | infoInstall | infoAck | infoMIC | infoSecure | infoEncrypted:
		return h.message3(msg)
	case infoHMACSHA1 | infoAck | infoMIC | infoSecure | infoEncrypted:
		return h.groupMessage1(msg)
	}
	return nil, fmt.Errorf("unexpected message (key info %#04x)", msg.Info)
}

func (h *handshake) replyTo(msg *keyFrame, info uint16) *keyFrame {
	return &keyFrame{keyHeader: keyHeader{
		Version:       msg.Version,
		Type:          eapolKey,
		Descriptor:    descriptorRSN,
		Info:          infoHMACSHA1 | infoMIC | info,
		ReplayCounter: msg.ReplayCounter,
	}}
}

func (h *handshake) message1(msg *keyFrame) (*response, error) {
	h.ptk = derivePTK(h.pmk, h.aa, h.spa, msg.Nonce, h.snonce)
	reply := h.replyTo(msg, infoPairwise)
	reply.Nonce = h.snonce
	reply.data = h.rsne
	return &response{reply: h.ptk.sign(reply)}, nil
}

func (h *handshake) message3(msg *keyFrame) (*response, error) {
	kd, err := h.authenticated(msg)
	if err == nil {
		err = h.checkRSNEs(kd.rsnes)
	}
	if err != nil {
		return nil, fmt.Errorf("message 3/4: %w", err)
	}
	// The caller sends message 4/4 before it installs the pairwise key:
	// the AP starts to decrypt only once it has seen it.
	resp := &response{
		reply:     h.ptk.sign(h.replyTo(msg, infoPairwise|infoSecure)),
		groupKey:  h.newGroupKey(kd.gtk),
		authorize: !h.authorized,
	}
	if subtle.ConstantTimeCompare(h.installedTK, h.ptk.tk) != 1 {
		h.installedTK = h.ptk.tk
		resp.pairwiseKey = h.ptk.tk
	}
	h.authorized = true
	return resp, nil
}

// newGroupKey returns gtk unless it is the installed one (see installedTK).
func (h *handshake) newGroupKey(gtk *groupKey) *groupKey {
	if old := h.installedGTK; old != nil && old.index == gtk.index && subtle.ConstantTimeCompare(old.key, gtk.key) == 1 {
		return nil
	}
	h.installedGTK = gtk
	return gtk
}

func (h *handshake) groupMessage1(msg *keyFrame) (*response, error) {
	kd, err := h.authenticated(msg)
	if err != nil {
		return nil, fmt.Errorf("group message 1/2: %w", err)
	}
	return &response{
		reply:    h.ptk.sign(h.replyTo(msg, infoSecure)),
		groupKey: h.newGroupKey(kd.gtk),
	}, nil
}

// checkRSNEs compares the RSN elements of message 3/4 with the AP's beacon.
// Nothing authenticates the beacon; message 3/4 is authentic.
// If they differ, someone may have changed what we saw of the beacon
// to make us choose weaker security than the AP offers,
// and we must leave (IEEE 802.11-2020, 12.7.6.4).
// Like wpa_supplicant, we compare the bytes:
// no parser gets to decide what counts as the same.
// An optional second RSN element assigns us a pairwise cipher.
func (h *handshake) checkRSNEs(rsnes [][]byte) error {
	if len(rsnes) == 0 || len(rsnes) > 2 {
		return fatalf(reasonIEIn4WayDiffers, "%d RSN elements, want 1 or 2", len(rsnes))
	}
	if !bytes.Equal(rsnes[0], h.apRSNE) {
		return fatalf(reasonIEIn4WayDiffers, "RSN element %x differs from the beacon's %x (downgrade attack?)", rsnes[0], h.apRSNE)
	}
	if len(rsnes) == 1 {
		return nil
	}
	ri, err := parseRSNE(rsnes[1])
	if err != nil {
		return fatalf(reasonIEIn4WayDiffers, "second RSN element: %w", err)
	}
	if !slices.Equal(ri.pairwise, []uint32{cipherCCMP}) {
		return fatalf(reasonInvalidPairwise, "the AP assigns pairwise ciphers %08x, want CCMP", ri.pairwise)
	}
	return nil
}

// authenticated verifies the MIC of msg and returns its decrypted key data.
func (h *handshake) authenticated(msg *keyFrame) (*keyData, error) {
	if h.ptk == nil || !h.ptk.verifies(msg) {
		return nil, errors.New("invalid MIC")
	}
	h.counter, h.authentic = msg.ReplayCounter, true

	// The MIC is valid: from here on, errors end the connection.
	plain, err := aesKeyUnwrap(h.ptk.kek, msg.data)
	if err != nil {
		return nil, fatalf(reasonUnspecified, "%w", err)
	}
	kd := parseKeyData(plain)
	if kd.gtk == nil {
		return nil, fatalf(reasonUnspecified, "no group key in the key data")
	}
	copy(kd.gtk.rsc[:], msg.RSC[:])
	return kd, nil
}
