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
	pmk []byte
	// pmkByPMKID is set while pmk is a cached PMK
	// that the AP may no longer have: it started EAP.
	// Then pmk answers only a message 1/4 that names it,
	// like wpa_supplicant picks the PMK (wpa_supplicant_get_pmk).
	pmkByPMKID bool
	aa         net.HardwareAddr // authenticator address: the AP
	spa        net.HardwareAddr // supplicant address: us
	rsne       []byte           // our RSN element (and extension element), for message 2/4
	akm        *akm
	// ciphers decide how long the keys are; the kernel uses them.
	ciphers cipherSuites
	// The AP's RSN element and extension element (nil: none),
	// from its beacon or probe response.
	apRSNE, apRSNXE []byte
	mfp             bool // management frame protection: the AP sends an IGTK
	// beaconProt: with mfp, we hand the kernel the BIGTK the AP sends, if any,
	// and from then on the kernel drops beacons of the AP without its signature
	// (beacon protection, since IEEE 802.11-2020).
	beaconProt bool
	// rsnOverriding: we know RSN overriding (see labor.rsnOverriding),
	// and our SNonce says so, whatever the AP's beacon had.
	// The RSN override elements it had are apOverrides.
	rsnOverriding bool
	apOverrides   overrides
	// noPTKRekey: the driver cannot replace the pairwise key of a connection
	// without the risk of sending frames in the clear or under the wrong key.
	// Like iwd, we then leave when the AP renews the key, and join again.
	noPTKRekey bool

	// state
	// The SNonce stays while a 4-way handshake is in progress (haveSNonce),
	// so that message 3/4 verifies
	// whichever of our replies to a message 1/4 the AP got
	// (see authenticateMessage3).
	// The next handshake gets a new one:
	// a fresh PTK even if the AP uses its ANonce again.
	snonce     [nonceLen]byte
	haveSNonce bool
	ptk        *ptk           // confirmed by the MIC of a message 3/4
	anonce     [nonceLen]byte // the ANonce that ptk came from
	counter    uint64         // the replay counter of the last message with a valid MIC
	authentic  bool           // there was one
	authorized bool           // the first 4-way handshake completed

	// The keys we handed out for installation most recently.
	// Installing a key again resets its packet number.
	// For the pairwise key, with which we send, that means reusing nonces;
	// for the group key, accepting replayed broadcast frames.
	// The key reinstallation attacks (KRACK, CVE-2017-13077 and following)
	// get a station to do that by replaying message 3/4 or group message 1/2.
	// mac80211 refuses to install the same key again (since Linux 4.14),
	// but drivers that do not use it (brcmfmac) rely on us.
	installedTK    []byte
	installedGTK   *groupKey
	installedIGTK  *groupKey
	installedBIGTK *groupKey
}

// response says what to do about a message, in this order:
// send the reply, install the keys, authorize the connection.
type response struct {
	reply        []byte
	replyInClear bool        // unencrypted, even if a pairwise key is installed
	pairwiseKey  []byte      // nil: none
	groupKeys    []*groupKey // GTK, IGTK and BIGTK, unless installed already
	authorize    bool
	// saeOnly: the AP disabled WPA3 transition mode (see conn.saeOnly).
	saeOnly bool
	// renewed: the AP renewed the group key (see rekeyWatch).
	renewed bool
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
func (h *handshake) handle(frame []byte, enc frameEncryption) (*response, error) {
	// Like iwd, we reply the way the AP sent.
	// An AP that retransmits message 3/4 in the clear did not get our reply:
	// it has not installed the pairwise key yet,
	// and could not decrypt our next reply if we encrypted it.
	// If the transport does not tell,
	// in the clear until the first 4-way handshake completed.
	inClear := h.inClear(enc)
	resp, err := h.react(frame, enc)
	if err != nil {
		return nil, err
	}
	resp.replyInClear = inClear
	return resp, nil
}

// inClear reports whether the reply to a frame that came with enc
// goes out unencrypted even if a pairwise key is installed.
func (h *handshake) inClear(enc frameEncryption) bool {
	return enc == frameUnencrypted || enc == encryptionUnknown && !h.authorized
}

func (h *handshake) react(frame []byte, enc frameEncryption) (*response, error) {
	msg, kind, err := h.receive(frame)
	if err != nil {
		return nil, err
	}
	switch kind {
	case message1:
		return h.message1(msg, enc)
	case message3:
		return h.message3(msg)
	}
	return h.groupMessage1(msg)
}

type messageKind int

const (
	message1 messageKind = iota + 1
	message3
	groupMessage1
)

// receive parses a frame and says which message it is,
// after the checks that take no key.
func (h *handshake) receive(frame []byte) (*keyFrame, messageKind, error) {
	msg, err := parseKeyFrame(frame)
	if err != nil {
		return nil, 0, err
	}
	if h.authentic && msg.ReplayCounter <= h.counter {
		return nil, 0, fmt.Errorf("replayed message: counter %d, want more than %d", msg.ReplayCounter, h.counter)
	}
	if v := msg.Info & infoVersion; v != h.akm.version {
		return nil, 0, fmt.Errorf("key descriptor version %d, want %d for %s", v, h.akm.version, h.akm.name)
	}
	info := msg.Info &^ infoVersion
	if info&infoPairwise == 0 {
		// WPA1 had the group key's index here.
		// RSN reserves the bits, and like wpa_supplicant, we ignore them.
		info &^= infoIndex
	}
	switch info {
	case infoPairwise | infoAck,
		infoPairwise | infoAck | infoSecure: // hostapd, when it renews the pairwise key
		if msg.MIC != [micLen]byte{} {
			return nil, 0, errors.New("message 1/4: MIC field is not zero")
		}
		return msg, message1, nil
	case infoPairwise | infoInstall | infoAck | infoMIC | infoSecure | infoEncrypted:
		return msg, message3, nil
	case infoAck | infoMIC | infoSecure | infoEncrypted:
		return msg, groupMessage1, nil
	}
	return nil, 0, fmt.Errorf("unexpected message (key info %#04x)", msg.Info)
}

func (h *handshake) replyTo(msg *keyFrame, info uint16) *keyFrame {
	return &keyFrame{keyHeader: keyHeader{
		Version:       msg.Version,
		Type:          eapolKey,
		Descriptor:    descriptorRSN,
		Info:          h.akm.version | infoMIC | info,
		ReplayCounter: msg.ReplayCounter,
	}}
}

// namesPMK reports whether message 1/4 has a PMKID KDE
// (IEEE 802.11-2020, 12.7.2) with the name of our PMK.
func (h *handshake) namesPMK(msg *keyFrame) bool {
	id := pmkid(h.akm, h.pmk, h.aa, h.spa)
	for e := range elements(msg.data) {
		if e.id == elemVendor && bytes.Equal(e.body, slices.Concat(kdePMKID, id[:])) {
			return true
		}
	}
	return false
}

// Message 1/4 has no MIC: anyone can send one.
// It gets an answer, but changes nothing that we rely on.
// The keys in use stay
// until a message 3/4 proves that the AP derived the same new ones.
// Nor does a forged one harm a handshake in progress:
// the PTK of a message 1/4 only signs our reply,
// and message 3/4 says itself which ANonce the AP used
// (see authenticateMessage3).
//
// Once a pairwise key is installed, the AP sends message 1/4 encrypted.
// If the transport tells us, we then drop unencrypted ones, like iwd.
func (h *handshake) message1(msg *keyFrame, enc frameEncryption) (*response, error) {
	switch {
	case h.installedTK != nil && enc == frameUnencrypted:
		return nil, errors.New("unencrypted message 1/4 although a pairwise key is installed")
	case h.pmk == nil:
		// With SAE, the PMK comes from the authentication.
		// Keys derived without one would come from public values only.
		return nil, errors.New("message 1/4 before the authentication")
	case h.pmkByPMKID && !h.namesPMK(msg):
		return nil, errors.New("message 1/4 without the cached PMK's PMKID, after the AP started EAP")
	}
	if !h.haveSNonce {
		rand.Read(h.snonce[:])
		if h.rsnOverriding {
			copy(h.snonce[nonceLen-len(snonceCookie):], snonceCookie)
		}
		h.haveSNonce = true
	}
	p := derivePTK(h.akm, h.pmk, h.aa, h.spa, msg.Nonce, h.snonce, cipherOf(h.ciphers.pairwise).keyLen)
	info := uint16(infoPairwise)
	if h.ptk != nil {
		info |= infoSecure // renewing the pairwise key, like wpa_supplicant
	}
	reply := h.replyTo(msg, info)
	reply.Nonce = h.snonce
	reply.data = h.rsne
	return &response{reply: p.sign(reply)}, nil
}

func (h *handshake) message3(msg *keyFrame) (*response, error) {
	if err := h.authenticateMessage3(msg); err != nil {
		return nil, fmt.Errorf("message 3/4: %w", err)
	}
	// The MIC is valid: from here on, errors end the connection.
	renewing := h.installedTK != nil && subtle.ConstantTimeCompare(h.installedTK, h.ptk.tk) != 1
	switch {
	case renewing && h.noPTKRekey:
		return nil, fatalf(reasonUnspecified, "the AP renews the pairwise key, which this driver cannot do safely")
	case msg.Nonce != h.anonce:
		// Only a retransmission can get here.
		return nil, fatalf(reasonUnspecified, "message 3/4: ANonce differs from the one of its pairwise key")
	case int(msg.KeyLength) != cipherOf(h.ciphers.pairwise).keyLen:
		return nil, fatalf(reasonInvalidPairwise, "message 3/4: key length %d, want %d (%s)", msg.KeyLength, cipherOf(h.ciphers.pairwise).keyLen, cipherName(h.ciphers.pairwise))
	}
	kd, err := h.keyData(msg)
	if err == nil {
		err = h.checkRSNEs(kd)
	}
	if err == nil && h.mfp && kd.igtk == nil {
		err = fatalf(reasonUnspecified, "no IGTK, although we negotiated management frame protection")
	}
	if err != nil {
		return nil, fmt.Errorf("message 3/4: %w", err)
	}
	// The caller sends message 4/4 before it installs the pairwise key:
	// the AP starts to decrypt only once it has seen it.
	resp := &response{
		reply:     h.ptk.sign(h.replyTo(msg, infoPairwise|infoSecure)),
		groupKeys: h.newGroupKeys(kd),
		authorize: !h.authorized,
		// Like wpa_supplicant, only with SAE:
		// with PSK, whoever knows the passphrase could send it,
		// and lock out the stations that cannot do SAE.
		saeOnly: h.akm.sae && kd.transitionDisable&transitionDisableWPA3Personal != 0,
	}
	if subtle.ConstantTimeCompare(h.installedTK, h.ptk.tk) != 1 {
		h.installedTK = h.ptk.tk
		resp.pairwiseKey = h.ptk.tk
	}
	h.authorized = true
	return resp, nil
}

// newGroupKeys returns the group keys in kd
// that are not the installed ones (see installedTK).
func (h *handshake) newGroupKeys(kd *keyData) []*groupKey {
	var keys []*groupKey
	add := func(installed **groupKey, g *groupKey) {
		old := *installed
		if g == nil || old != nil && old.index == g.index && subtle.ConstantTimeCompare(old.key, g.key) == 1 {
			return
		}
		*installed = g
		keys = append(keys, g)
	}
	add(&h.installedGTK, kd.gtk)
	if h.mfp {
		add(&h.installedIGTK, kd.igtk)
	}
	if h.mfp && h.beaconProt {
		add(&h.installedBIGTK, kd.bigtk)
	}
	return keys
}

// Group message 1/2 needs no check of encryption: whoever can forge its MIC can also encrypt.
func (h *handshake) groupMessage1(msg *keyFrame) (*response, error) {
	if h.ptk == nil || !h.authenticate(msg, h.ptk) {
		return nil, errors.New("group message 1/2: invalid MIC")
	}
	// The MIC is valid: from here on, errors end the connection.
	// The key length is 0 here, as hostapd sends it,
	// but the standard is not consistent about that:
	// like iwd, we also accept the length of the group key.
	if group := cipherOf(h.ciphers.group); msg.KeyLength != 0 && int(msg.KeyLength) != group.keyLen {
		return nil, fatalf(reasonInvalidGroupCipher, "group message 1/2: key length %d, want %d (%s)", msg.KeyLength, group.keyLen, group.name)
	}
	kd, err := h.keyData(msg)
	if err != nil {
		return nil, fmt.Errorf("group message 1/2: %w", err)
	}
	// Without an IGTK, we keep the one we have, like wpa_supplicant.
	resp := &response{
		reply:     h.ptk.sign(h.replyTo(msg, infoSecure)),
		groupKeys: h.newGroupKeys(kd),
	}
	// A retransmission (our reply got lost) brings no new GTK.
	resp.renewed = slices.ContainsFunc(resp.groupKeys, (*groupKey).isGTK)
	return resp, nil
}

// checkRSNEs compares the RSN elements of message 3/4 with the AP's beacon.
// Nothing authenticates the beacon; message 3/4 is authentic.
// If they differ, someone may have changed what we saw of the beacon
// to make us choose weaker security than the AP offers,
// and we must leave (IEEE 802.11-2020, 12.7.6.4).
// Like wpa_supplicant, we compare the bytes:
// no parser gets to decide what counts as the same.
// An optional second RSN element assigns us a pairwise cipher.
func (h *handshake) checkRSNEs(kd *keyData) error {
	// The extension element says how SAE derives its password element:
	// without this check, an attacker could strip hash to element
	// from the beacon we see.
	var rsnxe []byte
	switch len(kd.rsnxes) {
	case 0:
	case 1:
		rsnxe = kd.rsnxes[0]
	default:
		return fatalf(reasonIEIn4WayDiffers, "%d RSN extension elements", len(kd.rsnxes))
	}
	if !bytes.Equal(rsnxe, h.apRSNXE) {
		return fatalf(reasonIEIn4WayDiffers, "RSN extension element %x differs from the beacon's %x (downgrade attack?)", rsnxe, h.apRSNXE)
	}
	// An AP with RSN override elements repeats them
	// for a station whose SNonce has the cookie.
	// They decided what we chose, like the RSN element.
	// An attacker who strips them from the beacon we see
	// gets us to use the RSN element: WPA2 instead of WPA3.
	// The beacon then has none and message 3/4 has them,
	// which is why we send the cookie to every AP, like wpa_supplicant.
	for _, o := range []struct {
		name          string
		got, beaconed []byte
	}{
		{"RSN Override", kd.overrides.rsne, h.apOverrides.rsne},
		{"RSN Override 2", kd.overrides.rsne2, h.apOverrides.rsne2},
		{"RSNX Override", kd.overrides.rsnxe, h.apOverrides.rsnxe},
	} {
		if h.rsnOverriding && !bytes.Equal(o.got, o.beaconed) {
			return fatalf(reasonIEIn4WayDiffers, "%s element %x differs from the beacon's %x (downgrade attack?)", o.name, o.got, o.beaconed)
		}
	}
	rsnes := kd.rsnes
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
	if !slices.Equal(ri.pairwise, []uint32{h.ciphers.pairwise}) {
		return fatalf(reasonInvalidPairwise, "the AP assigns pairwise ciphers %s, want %s", cipherNames(ri.pairwise), cipherName(h.ciphers.pairwise))
	}
	return nil
}

// authenticate reports whether msg has a valid MIC for p,
// and if so, moves the replay counter.
// Only authentic messages may move it:
// a forged one with the largest counter
// would make us ignore the AP for the rest of the connection.
func (h *handshake) authenticate(msg *keyFrame, p *ptk) bool {
	if !p.verifies(msg) {
		return false
	}
	h.counter, h.authentic = msg.ReplayCounter, true
	return true
}

// authenticateMessage3 verifies the MIC of message 3/4.
//
// While a 4-way handshake is in progress,
// with the PTK that the message's own ANonce gives with our SNonce,
// which that confirms.
// Not with the PTK of the last message 1/4:
// anyone can send one with another ANonce after the AP's,
// and the AP's message 3/4 would then never verify
// (He and Mitchell, "Analysis of the 802.11i 4-Way Handshake", 2004).
// The MIC proves what comparing the ANonce with that of message 1/4 would
// (IEEE 802.11-2020, 12.7.6.4):
// the AP derived this PTK from a message 2/4 whose MIC it verified with it,
// our reply to a message 1/4 with this ANonce.
//
// Otherwise, or if that fails, with the confirmed PTK:
// a retransmission after the handshake (our message 4/4 got lost).
func (h *handshake) authenticateMessage3(msg *keyFrame) error {
	if h.haveSNonce {
		p := derivePTK(h.akm, h.pmk, h.aa, h.spa, msg.Nonce, h.snonce, cipherOf(h.ciphers.pairwise).keyLen)
		if h.authenticate(msg, p) {
			h.ptk, h.anonce = p, msg.Nonce
			h.haveSNonce = false
			return nil
		}
	}
	switch {
	case h.ptk != nil && h.authenticate(msg, h.ptk):
		return nil
	case h.ptk == nil && !h.haveSNonce:
		return errors.New("without message 1/4 before")
	}
	return errors.New("invalid MIC")
}

// keyData decrypts the key data of a message with a valid MIC:
// we only ever decrypt what comes from someone who knows the PMK.
func (h *handshake) keyData(msg *keyFrame) (*keyData, error) {
	plain, err := aesKeyUnwrap(h.ptk.kek, msg.data)
	if err != nil {
		return nil, fatalf(reasonUnspecified, "%w", err)
	}
	kd, err := parseKeyData(plain)
	if err != nil {
		return nil, fatalf(reasonUnspecified, "%w", err)
	}
	if kd.gtk == nil {
		return nil, fatalf(reasonUnspecified, "no group key in the key data")
	}
	// A key of another length is not for the cipher we agreed on.
	if group := cipherOf(h.ciphers.group); len(kd.gtk.key) != group.keyLen {
		return nil, fatalf(reasonInvalidGroupCipher, "GTK of %d bytes, want %d (%s)", len(kd.gtk.key), group.keyLen, group.name)
	}
	mgmt := cipherOf(h.ciphers.mgmt)
	if h.mfp && kd.igtk != nil && len(kd.igtk.key) != mgmt.keyLen {
		return nil, fatalf(reasonUnspecified, "IGTK of %d bytes, want %d (%s)", len(kd.igtk.key), mgmt.keyLen, mgmt.name)
	}
	if h.mfp && h.beaconProt && kd.bigtkKDE != nil {
		if kd.bigtk, err = parseIntegrityKey(kd.bigtkKDE, "BIGTK", 6); err != nil {
			return nil, fatalf(reasonUnspecified, "%w", err)
		}
		if len(kd.bigtk.key) != mgmt.keyLen {
			return nil, fatalf(reasonUnspecified, "BIGTK of %d bytes, want %d (%s)", len(kd.bigtk.key), mgmt.keyLen, mgmt.name)
		}
	}
	copy(kd.gtk.rsc[:], msg.RSC[:])
	return kd, nil
}
