package supplicant

import (
	"bytes"
	"crypto/hmac"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
)

// keyHeader is the fixed part of an EAPOL-Key frame,
// the frame of every handshake message (IEEE 802.11-2020, 12.7.2).
// All of it is big endian.
// The key data follows.
//
// The fields are exported for encoding/binary.
type keyHeader struct {
	Version       uint8  // of IEEE 802.1X
	Type          uint8  // 3: EAPOL-Key
	Length        uint16 // of what follows this field
	Descriptor    uint8  // 2: RSN
	Info          uint16 // says which message this is, see below
	KeyLength     uint16
	ReplayCounter uint64 // the AP counts, we echo
	Nonce         [nonceLen]byte
	IV            [16]byte
	RSC           [8]byte // where the group key's packet number stands
	Reserved      [8]byte
	MIC           [micLen]byte
	DataLength    uint16
}

type keyFrame struct {
	keyHeader
	data []byte // the key data

	// raw is the frame as received, which is what the MIC covers.
	raw []byte
}

const (
	maxEAPOLVersion = 3 // IEEE 802.1X-2010; hostapd sends 2

	// EAPOL packet types (IEEE 802.1X-2010, table 11-3).
	eapolEAP       = 0 // an EAP packet, to or from the RADIUS server through the AP
	eapolStart     = 1 // asks the AP to start EAP
	eapolKey       = 3
	eapolHeaderLen = 4 // version, packet type, length of the body
	descriptorRSN  = 2
	keyHeaderLen   = 99 // binary.Size(keyHeader{})
	micOffset      = 81

	infoVersion   = 7       // the key descriptor version: which MIC (see akm)
	infoPairwise  = 1 << 3  // 4-way handshake (not group key handshake)
	infoIndex     = 3 << 4  // reserved; the key index in WPA1
	infoInstall   = 1 << 6  // install the pairwise key
	infoAck       = 1 << 7  // the AP expects a reply
	infoMIC       = 1 << 8  // the frame has a MIC
	infoSecure    = 1 << 9  // the keys are in place (or about to be)
	infoEncrypted = 1 << 12 // the key data is encrypted
)

// eapolFrame is an EAPOL frame other than an EAPOL-Key frame.
func eapolFrame(version, typ byte, body []byte) []byte {
	b := binary.BigEndian.AppendUint16([]byte{version, typ}, uint16(len(body)))
	return append(b, body...)
}

// parseEAPOL splits an EAPOL frame into its header and its body.
// More bytes may follow the body:
// padding to the minimum size of an Ethernet frame.
func parseEAPOL(b []byte) (version, typ byte, body []byte, err error) {
	if len(b) < eapolHeaderLen {
		return 0, 0, nil, fmt.Errorf("EAPOL frame too short (%d bytes)", len(b))
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if eapolHeaderLen+n > len(b) {
		return 0, 0, nil, errors.New("EAPOL frame shorter than its body length")
	}
	return b[0], b[1], b[eapolHeaderLen : eapolHeaderLen+n], nil
}

func parseKeyFrame(b []byte) (*keyFrame, error) {
	var f keyFrame
	if _, err := binary.Decode(b, binary.BigEndian, &f.keyHeader); err != nil {
		return nil, fmt.Errorf("EAPOL frame too short (%d bytes)", len(b))
	}
	if f.Type != eapolKey || f.Descriptor != descriptorRSN {
		return nil, fmt.Errorf("not an EAPOL-Key frame for RSN (type %d, descriptor %d)", f.Type, f.Descriptor)
	}
	if f.Version < 1 || f.Version > maxEAPOLVersion {
		return nil, fmt.Errorf("unsupported EAPOL version %d", f.Version)
	}
	// The two lengths must agree.
	// More bytes may follow: padding to the minimum size of an Ethernet frame.
	if len(b) < keyHeaderLen+int(f.DataLength) || int(f.Length) != keyHeaderLen-4+int(f.DataLength) {
		return nil, errors.New("inconsistent lengths in EAPOL-Key frame")
	}
	f.raw = b[:keyHeaderLen+int(f.DataLength)]
	f.data = f.raw[keyHeaderLen:]
	return &f, nil
}

func (f *keyFrame) marshal() []byte {
	f.DataLength = uint16(len(f.data))
	f.Length = uint16(keyHeaderLen - 4 + len(f.data))
	b, _ := binary.Append(nil, binary.BigEndian, &f.keyHeader) // cannot fail: fixed size
	return append(b, f.data...)
}

// sign returns the frame with its MIC.
func (p *ptk) sign(f *keyFrame) []byte {
	f.MIC = [micLen]byte{}
	f.MIC = p.akm.mic(p.kck, f.marshal())
	return f.marshal()
}

// verifies reports whether the sender of a received frame knows p,
// and with it the PMK.
// The MIC covers the bytes as received,
// not what we would make of the parsed fields.
func (p *ptk) verifies(f *keyFrame) bool {
	b := bytes.Clone(f.raw)
	clear(b[micOffset : micOffset+micLen])
	want := p.akm.mic(p.kck, b)
	return hmac.Equal(f.MIC[:], want[:])
}

// groupKey is a key the AP shares with all its stations:
// the GTK, with which it encrypts broadcast data frames,
// the IGTK, with which it signs broadcast management frames
// (with management frame protection),
// or the BIGTK, with which it signs its beacons (beacon protection).
// IGTK and BIGTK are for the group management cipher.
type groupKey struct {
	index uint8 // 1 to 3 (GTK), 4 to 5 (IGTK) or 6 to 7 (BIGTK); the AP alternates when it renews the key
	key   []byte
	rsc   [6]byte // receive sequence counter: the kernel drops older frames
	link  *uint8  // the link that the key is for (nil: not an MLO connection)
}

func (g *groupKey) isGTK() bool { return g.index <= 3 }

func (g *groupKey) String() string {
	on := ""
	if g.link != nil {
		on = fmt.Sprintf(" of link %d", *g.link)
	}
	switch {
	case g.isGTK():
		return fmt.Sprintf("group key %d%s", g.index, on)
	case g.index <= 5:
		return fmt.Sprintf("integrity group key %d%s", g.index, on)
	}
	return fmt.Sprintf("beacon integrity key %d%s", g.index, on)
}

// keyData is what the key data of message 3/4 or group message 1/2,
// a list of elements, holds for us.
type keyData struct {
	linkKeyData // without MLO
	// links is the same for each link of an MLO connection, by link ID.
	links map[uint8]*linkKeyData
	// transitionDisable is the bitmap of the Transition Disable KDE (0: none).
	transitionDisable byte
}

// linkKeyData is the part of the key data that is about one link.
type linkKeyData struct {
	bssid  net.HardwareAddr // of the AP on the link (nil: not an MLO connection)
	rsnes  [][]byte         // RSN elements, as the AP sent them
	rsnxes [][]byte         // RSN extension elements
	gtk    *groupKey
	igtk   *groupKey
	// bigtkKDE is what follows the selector in the BIGTK KDE (nil: none),
	// unparsed: what is in a key that we do not install
	// must not end the connection.
	// The handshake parses it into bigtk if it installs it
	// (see handshake.beaconProt).
	bigtkKDE  []byte
	bigtk     *groupKey
	overrides overrides // RSN override elements
}

// on returns what kd holds for link (nil: without MLO).
func (kd *keyData) on(link *uint8) *linkKeyData {
	if link == nil {
		return &kd.linkKeyData
	}
	if kd.links[*link] == nil {
		if kd.links == nil {
			kd.links = make(map[uint8]*linkKeyData)
		}
		kd.links[*link] = &linkKeyData{}
	}
	return kd.links[*link]
}

// The only bit of Transition Disable that we honour.
// The others (WPA3-Enterprise, SAE-PK, Enhanced Open) we ignore.
const transitionDisableWPA3Personal = 1 << 0 // only SAE, no PSK

// Keys come in vendor-specific elements
// ("key data encapsulation", IEEE 802.11-2020, 12.7.2),
// whose body starts with one of these.
var (
	kdeGTK   = []byte{0x00, 0x0f, 0xac, 1}
	kdePMKID = []byte{0x00, 0x0f, 0xac, 4}
	kdeIGTK  = []byte{0x00, 0x0f, 0xac, 9}
	kdeBIGTK = []byte{0x00, 0x0f, 0xac, 14}
	// Transition Disable (WPA3 specification, section 8):
	// the Wi-Fi Alliance's OUI, and a bitmap of the transition modes
	// that the network no longer needs.
	kdeTransitionDisable = []byte{0x50, 0x6f, 0x9a, 0x20}
)

// parseKeyData parses decrypted key data.
// Whoever sent it knows the PMK,
// which with a passphrase is everyone on the network:
// what we take from it must not be able to harm us.
func parseKeyData(b []byte) (*keyData, error) {
	var kd keyData
	for len(b) > 0 {
		// AES Key Wrap needs a multiple of 8 bytes:
		// the AP pads with 0xdd and zeros.
		if b[0] == elemVendor && (len(b) == 1 || b[1] == 0) {
			if slices.ContainsFunc(b[1:], func(c byte) bool { return c != 0 }) {
				return nil, errors.New("invalid padding in key data")
			}
			break
		}
		e, rest, ok := nextElement(b)
		if !ok {
			return nil, errors.New("truncated element in key data")
		}
		b = rest
		switch {
		case e.id == elemRSN:
			kd.rsnes = append(kd.rsnes, e.raw)
		case e.id == elemRSNX:
			kd.rsnxes = append(kd.rsnxes, e.raw)
		case e.id == elemVendor && bytes.HasPrefix(e.body, kdeGTK):
			gtk, err := parseGTK(e.body[len(kdeGTK):])
			if err != nil {
				return nil, err
			}
			if err := kd.setGTK(gtk); err != nil {
				return nil, err
			}
		case e.id == elemVendor && bytes.HasPrefix(e.body, kdeTransitionDisable) && len(e.body) > len(kdeTransitionDisable):
			kd.transitionDisable |= e.body[len(kdeTransitionDisable)]
		case e.id == elemVendor && bytes.HasPrefix(e.body, kdeIGTK):
			if err := kd.setIGTK(e.body[len(kdeIGTK):]); err != nil {
				return nil, err
			}
		case e.id == elemVendor && bytes.HasPrefix(e.body, kdeBIGTK):
			if err := kd.setBIGTK(e.body[len(kdeBIGTK):]); err != nil {
				return nil, err
			}
		default:
			if err := kd.overrides.add(e); err != nil {
				return nil, err
			}
			if err := kd.addMLO(e); err != nil {
				return nil, err
			}
		}
	}
	return &kd, nil
}

func (kd *linkKeyData) setGTK(gtk *groupKey) error {
	if kd.gtk != nil {
		return errors.New("more than one GTK")
	}
	kd.gtk = gtk
	return nil
}

func (kd *linkKeyData) setIGTK(kde []byte) (err error) {
	if kd.igtk != nil {
		return errors.New("more than one IGTK")
	}
	kd.igtk, err = parseIntegrityKey(kde, "IGTK", 4)
	return err
}

func (kd *linkKeyData) setBIGTK(kde []byte) error {
	if kd.bigtkKDE != nil {
		return errors.New("more than one BIGTK")
	}
	kd.bigtkKDE = kde
	return nil
}

// parseGTK parses what follows the selector in a GTK KDE:
// the key's index, a reserved byte, and the key.
func parseGTK(b []byte) (*groupKey, error) {
	if len(b) < 2 {
		return nil, errors.New("truncated GTK")
	}
	return newGTK(b[0]&3, b[2:])
}

func newGTK(index uint8, key []byte) (*groupKey, error) {
	g := &groupKey{index: index, key: key}
	switch {
	case g.index == 0:
		// The kernel would take it for the pairwise key's slot.
		return nil, errors.New("GTK with index 0, which is for pairwise keys")
	case isZero(g.key):
		// Anyone could forge broadcast frames under it.
		return nil, errors.New("GTK of all zeros")
	}
	return g, nil
}

// parseIntegrityKey parses what follows the selector
// in an IGTK KDE (first index 4) or a BIGTK KDE (first index 6):
// the key's index (little endian), the packet number of the AP's last
// protected frame, and the key.
func parseIntegrityKey(b []byte, name string, first uint8) (*groupKey, error) {
	if len(b) < 2+6 {
		return nil, fmt.Errorf("truncated %s", name)
	}
	g := &groupKey{key: b[8:], rsc: [6]byte(b[2:8])}
	// Deployed APs put junk into the IGTK index's high byte,
	// or swap its bytes.
	// Like wpa_supplicant and iwd, we accept those.
	switch lo, hi := b[0], b[1]; {
	case lo == first || lo == first+1:
		g.index = lo
	case lo == 0 && (hi == first || hi == first+1):
		g.index = hi
	default:
		return nil, fmt.Errorf("%s with index %d, want %d or %d", name, binary.LittleEndian.Uint16(b), first, first+1)
	}
	if isZero(g.key) {
		// Anyone could forge the frames it protects.
		return nil, fmt.Errorf("%s of all zeros", name)
	}
	return g, nil
}

func isZero(key []byte) bool {
	return subtle.ConstantTimeCompare(key, make([]byte, len(key))) == 1
}
