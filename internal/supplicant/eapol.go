package supplicant

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"fmt"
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
	eapolKey      = 3
	descriptorRSN = 2
	keyHeaderLen  = 99 // binary.Size(keyHeader{})
	micOffset     = 81

	infoHMACSHA1  = 2       // MIC is HMAC-SHA1, key data is AES-wrapped
	infoPairwise  = 1 << 3  // 4-way handshake (not group key handshake)
	infoInstall   = 1 << 6  // install the pairwise key
	infoAck       = 1 << 7  // the AP expects a reply
	infoMIC       = 1 << 8  // the frame has a MIC
	infoSecure    = 1 << 9  // the keys are in place (or about to be)
	infoEncrypted = 1 << 12 // the key data is encrypted
)

func parseKeyFrame(b []byte) (*keyFrame, error) {
	var f keyFrame
	if _, err := binary.Decode(b, binary.BigEndian, &f.keyHeader); err != nil {
		return nil, fmt.Errorf("EAPOL frame too short (%d bytes)", len(b))
	}
	if f.Type != eapolKey || f.Descriptor != descriptorRSN {
		return nil, fmt.Errorf("not an EAPOL-Key frame for RSN (type %d, descriptor %d)", f.Type, f.Descriptor)
	}
	// More bytes may follow: padding to the minimum size of an Ethernet frame.
	if len(b) < keyHeaderLen+int(f.DataLength) {
		return nil, errors.New("EAPOL-Key frame shorter than its key data")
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
	f.MIC = mic(p.kck, f.marshal())
	return f.marshal()
}

// verifies reports whether the sender of a received frame knows p,
// and with it the PMK.
// The MIC covers the bytes as received,
// not what we would make of the parsed fields.
func (p *ptk) verifies(f *keyFrame) bool {
	b := bytes.Clone(f.raw)
	clear(b[micOffset : micOffset+micLen])
	want := mic(p.kck, b)
	return hmac.Equal(f.MIC[:], want[:])
}

// groupKey is the key the AP shares with all its stations,
// for broadcast frames.
type groupKey struct {
	index uint8 // 1 to 3; the AP alternates when it renews the key
	key   []byte
	rsc   [6]byte // receive sequence counter: the kernel drops older frames
}

// keyData is what the key data of message 3/4 or group message 1/2,
// a list of elements, holds for us.
type keyData struct {
	rsnes [][]byte // RSN elements, as the AP sent them
	gtk   *groupKey
}

// The GTK comes in a vendor-specific element
// that starts with 00-0F-AC 1, the key's index and a reserved byte.
func parseKeyData(b []byte) *keyData {
	var kd keyData
	for e := range elements(b) {
		switch {
		case e.id == elemRSN:
			kd.rsnes = append(kd.rsnes, e.raw)
		case e.id == elemVendor && len(e.body) == 6+tkLen && bytes.Equal(e.body[:4], []byte{0x00, 0x0f, 0xac, 1}):
			kd.gtk = &groupKey{index: e.body[4] & 3, key: e.body[6:]}
		}
	}
	return &kd
}
