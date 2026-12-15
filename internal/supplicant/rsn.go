package supplicant

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// rsnInfo is what an RSN ("robust security network") element says
// (IEEE 802.11-2020, 9.4.2.24):
// which ciphers and which ways to authenticate (AKMs) a network offers,
// or which of them a station chose.
type rsnInfo struct {
	group        uint32
	pairwise     []uint32
	akms         []uint32
	capabilities uint16
	mgmt         uint32 // the cipher for broadcast management frames (0: not named)
}

const (
	// Suite selectors: the OUI 00-0F-AC (IEEE 802.11) and a number.
	cipherCCMP    = 0x000fac04
	cipherBIPCMAC = 0x000fac06 // the default for broadcast management frames

	rsnCapMFPRequired = 1 << 6 // management frame protection
	rsnCapMFPCapable  = 1 << 7

	pmkidLen = 16
)

// parseRSNE parses an RSN element. Its fields, in order:
// version, group cipher, pairwise ciphers (a count and a list),
// AKMs (likewise), capabilities, PMKIDs (likewise; we skip them),
// group management cipher. The fields after the AKMs are optional.
// Counts are little endian; we read suites as big endian numbers.
func parseRSNE(raw []byte) (*rsnInfo, error) {
	if len(raw) < 2 || raw[0] != elemRSN || int(raw[1]) != len(raw)-2 {
		return nil, errors.New("invalid RSN element header")
	}
	r := rsneReader{b: raw[2:]}
	if v := r.uint16(); r.err == nil && v != 1 {
		return nil, fmt.Errorf("unsupported RSN element version %d", v)
	}
	ri := &rsnInfo{group: r.suite()}
	ri.pairwise = r.suites()
	ri.akms = r.suites()
	if len(r.b) > 0 {
		ri.capabilities = r.uint16()
	}
	if len(r.b) > 0 {
		r.take(int(r.uint16()) * pmkidLen)
	}
	if len(r.b) > 0 {
		ri.mgmt = r.suite()
	}
	return ri, r.err
}

// marshalRSNE is the inverse of parseRSNE.
func marshalRSNE(ri *rsnInfo) []byte {
	b := []byte{elemRSN, 0, 1, 0} // the length follows below; version 1
	b = binary.BigEndian.AppendUint32(b, ri.group)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(ri.pairwise)))
	for _, c := range ri.pairwise {
		b = binary.BigEndian.AppendUint32(b, c)
	}
	b = binary.LittleEndian.AppendUint16(b, uint16(len(ri.akms)))
	for _, a := range ri.akms {
		b = binary.BigEndian.AppendUint32(b, a)
	}
	b = binary.LittleEndian.AppendUint16(b, ri.capabilities)
	if ri.mgmt != 0 {
		b = append(b, 0, 0) // no PMKIDs
		b = binary.BigEndian.AppendUint32(b, ri.mgmt)
	}
	b[1] = byte(len(b) - 2)
	return b
}

// rsneReader reads the fields of an RSN element in order.
// Reading past the end sets err, and all further reads return zeros.
type rsneReader struct {
	b   []byte
	err error
}

func (r *rsneReader) take(n int) []byte {
	if r.err != nil || len(r.b) < n {
		r.err = errors.New("truncated RSN element")
		return make([]byte, n)
	}
	b := r.b[:n]
	r.b = r.b[n:]
	return b
}

func (r *rsneReader) uint16() uint16 { return binary.LittleEndian.Uint16(r.take(2)) }
func (r *rsneReader) suite() uint32  { return binary.BigEndian.Uint32(r.take(4)) }

func (r *rsneReader) suites() []uint32 {
	var l []uint32
	for n := r.uint16(); n > 0 && r.err == nil; n-- {
		l = append(l, r.suite())
	}
	return l
}

// negotiation is what we chose for an AP,
// from what its RSN element offers and what we can do.
type negotiation struct {
	akm *akm
	mfp bool   // management frame protection (IEEE 802.11-2020, 12.6.3)
	own []byte // our RSN element, which tells the AP what we chose
}

func (n *negotiation) String() string {
	if n.mfp {
		return n.akm.name + ", management frame protection"
	}
	return n.akm.name
}

// capabilities is what we can do, apart from what an AP offers.
type capabilities struct {
	mfp         bool // the driver can do management frame protection
	mfpOptional bool // see labor.mfpOptional
	requireMFP  bool // Config.RequireMFP
}

// negotiate chooses what to use with an AP,
// or says why we cannot join it.
// All we can do is WPA2 with a passphrase and CCMP.
//
// Like iwd, we use management frame protection whenever the AP and the driver
// can do it, not only when the AP requires it (but see labor.mfpOptional).
// With Config.RequireMFP, we refuse an AP with which we cannot use it,
// like wpa_supplicant with ieee80211w=2.
func negotiate(ri *rsnInfo, can capabilities) (*negotiation, error) {
	switch {
	case ri.group != cipherCCMP:
		return nil, fmt.Errorf("group cipher %08x, want CCMP", ri.group)
	case !slices.Contains(ri.pairwise, cipherCCMP):
		return nil, fmt.Errorf("pairwise ciphers %08x: no CCMP", ri.pairwise)
	}
	i := slices.IndexFunc(akms, func(a *akm) bool { return slices.Contains(ri.akms, a.suite) })
	if i < 0 {
		return nil, fmt.Errorf("authentication methods %08x: none we can use", ri.akms)
	}
	required := ri.capabilities&rsnCapMFPRequired != 0
	capable := ri.capabilities&rsnCapMFPCapable != 0
	bip := ri.mgmt == 0 || ri.mgmt == cipherBIPCMAC
	possible := capable && bip && can.mfp
	n := &negotiation{akm: akms[i], mfp: possible && (required || can.mfpOptional || can.requireMFP)}
	switch {
	case required && !capable:
		return nil, errors.New("requires management frame protection, but is not capable of it (invalid RSN capabilities)")
	case required && !bip:
		return nil, fmt.Errorf("requires management frame protection with cipher %08x, want BIP-CMAC-128", ri.mgmt)
	case required && !can.mfp:
		return nil, errors.New("requires management frame protection, which the driver does not support")
	case can.requireMFP && !capable:
		return nil, errors.New("does not offer management frame protection, which the configuration requires")
	case can.requireMFP && !possible:
		return nil, errors.New("offers management frame protection only in a way that we or the driver cannot do, and the configuration requires it")
	}
	own := &rsnInfo{group: cipherCCMP, pairwise: []uint32{cipherCCMP}, akms: []uint32{n.akm.suite}}
	if n.mfp {
		own.capabilities |= rsnCapMFPCapable
		own.mgmt = cipherBIPCMAC
	}
	// Like wpa_supplicant, we require what the AP requires.
	if n.mfp && (required || can.requireMFP) {
		own.capabilities |= rsnCapMFPRequired
	}
	n.own = marshalRSNE(own)
	return n, nil
}
