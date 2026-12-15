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
}

const (
	// Suite selectors: the OUI 00-0F-AC (IEEE 802.11) and a number.
	cipherCCMP = 0x000fac04
	akmPSK     = 0x000fac02

	rsnCapMFPRequired = 1 << 6 // management frame protection
)

// parseRSNE parses an RSN element. Its fields, in order:
// version, group cipher, pairwise ciphers (a count and a list),
// AKMs (likewise), capabilities, and more that we do not use.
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
	return ri, r.err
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

// ownRSNE is our RSN element.
// It goes into the association request and into message 2/4,
// and says what we chose: WPA2-PSK with CCMP, which is all we can do.
var ownRSNE = []byte{
	elemRSN, 20,
	1, 0, // version 1
	0x00, 0x0f, 0xac, 4, // group cipher: CCMP
	1, 0, 0x00, 0x0f, 0xac, 4, // 1 pairwise cipher: CCMP
	1, 0, 0x00, 0x0f, 0xac, 2, // 1 AKM: PSK
	0, 0, // capabilities: none
}

// negotiate checks that the AP offers what ownRSNE says.
func negotiate(ri *rsnInfo) error {
	switch {
	case ri.group != cipherCCMP:
		return fmt.Errorf("group cipher %08x, want CCMP", ri.group)
	case !slices.Contains(ri.pairwise, cipherCCMP):
		return fmt.Errorf("pairwise ciphers %08x: no CCMP", ri.pairwise)
	case !slices.Contains(ri.akms, akmPSK):
		return fmt.Errorf("authentication methods %08x: no PSK", ri.akms)
	case ri.capabilities&rsnCapMFPRequired != 0:
		return errors.New("requires management frame protection")
	}
	return nil
}
