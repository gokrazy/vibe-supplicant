package supplicant

import (
	"cmp"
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
	rsnCapMFPRequired = 1 << 6 // management frame protection
	rsnCapMFPCapable  = 1 << 7

	pmkidLen = 16

	// In the Capability Information field of a scan result:
	// an ad hoc network, not an AP; and the AP requires encryption.
	capabilityIBSS    = 1 << 1
	capabilityPrivacy = 1 << 4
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

// marshalRSNE is the inverse of parseRSNE, but for the PMKIDs.
func marshalRSNE(ri *rsnInfo, pmkids ...[pmkidLen]byte) []byte {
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
	if len(pmkids) > 0 || ri.mgmt != 0 {
		b = binary.LittleEndian.AppendUint16(b, uint16(len(pmkids)))
		for _, id := range pmkids {
			b = append(b, id[:]...)
		}
	}
	if ri.mgmt != 0 {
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

// The RSN extension element (IEEE 802.11-2020, 9.4.2.241)
// has more capabilities.
// The one we use: SAE with hash to element (H2E).
const (
	elemRSNX   = 244
	rsnxCapH2E = 1 << 5
)

// ownRSNXE tells the AP that we derive SAE's password element by hash to element.
var ownRSNXE = []byte{elemRSNX, 1, rsnxCapH2E}

// emptyRSNXE is an RSN extension element without capabilities (see negotiate).
var emptyRSNXE = []byte{elemRSNX, 1, 0}

// offersH2E reports whether an AP's RSN extension element (nil: none)
// offers SAE with hash to element.
func offersH2E(rsnxe []byte) bool { return len(rsnxe) > 2 && rsnxe[2]&rsnxCapH2E != 0 }

// negotiation is what we chose for an AP,
// from what its RSN element offers and what we can do.
type negotiation struct {
	akm     *akm
	ciphers cipherSuites
	mfp     bool // management frame protection (IEEE 802.11-2020, 12.6.3)
	h2e     bool // SAE with hash to element instead of hunting and pecking
	// offload: with SAE, the firmware does it and the 4-way handshake,
	// given the password (see labor.sae).
	offload bool
	// external: with SAE, the firmware joins and has us do SAE with the AP.
	external bool
	// overriding: the AP has RSN override elements, and we say
	// which of its offers we took (selection, see override.go).
	overriding bool
	selection  byte
	// own are our RSN element (and extension element, and RSN Selection element),
	// which tell the AP what we chose.
	own []byte
}

func (n *negotiation) String() string {
	s := n.akm.name
	if n.akm == akmOpen {
		return s
	}
	if n.h2e {
		s += " with hash to element"
	}
	if c := n.ciphers; c.pairwise != cipherCCMP || c.group != cipherCCMP {
		s += ", " + cipherName(c.pairwise)
		if c.group != c.pairwise {
			s += " (group: " + cipherName(c.group) + ")"
		}
	}
	if n.mfp {
		s += ", management frame protection"
		if n.ciphers.mgmt != cipherBIPCMAC {
			s += " (" + cipherName(n.ciphers.mgmt) + ")"
		}
	}
	switch {
	case n.overriding && n.selection == rsnSelectionOverride:
		s += ", from RSN Override"
	case n.overriding && n.selection == rsnSelectionOverride2:
		s += ", from RSN Override 2"
	}
	if n.offload {
		s += ", in firmware"
	}
	if n.external {
		s += ", SAE by us for the firmware"
	}
	return s
}

// capabilities is what we can do, apart from what an AP offers.
type capabilities struct {
	ciphers     []uint32 // the driver's (see supports)
	open        bool     // the configuration is for an open network: only APs without encryption
	eap         bool     // the configuration is for WPA2/WPA3-Enterprise
	mfpOptional bool     // see labor.mfpOptional
	// rsnOverriding: we use an AP's RSN override elements
	// (see labor.rsnOverriding).
	rsnOverriding bool
	requireMFP    bool // Config.RequireMFP
	// PSK and PSK-SHA256: we have the PSK, and may use it. noPSK says why not.
	psk   bool
	noPSK string
	// sae is how SAE runs: the driver can do it (see labor.sae),
	// and we have the passphrase, not just the PSK. noSAE says why it does not.
	sae   saeWay
	noSAE string
	// pskFirst: prefer PSK and PSK-SHA256, because SAE keeps failing
	// (see conn.saeFailures).
	pskFirst bool
	mlo      bool // see labor.mlo
}

// supports reports whether the driver supports a cipher that we implement.
// Every driver does CCMP.
func (can capabilities) supports(suite uint32) bool {
	return suite == cipherCCMP || slices.Contains(can.ciphers, suite)
}

// chooseCiphers chooses the pairwise cipher (see ciphers),
// and checks the group cipher.
func chooseCiphers(ri *rsnInfo, can capabilities) (cipherSuites, error) {
	var data []uint32
	for _, c := range ciphers {
		if !c.mgmt {
			data = append(data, c.suite)
		}
	}
	switch {
	case !slices.Contains(data, ri.group):
		return cipherSuites{}, fmt.Errorf("group cipher %s, which is not implemented (implemented: %s)", cipherName(ri.group), cipherNames(data))
	case !can.supports(ri.group):
		return cipherSuites{}, fmt.Errorf("group cipher %s, which the driver does not support", cipherName(ri.group))
	}
	i := slices.IndexFunc(data, func(c uint32) bool { return slices.Contains(ri.pairwise, c) && can.supports(c) })
	if i < 0 {
		return cipherSuites{}, fmt.Errorf("pairwise ciphers %s: none we and the driver support", cipherNames(ri.pairwise))
	}
	return cipherSuites{pairwise: data[i], group: ri.group}, nil
}

// negotiate chooses what to use with an AP,
// or says why we cannot join it.
// All we can do is WPA2 and WPA3 with a passphrase.
//
// Like iwd, we use management frame protection whenever the AP and the driver
// can do it, not only when the AP requires it (but see labor.mfpOptional).
// SAE requires it.
// With Config.RequireMFP, we refuse an AP with which we cannot use it,
// like wpa_supplicant with ieee80211w=2.
func negotiate(ri *rsnInfo, apRSNXE []byte, can capabilities) (*negotiation, error) {
	suites, err := chooseCiphers(ri, can)
	if err != nil {
		return nil, err
	}
	required := ri.capabilities&rsnCapMFPRequired != 0
	capable := ri.capabilities&rsnCapMFPCapable != 0
	mgmt := cmp.Or(ri.mgmt, cipherBIPCMAC)
	implemented := cipherOf(mgmt).mgmt
	possible := capable && implemented && can.supports(mgmt)
	switch {
	case required && !capable:
		return nil, errors.New("requires management frame protection, but is not capable of it (invalid RSN capabilities)")
	case required && !implemented:
		return nil, fmt.Errorf("requires management frame protection with %s, which is not implemented", cipherName(mgmt))
	case required && !possible && mgmt != cipherBIPCMAC:
		return nil, fmt.Errorf("requires management frame protection with %s, which the driver does not support", cipherName(mgmt))
	case required && !possible:
		return nil, errors.New("requires management frame protection, which the driver does not support")
	case can.requireMFP && !capable:
		return nil, errors.New("does not offer management frame protection, which the configuration requires")
	case can.requireMFP && !possible:
		return nil, errors.New("offers management frame protection only in a way that we or the driver cannot do, and the configuration requires it")
	}
	usable := func(a *akm) bool {
		switch {
		case !slices.Contains(ri.akms, a.suite):
			return false
		case a.eap:
			return true
		case a.h2e:
			return can.sae.hashToElement() && possible && offersH2E(apRSNXE)
		case a.sae:
			return can.sae != saeNone && possible
		}
		return can.psk
	}
	preference := akms
	switch {
	case can.eap:
		preference = akmsEAP
	case can.pskFirst:
		preference = akmsPSKFirst
	}
	i := slices.IndexFunc(preference, usable)
	if i < 0 {
		return nil, fmt.Errorf("authentication methods %s: none we can use%s", akmNames(ri.akms), whyNot(ri, can, possible))
	}
	n := &negotiation{akm: preference[i], ciphers: suites}
	n.mfp = possible && (required || can.mfpOptional || can.requireMFP || n.akm.sae)
	n.offload = n.akm.sae && can.sae == saeInFirmware
	n.external = n.akm.sae && can.sae == saeForFirmware
	n.h2e = n.akm.sae && can.sae.hashToElement() && offersH2E(apRSNXE)
	own := &rsnInfo{group: suites.group, pairwise: []uint32{suites.pairwise}, akms: []uint32{n.akm.suite}}
	if n.mfp {
		n.ciphers.mgmt = mgmt
		own.capabilities |= rsnCapMFPCapable
		own.mgmt = mgmt
	}
	// Like wpa_supplicant, we require what the AP requires.
	if n.mfp && (required || can.requireMFP) {
		own.capabilities |= rsnCapMFPRequired
	}
	n.own = marshalRSNE(own)
	switch {
	case n.h2e:
		n.own = append(n.own, ownRSNXE...)
	case n.external:
		// If we give none, brcmfmac gives the firmware an empty RSNXE
		// for the association request, so that the firmware
		// does not add one of its own (brcmf_set_sae_wpaie).
		// The AP checks that message 2/4 has the RSNXE
		// of the association request: ours must be that empty one.
		n.own = append(n.own, emptyRSNXE...)
	}
	return n, nil
}

// whyNot says why we cannot use the AKMs that an AP offers and we implement.
func whyNot(ri *rsnInfo, can capabilities, mfpPossible bool) string {
	enterprise := slices.ContainsFunc(akmsEAP, func(a *akm) bool { return slices.Contains(ri.akms, a.suite) })
	switch {
	case can.eap && slices.Contains(ri.akms, akm8021XSuiteB192):
		return " (WPA3-Enterprise 192-bit mode is not implemented)"
	case can.eap:
		return " (the configuration is for WPA2/WPA3-Enterprise, which the network does not offer)"
	}
	var why string
	if enterprise {
		why += "; 802.1X: WPA2/WPA3-Enterprise needs an EAP configuration"
	}
	sae, extKey := slices.Contains(ri.akms, akmSAE.suite), slices.Contains(ri.akms, akmSAEExtKey.suite)
	switch {
	case !sae && !extKey:
	case can.sae == saeNone:
		why += "; SAE: " + can.noSAE
	case !mfpPossible:
		why += "; SAE: needs management frame protection, which the AP does not offer in a way we can do"
	case !sae && !can.sae.hashToElement():
		why += "; SAE-EXT-KEY: needs hash to element, which the firmware does not do"
	case !sae:
		why += "; SAE-EXT-KEY: needs hash to element, which the AP does not offer"
	}
	if !can.psk && (slices.Contains(ri.akms, akmPSK.suite) || slices.Contains(ri.akms, akmPSKSHA256.suite)) {
		why += "; PSK: " + can.noPSK
	}
	return why
}
