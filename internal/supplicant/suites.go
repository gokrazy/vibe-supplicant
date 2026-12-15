package supplicant

import (
	"fmt"
	"slices"
	"strings"
)

// Cipher suite selectors (IEEE 802.11-2020, table 9-149):
// the OUI 00-0F-AC and a number.
const (
	cipherCCMP       = 0x000fac04
	cipherBIPCMAC    = 0x000fac06 // the default for broadcast management frames
	cipherGCMP       = 0x000fac08
	cipherGCMP256    = 0x000fac09
	cipherCCMP256    = 0x000fac0a
	cipherBIPGMAC    = 0x000fac0b
	cipherBIPGMAC256 = 0x000fac0c
	cipherBIPCMAC256 = 0x000fac0d
)

// cipher is what a cipher suite means for us.
// The kernel (or the WiFi chip) does the work: we hand it the keys.
type cipher struct {
	suite  uint32
	name   string
	keyLen int  // bytes: of the TK, GTK or IGTK (table 12-8)
	mgmt   bool // for broadcast management frames (BIP), with management frame protection
}

// ciphers are the cipher suites we implement.
// First those for data frames,
// in our order of preference for the pairwise cipher,
// which is wpa_supplicant's (wpa_pick_pairwise_cipher).
// The group cipher is the AP's choice, any of them.
// Then those for management frames, the AP's choice as well.
var ciphers = []cipher{
	{suite: cipherGCMP256, name: "GCMP-256", keyLen: 32},
	{suite: cipherCCMP256, name: "CCMP-256", keyLen: 32},
	{suite: cipherCCMP, name: "CCMP", keyLen: 16},
	{suite: cipherGCMP, name: "GCMP", keyLen: 16},
	{suite: cipherBIPCMAC, name: "BIP-CMAC-128", keyLen: 16, mgmt: true},
	{suite: cipherBIPGMAC, name: "BIP-GMAC-128", keyLen: 16, mgmt: true},
	{suite: cipherBIPGMAC256, name: "BIP-GMAC-256", keyLen: 32, mgmt: true},
	{suite: cipherBIPCMAC256, name: "BIP-CMAC-256", keyLen: 32, mgmt: true},
}

// cipherOf returns the row of a cipher suite,
// or the zero value (key length 0) if we do not implement it.
func cipherOf(suite uint32) cipher {
	i := slices.IndexFunc(ciphers, func(c cipher) bool { return c.suite == suite })
	if i < 0 {
		return cipher{}
	}
	return ciphers[i]
}

// cipherName names a cipher suite, ours by name.
func cipherName(suite uint32) string {
	if c := cipherOf(suite); c.name != "" {
		return c.name
	}
	return fmt.Sprintf("%08x", suite)
}

func cipherNames(suites []uint32) string {
	names := make([]string, len(suites))
	for i, s := range suites {
		names[i] = cipherName(s)
	}
	return "[" + strings.Join(names, " ") + "]"
}

// cipherSuites are the ciphers of a connection.
type cipherSuites struct {
	pairwise, group uint32
	mgmt            uint32 // 0: no management frame protection
}

// akm is an authentication and key management suite
// (IEEE 802.11-2020, table 9-151), and what it means for us:
// how the keys of a 4-way handshake are derived,
// and how EAPOL-Key frames are authenticated.
type akm struct {
	suite   uint32
	name    string
	version uint16 // the key descriptor version in EAPOL-Key frames
	kdf     func(key []byte, label string, data []byte, n int) []byte
	mic     func(kck, frame []byte) [micLen]byte
	sae     bool // the PMK comes from SAE, not from the passphrase
	eap     bool // the PMK comes from EAP (WPA2/WPA3-Enterprise)
	// h2e: SAE only with hash to element (IEEE 802.11-2024, 12.4.4.2.3),
	// which the firmware of the drivers we know does not do for us.
	h2e bool
}

// PSK-SHA256 is PSK with the algorithms that came with
// management frame protection (IEEE 802.11w).
// The PMK is the same.
//
// With SAE (WPA3-Personal), the PMK comes from the SAE exchange
// (see internal/sae), and the AKM defines the algorithms
// (key descriptor version 0).
//
// SAE-EXT-KEY (Wi-Fi 7) lets the length of the keys follow SAE's group.
// With group 19, the only one we do, they stay as long as SAE's,
// and what changes is the hash: HMAC-SHA-256 instead of AES-CMAC for the MIC,
// and the AKM named in both SAE commits (see sae.Config).
var (
	akmPSK       = &akm{suite: 0x000fac02, name: "PSK", version: 2, kdf: prf, mic: hmacSHA1MIC}
	akmPSKSHA256 = &akm{suite: 0x000fac06, name: "PSK-SHA256", version: 3, kdf: kdfSHA256, mic: aesCMAC}
	akmSAE       = &akm{suite: 0x000fac08, name: "SAE", version: 0, kdf: kdfSHA256, mic: aesCMAC, sae: true}
	akmSAEExtKey = &akm{suite: 0x000fac18, name: "SAE-EXT-KEY", version: 0, kdf: kdfSHA256, mic: hmacSHA256MIC, sae: true, h2e: true}

	// The AKMs we implement, most preferred first.
	akms = []*akm{akmSAEExtKey, akmSAE, akmPSKSHA256, akmPSK}
	// While SAE keeps failing (see conn.saeFailures).
	akmsPSKFirst = []*akm{akmPSKSHA256, akmPSK, akmSAEExtKey, akmSAE}
)

// With WPA2/WPA3-Enterprise (IEEE 802.1X),
// the PMK comes from EAP with the network's RADIUS server (see internal/eap),
// and the algorithms are those of PSK and PSK-SHA256.
var (
	akm8021X       = &akm{suite: 0x000fac01, name: "802.1X", version: 2, kdf: prf, mic: hmacSHA1MIC, eap: true}
	akm8021XSHA256 = &akm{suite: 0x000fac05, name: "802.1X-SHA256", version: 3, kdf: kdfSHA256, mic: aesCMAC, eap: true}

	// The AKMs for a configuration with EAP, most preferred first.
	akmsEAP = []*akm{akm8021XSHA256, akm8021X}

	// akmOpen stands for an open network:
	// no AKM, no keys, no encryption.
	akmOpen = &akm{name: "open, no encryption"}
)

// akm8021XSuiteB192 is WPA3-Enterprise 192-bit mode,
// which we know only to say that we do not do it.
const akm8021XSuiteB192 = 0x000fac0c

// akmNames names the AKM suites as, ours by name.
func akmNames(as []uint32) string {
	names := make([]string, len(as))
	for i, a := range as {
		names[i] = fmt.Sprintf("%08x", a)
		for _, akm := range slices.Concat(akms, akmsEAP) {
			if akm.suite == a {
				names[i] = akm.name
			}
		}
	}
	return "[" + strings.Join(names, " ") + "]"
}
