package supplicant

import (
	"fmt"
	"slices"
	"strings"
)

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
}

// PSK-SHA256 is PSK with the algorithms that came with
// management frame protection (IEEE 802.11w).
// The PMK is the same.
//
// With SAE (WPA3-Personal), the PMK comes from the SAE exchange
// (see internal/sae), and the AKM defines the algorithms
// (key descriptor version 0).
var (
	akmPSK       = &akm{suite: 0x000fac02, name: "PSK", version: 2, kdf: prf, mic: hmacSHA1MIC}
	akmPSKSHA256 = &akm{suite: 0x000fac06, name: "PSK-SHA256", version: 3, kdf: kdfSHA256, mic: aesCMAC}
	akmSAE       = &akm{suite: 0x000fac08, name: "SAE", version: 0, kdf: kdfSHA256, mic: aesCMAC, sae: true}

	// The AKMs we implement, most preferred first.
	akms = []*akm{akmSAE, akmPSKSHA256, akmPSK}
	// While SAE keeps failing (see conn.saeFailures).
	akmsPSKFirst = []*akm{akmPSKSHA256, akmPSK, akmSAE}
)

// akmNames names the AKM suites as, ours by name.
func akmNames(as []uint32) string {
	names := make([]string, len(as))
	for i, a := range as {
		names[i] = fmt.Sprintf("%08x", a)
		if j := slices.IndexFunc(akms, func(akm *akm) bool { return akm.suite == a }); j >= 0 {
			names[i] = akms[j].name
		}
	}
	return "[" + strings.Join(names, " ") + "]"
}
