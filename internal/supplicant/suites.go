package supplicant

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
}

// PSK-SHA256 is PSK with the algorithms that came with
// management frame protection (IEEE 802.11w).
// The PMK is the same.
var (
	akmPSK       = &akm{suite: 0x000fac02, name: "PSK", version: 2, kdf: prf, mic: hmacSHA1MIC}
	akmPSKSHA256 = &akm{suite: 0x000fac06, name: "PSK-SHA256", version: 3, kdf: kdfSHA256, mic: aesCMAC}

	// The AKMs we implement, most preferred first.
	akms = []*akm{akmPSKSHA256, akmPSK}
)
