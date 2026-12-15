package supplicant

import (
	"bytes"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"net"
)

const (
	pmkLen   = 32
	kckLen   = 16
	kekLen   = 16
	tkLen    = 16 // CCMP
	nonceLen = 32
	micLen   = 16
)

// pmkFromPassphrase derives the pairwise master key,
// which never changes for a network:
// PBKDF2 with the SSID as salt (IEEE 802.11-2020, J.4.1).
func pmkFromPassphrase(passphrase, ssid string) ([]byte, error) {
	return pbkdf2.Key(sha1.New, passphrase, []byte(ssid), 4096, pmkLen)
}

// prf is the pseudo-random function of IEEE 802.11-2020, 12.7.1.2:
// n bytes of HMAC-SHA1(key, label || 0 || data || i) for i = 0, 1, …
//
// It predates HKDF and differs from it, so crypto/hkdf does not help.
func prf(key []byte, label string, data []byte, n int) []byte {
	var out []byte
	for i := byte(0); len(out) < n; i++ {
		h := hmac.New(sha1.New, key)
		h.Write([]byte(label))
		h.Write([]byte{0})
		h.Write(data)
		h.Write([]byte{i})
		out = h.Sum(out)
	}
	return out[:n]
}

// ptk is the pairwise transient key:
// fresh keys for each 4-way handshake,
// from the PMK and a random number of each side.
type ptk struct {
	kck []byte // key confirmation key: authenticates handshake messages
	kek []byte // key encryption key: decrypts the group key
	tk  []byte // temporal key: encrypts data frames, in the kernel
}

// derivePTK implements IEEE 802.11-2020, 12.7.1.3.
func derivePTK(pmk []byte, aa, spa net.HardwareAddr, anonce, snonce [nonceLen]byte) *ptk {
	data := append(minMax(aa, spa), minMax(anonce[:], snonce[:])...)
	b := prf(pmk, "Pairwise key expansion", data, kckLen+kekLen+tkLen)
	return &ptk{
		kck: b[:kckLen:kckLen],
		kek: b[kckLen : kckLen+kekLen : kckLen+kekLen],
		tk:  b[kckLen+kekLen:],
	}
}

// minMax returns the smaller of a and b, followed by the larger:
// an order that both sides agree on.
func minMax(a, b []byte) []byte {
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	return append(bytes.Clone(a), b...)
}

// mic is the message integrity code of an EAPOL-Key frame
// whose MIC field is zero:
// HMAC-SHA1 with the key confirmation key, cut to 16 bytes.
func mic(kck, frame []byte) [micLen]byte {
	h := hmac.New(sha1.New, kck)
	h.Write(frame)
	return [micLen]byte(h.Sum(nil))
}
