package supplicant

import (
	"bytes"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
)

const (
	pmkLen   = 32
	kckLen   = 16
	kekLen   = 16
	nonceLen = 32
	micLen   = 16

	minPassphraseLen = 8
	maxPassphraseLen = 63
	hexPSKLen        = 2 * pmkLen
)

// pmkFromPassphrase derives the pairwise master key,
// which never changes for a network:
// PBKDF2 with the SSID as salt (IEEE 802.11-2020, J.4.1).
//
// Like wpa_supplicant and hostapd, we also accept the key itself,
// as 64 hexadecimal digits.
// J.4.1 restricts passphrases to printable ASCII characters.
// We check the length, but like wpa_supplicant not the characters:
// it is up to the user to type the bytes the AP was configured with.
func pmkFromPassphrase(passphrase, ssid string) ([]byte, error) {
	switch {
	case isHexPSK(passphrase):
		psk, _ := hex.DecodeString(passphrase)
		if isZero(psk) {
			return nil, errors.New("PSK of all zeros")
		}
		return psk, nil
	case len(passphrase) == hexPSKLen:
		return nil, fmt.Errorf("%d characters that are not a PSK in hexadecimal digits (a passphrase has %d to %d)", hexPSKLen, minPassphraseLen, maxPassphraseLen)
	case len(passphrase) < minPassphraseLen || len(passphrase) > maxPassphraseLen:
		return nil, fmt.Errorf("passphrase of %d bytes, want %d to %d (characters other than ASCII take several), or a PSK of %d hexadecimal digits", len(passphrase), minPassphraseLen, maxPassphraseLen, hexPSKLen)
	}
	return pbkdf2.Key(sha1.New, passphrase, []byte(ssid), 4096, pmkLen)
}

// isHexPSK reports whether passphrase is not a passphrase but the PSK itself.
func isHexPSK(passphrase string) bool {
	if len(passphrase) != hexPSKLen {
		return false // do not even look at a passphrase's characters
	}
	_, err := hex.DecodeString(passphrase)
	return err == nil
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

// kdfSHA256 is the key derivation function of IEEE 802.11-2020, 12.7.1.6.2:
// n bytes of HMAC-SHA256(key, i || label || data || 8n) for i = 1, 2, …
// with i and the length in bits as 16-bit little endian numbers.
func kdfSHA256(key []byte, label string, data []byte, n int) []byte {
	var out []byte
	for i := uint16(1); len(out) < n; i++ {
		h := hmac.New(sha256.New, key)
		h.Write(binary.LittleEndian.AppendUint16(nil, i))
		h.Write([]byte(label))
		h.Write(data)
		h.Write(binary.LittleEndian.AppendUint16(nil, uint16(8*n)))
		out = h.Sum(out)
	}
	return out[:n]
}

// ptk is the pairwise transient key:
// fresh keys for each 4-way handshake,
// from the PMK and a random number of each side.
type ptk struct {
	akm *akm
	kck []byte // key confirmation key: authenticates handshake messages
	kek []byte // key encryption key: decrypts the group key
	tk  []byte // temporal key: encrypts data frames, in the kernel
}

// derivePTK implements IEEE 802.11-2020, 12.7.1.3.
// The length of the temporal key is the pairwise cipher's.
func derivePTK(akm *akm, pmk []byte, aa, spa net.HardwareAddr, anonce, snonce [nonceLen]byte, tkLen int) *ptk {
	data := append(minMax(aa, spa), minMax(anonce[:], snonce[:])...)
	b := akm.kdf(pmk, "Pairwise key expansion", data, kckLen+kekLen+tkLen)
	return &ptk{
		akm: akm,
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

// hmacSHA256MIC is the message integrity code of SAE-EXT-KEY
// with a key confirmation key of 128 bits
// (IEEE 802.11-2024, table 12-11): HMAC-SHA-256, cut to 16 bytes.
func hmacSHA256MIC(kck, frame []byte) [micLen]byte {
	h := hmac.New(sha256.New, kck)
	h.Write(frame)
	return [micLen]byte(h.Sum(nil))
}

// hmacSHA1MIC is the message integrity code of an EAPOL-Key frame
// whose MIC field is zero, with key descriptor version 2:
// HMAC-SHA1 with the key confirmation key, cut to 16 bytes.
func hmacSHA1MIC(kck, frame []byte) [micLen]byte {
	h := hmac.New(sha1.New, kck)
	h.Write(frame)
	return [micLen]byte(h.Sum(nil))
}
