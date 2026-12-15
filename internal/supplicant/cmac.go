package supplicant

import (
	"crypto/aes"
	"crypto/subtle"
)

// aesCMAC returns the AES-CMAC of msg (RFC 4493):
// the MIC of EAPOL-Key frames with key descriptor version 3.
// Go's standard library has an implementation, but does not export it.
func aesCMAC(key, msg []byte) [aes.BlockSize]byte {
	c, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // a KCK has a valid AES key length
	}
	// The subkeys (RFC 4493, 2.3).
	var k1 [aes.BlockSize]byte
	c.Encrypt(k1[:], k1[:])
	k1 = double(k1)
	k2 := double(k1)

	// CBC-MAC, but the last block is combined with K1 if it is complete,
	// and padded (with 10…0) and combined with K2 if not.
	n := max((len(msg)+aes.BlockSize-1)/aes.BlockSize, 1)
	var last [aes.BlockSize]byte
	if tail := msg[(n-1)*aes.BlockSize:]; len(tail) == aes.BlockSize {
		subtle.XORBytes(last[:], tail, k1[:])
	} else {
		copy(last[:], tail)
		last[len(tail)] = 0x80
		subtle.XORBytes(last[:], last[:], k2[:])
	}
	var mac [aes.BlockSize]byte
	for i := range n - 1 {
		subtle.XORBytes(mac[:], mac[:], msg[i*aes.BlockSize:])
		c.Encrypt(mac[:], mac[:])
	}
	subtle.XORBytes(mac[:], mac[:], last[:])
	c.Encrypt(mac[:], mac[:])
	return mac
}

// double multiplies b by x in GF(2^128), in constant time.
func double(b [aes.BlockSize]byte) [aes.BlockSize]byte {
	const poly = 0x87 // x^128 = x^7 + x^2 + x + 1
	var d [aes.BlockSize]byte
	for i := range aes.BlockSize - 1 {
		d[i] = b[i]<<1 | b[i+1]>>7
	}
	d[aes.BlockSize-1] = b[aes.BlockSize-1]<<1 ^ byte(subtle.ConstantTimeSelect(int(b[0]>>7), poly, 0))
	return d
}
