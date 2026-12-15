package supplicant

import (
	"bytes"
	"crypto/aes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

// keyWrapIV is the default initial value of AES Key Wrap (RFC 3394, 2.2.3.1).
// Unwrapping with the right key yields it again:
// that is the integrity check.
var keyWrapIV = [8]byte{0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6}

var errKeyUnwrap = errors.New("AES key unwrap: integrity check failed")

// aesKeyUnwrap decrypts key data with the key encryption key:
// AES Key Wrap (RFC 3394, 2.2.2),
// which Go's standard library does not have.
func aesKeyUnwrap(kek, b []byte) ([]byte, error) {
	// The integrity check value and at least two blocks of 64 bits.
	if len(b) < 24 || len(b)%8 != 0 {
		return nil, errors.New("AES key unwrap: invalid length")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	n := len(b)/8 - 1
	a := binary.BigEndian.Uint64(b)
	r := bytes.Clone(b[8:])
	var buf [aes.BlockSize]byte
	for j := 5; j >= 0; j-- {
		for i := n; i >= 1; i-- {
			binary.BigEndian.PutUint64(buf[:], a^uint64(n*j+i))
			copy(buf[8:], r[(i-1)*8:i*8])
			block.Decrypt(buf[:], buf[:])
			a = binary.BigEndian.Uint64(buf[:])
			copy(r[(i-1)*8:], buf[8:])
		}
	}
	binary.BigEndian.PutUint64(buf[:], a)
	if subtle.ConstantTimeCompare(buf[:8], keyWrapIV[:]) != 1 {
		return nil, errKeyUnwrap
	}
	return r, nil
}
