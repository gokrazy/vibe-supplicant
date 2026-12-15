package sae

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net"

	"filippo.io/bigmod"
	"filippo.io/nistec"
)

// h is H of the standard (12.4.2) for group 19: HMAC-SHA256.
func h(salt []byte, ikm ...[]byte) []byte {
	mac := hmac.New(sha256.New, salt)
	for _, b := range ikm {
		mac.Write(b)
	}
	return mac.Sum(nil)
}

// kdf is KDF-SHA256 (12.7.1.6.2).
func kdf(key []byte, label string, context []byte, n int) []byte {
	mac := hmac.New(sha256.New, key)
	out := make([]byte, 0, n+sha256.Size)
	for i := uint16(1); len(out) < n; i++ {
		mac.Reset()
		mac.Write(binary.LittleEndian.AppendUint16(nil, i))
		mac.Write([]byte(label))
		mac.Write(context)
		mac.Write(binary.LittleEndian.AppendUint16(nil, uint16(n*8)))
		out = mac.Sum(out)
	}
	return out[:n:n]
}

func maxMin(a, b net.HardwareAddr) []byte {
	if bytes.Compare(a, b) < 0 {
		a, b = b, a
	}
	return append(bytes.Clone(a), b...)
}

// minRounds is how many counters hunting and pecking tries at least,
// so that its duration does not tell which one hit first.
const minRounds = 40

// hunt hashes the password and both addresses with a counter
// until it hits the x coordinate of a point (12.4.4.2.2).
// It returns the first hit and how many counters it tried,
// and does the same work for each.
func hunt(password []byte, a, b net.HardwareAddr) (x []byte, odd, rounds int, err error) {
	x = make([]byte, feLen)
	found := 0
	for found == 0 || rounds < minRounds {
		if rounds++; rounds > 0xff { // a one-byte counter
			return nil, 0, rounds, errors.New("SAE: no password element found")
		}
		seed := h(maxMin(a, b), password, []byte{byte(rounds)})
		value := kdf(seed, "SAE Hunting and Pecking", modP.Nat().Bytes(modP), feLen)
		// A candidate is less than p: reducing it does not change it.
		// The square root test is not blinded, as the standard has it:
		// bigmod's exponentiation is constant time.
		cand := reduce(value, modP)
		ok := subtle.ConstantTimeCompare(cand.Bytes(modP), value) & isSquare(curveY2(cand))
		first := ok &^ found
		subtle.ConstantTimeCopy(first, x, value)
		odd = subtle.ConstantTimeSelect(first, int(seed[len(seed)-1]&1), odd)
		found |= ok
	}
	return x, odd, rounds, nil
}

func huntAndPeck(password []byte, a, b net.HardwareAddr) (*nistec.P256Point, error) {
	x, odd, _, err := hunt(password, a, b)
	if err != nil {
		return nil, err
	}
	n, err := bigmod.NewNat().SetBytes(x, modP)
	if err != nil {
		return nil, err
	}
	return pointWithParity(n, odd)
}

// passwordPoint derives PT of hash to element (12.4.4.2.3),
// with the optional password identifier.
func passwordPoint(ssid, password, identifier []byte) (*nistec.P256Point, error) {
	seed := h(ssid, password, identifier)
	const valueLen = feLen + (feLen+1)/2 // more than p, for a uniform result modulo p
	pt := nistec.NewP256Point()
	for _, info := range []string{"SAE Hash to Element u1 P1", "SAE Hash to Element u2 P2"} {
		value, err := hkdf.Expand(sha256.New, seed, info, valueLen)
		if err != nil {
			return nil, err
		}
		p, err := sswu(reduce(value, modP))
		if err != nil {
			return nil, err
		}
		pt.Add(pt, p)
	}
	// No password is known to add up to the point at infinity.
	if len(pt.Bytes()) != 1+2*feLen {
		return nil, errors.New("SAE: the password maps to the point at infinity")
	}
	return pt, nil
}

// sswu maps u to a point (12.4.4.2.3, and RFC 9380, 6.6.2).
func sswu(u *bigmod.Nat) (*nistec.P256Point, error) {
	a, b, z := curveA(), curveB(), sswuZ()
	zu2 := feMul(z, feMul(u, u))
	m := feAdd(feMul(zu2, zu2), zu2)
	t := feExp(m, expInverse) // 0 if m is 0
	x1 := feSelect(int(m.IsZero()),
		feMul(b, feExp(feMul(z, a), expInverse)),                          // b / (z a)
		feMul(feMul(feNeg(b), feExp(a, expInverse)), feAdd(feUint(1), t))) // (-b/a) (1 + t)
	x2 := feMul(zu2, x1)
	x := feSelect(isSquare(curveY2(x1)), x1, x2)
	return pointWithParity(x, int(u.IsOdd()))
}

// pweFromPT derives the PWE for a pair of addresses (12.4.5.2).
func pweFromPT(pt *nistec.P256Point, a, b net.HardwareAddr) (*nistec.P256Point, error) {
	val := h(make([]byte, sha256.Size), maxMin(a, b))
	// val modulo (q - 1) + 1, which is never 0.
	v, err := bigmod.NewNat().SetBytes(reduce(val, modQ1).Bytes(modQ1), modQ)
	if err != nil {
		return nil, err
	}
	one := bigmod.NewNat().SetUint(1).ExpandFor(modQ)
	return nistec.NewP256Point().ScalarMult(pt, v.Add(one, modQ).Bytes(modQ))
}
