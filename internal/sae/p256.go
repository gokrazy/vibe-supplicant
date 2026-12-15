package sae

import (
	"crypto/subtle"
	"encoding/hex"

	"filippo.io/bigmod"
	"filippo.io/nistec"
)

// Group 19, the NIST P-256 curve y² = x³ + ax + b:
// the group that WPA3 requires, and the only one here.
const (
	group = 19
	feLen = 32 // bytes of p, q, field elements and scalars
)

var (
	modP  = mustModulus("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")
	modQ  = mustModulus("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551") // the group's order
	modQ1 = mustModulus("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550") // q-1

	// By Fermat's little theorem, a^(p-2) is the inverse of a,
	// and a^((p-1)/2) says whether a has a square root.
	expInverse  = mustHex("ffffffff00000001000000000000000000000000fffffffffffffffffffffffd")
	expLegendre = mustHex("7fffffff800000008000000000000000000000007fffffffffffffffffffffff")
)

// Functions, not variables: bigmod's methods modify their receiver.
func curveA() *bigmod.Nat { return feNeg(feUint(3)) }
func curveB() *bigmod.Nat {
	return feHex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b")
}
func sswuZ() *bigmod.Nat { return feNeg(feUint(10)) }

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func mustModulus(s string) *bigmod.Modulus {
	m, err := bigmod.NewModulus(mustHex(s))
	if err != nil {
		panic(err)
	}
	return m
}

func feHex(s string) *bigmod.Nat {
	n, err := bigmod.NewNat().SetBytes(mustHex(s), modP)
	if err != nil {
		panic(err)
	}
	return n
}

// Field arithmetic (modulo p) that returns new values.

func feUint(n uint) *bigmod.Nat                 { return bigmod.NewNat().SetUint(n).ExpandFor(modP) }
func fe(a *bigmod.Nat) *bigmod.Nat              { return bigmod.NewNat().Mod(a, modP) } // a copy
func feAdd(a, b *bigmod.Nat) *bigmod.Nat        { return fe(a).Add(b, modP) }
func feMul(a, b *bigmod.Nat) *bigmod.Nat        { return fe(a).Mul(b, modP) }
func feExp(a *bigmod.Nat, e []byte) *bigmod.Nat { return bigmod.NewNat().Exp(a, e, modP) }
func feNeg(a *bigmod.Nat) *bigmod.Nat           { return feUint(0).Sub(a, modP) }

// feSelect returns a if c == 1 and b if c == 0.
func feSelect(c int, a, b *bigmod.Nat) *bigmod.Nat {
	out := b.Bytes(modP)
	subtle.ConstantTimeCopy(c, out, a.Bytes(modP))
	n, _ := bigmod.NewNat().SetBytes(out, modP)
	return n
}

// isSquare returns 1 if a has a square root modulo p.
func isSquare(a *bigmod.Nat) int {
	l := feExp(a, expLegendre)
	return int(l.IsOne() | l.IsZero())
}

// curveY2 returns x³ + ax + b.
func curveY2(x *bigmod.Nat) *bigmod.Nat {
	return feAdd(feAdd(feMul(feMul(x, x), x), feMul(curveA(), x)), curveB())
}

// pointWithParity returns the point with the x coordinate x
// and an odd (1) or even (0) y coordinate (SEC 1, 2.3.3).
func pointWithParity(x *bigmod.Nat, odd int) (*nistec.P256Point, error) {
	return nistec.NewP256Point().SetBytes(append([]byte{byte(2 + odd)}, x.Bytes(modP)...))
}

// reduce returns b, a big-endian number of any length, modulo m.
// bigmod only loads numbers below a modulus: for b, 2^(8 len(b)).
func reduce(b []byte, m *bigmod.Modulus) *bigmod.Nat {
	larger, err := bigmod.NewModulus(append([]byte{1}, make([]byte, len(b))...))
	if err != nil {
		panic(err)
	}
	n, err := bigmod.NewNat().SetBytes(b, larger)
	if err != nil {
		panic(err)
	}
	return bigmod.NewNat().Mod(n, m)
}
