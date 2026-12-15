// Package sae implements SAE (IEEE 802.11-2020, 12.4),
// the password-authenticated key exchange of WPA3-Personal, without I/O:
// the mathematics, and the authentication frames that carry it.
// Names follow the standard.
//
// What depends on the password or on our random numbers
// is computed in constant time, with filippo.io/nistec and filippo.io/bigmod.
package sae

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"filippo.io/bigmod"
	"filippo.io/nistec"
)

// commit is what a commit message carries (12.4.7.4).
type commit struct {
	scalar  *bigmod.Nat // modulo q
	element *nistec.P256Point
}

const commitLen = 3 * feLen

func (c *commit) bytes() []byte {
	return append(c.scalar.Bytes(modQ), c.element.Bytes()[1:]...) // without the 0x04 of SEC 1
}

// parseCommit checks the peer's commit (12.4.5.4):
// a scalar greater than 1, and a point on the curve.
func parseCommit(b []byte) (*commit, error) {
	if len(b) != commitLen {
		return nil, errors.New("SAE commit: wrong length")
	}
	scalar, err := bigmod.NewNat().SetBytes(b[:feLen], modQ)
	if err != nil || scalar.IsZero() == 1 || scalar.IsOne() == 1 {
		return nil, errors.New("SAE commit: scalar out of range")
	}
	element, err := nistec.NewP256Point().SetBytes(append([]byte{4}, b[feLen:]...))
	if err != nil {
		return nil, errors.New("SAE commit: element is not a point on the curve")
	}
	return &commit{scalar: scalar, element: element}, nil
}

// randScalar returns a random scalar greater than 1.
func randScalar() *bigmod.Nat {
	b := make([]byte, feLen)
	for {
		rand.Read(b)
		n, err := bigmod.NewNat().SetBytes(b, modQ)
		if err == nil && n.IsZero() == 0 && n.IsOne() == 0 {
			return n
		}
	}
}

// side is one side of an exchange:
// its commit and, after the peer's, the keys.
type side struct {
	pwe       *nistec.P256Point
	private   *bigmod.Nat // rand in the standard
	own, peer *commit

	// result
	kck   [sha256.Size]byte
	pmk   [32]byte
	pmkid [16]byte
}

func newSide(pwe *nistec.P256Point) *side {
	for {
		if s := newSideWith(pwe, randScalar(), randScalar()); s != nil {
			return s
		}
	}
}

// newSideWith computes our commit (12.4.5.3),
// or returns nil if private and mask do not make a valid one.
func newSideWith(pwe *nistec.P256Point, private, mask *bigmod.Nat) *side {
	scalar := bigmod.NewNat().Mod(private, modQ).Add(mask, modQ)
	if scalar.IsZero() == 1 || scalar.IsOne() == 1 {
		return nil
	}
	element, err := nistec.NewP256Point().ScalarMult(pwe, mask.Bytes(modQ))
	if err != nil {
		panic(err)
	}
	element.Negate(element)
	return &side{pwe: pwe, private: private, own: &commit{scalar: scalar, element: element}}
}

// errReflected is for our own commit, sent back to us (12.4.8.6.4).
var errReflected = errors.New("SAE commit: reflection of our own commit")

// process derives the keys from the peer's commit (12.4.5.4).
func (s *side) process(peer *commit) error {
	if s.own.scalar.Equal(peer.scalar) == 1 && s.own.element.Equal(peer.element) == 1 {
		return errReflected
	}
	// K = rand (peer-commit-scalar PWE + PEER-COMMIT-ELEMENT)
	shared, err := nistec.NewP256Point().ScalarMult(s.pwe, peer.scalar.Bytes(modQ))
	if err != nil {
		return err
	}
	if _, err := shared.ScalarMult(shared.Add(shared, peer.element), s.private.Bytes(modQ)); err != nil {
		return err
	}
	// Whoever makes K the point at infinity knows the keys.
	k, err := shared.BytesX()
	if err != nil {
		return errors.New("SAE: K is the point at infinity")
	}
	s.peer = peer
	s.deriveKeys(k)
	return nil
}

// deriveKeys derives KCK, PMK and PMKID (12.4.5.4).
// The salt is the list of groups we rejected: none, so 32 zero bytes.
func (s *side) deriveKeys(k []byte) {
	keyseed := h(make([]byte, sha256.Size), k)
	context := bigmod.NewNat().Mod(s.own.scalar, modQ).Add(s.peer.scalar, modQ).Bytes(modQ)
	keys := kdf(keyseed, "SAE KCK and PMK", context, len(s.kck)+len(s.pmk))
	copy(s.kck[:], keys)
	copy(s.pmk[:], keys[len(s.kck):])
	copy(s.pmkid[:], context)
}

// confirm is CN(KCK, send-confirm, the sender's commit, the receiver's)
// (12.4.5.5).
func (s *side) confirm(sc uint16, sender, receiver *commit) []byte {
	mac := hmac.New(sha256.New, s.kck[:])
	mac.Write(binary.LittleEndian.AppendUint16(nil, sc))
	mac.Write(sender.bytes())
	mac.Write(receiver.bytes())
	return mac.Sum(nil)
}

func (s *side) ownConfirm(sc uint16) []byte { return s.confirm(sc, s.own, s.peer) }

func (s *side) verifies(sc uint16, peerConfirm []byte) bool {
	return hmac.Equal(peerConfirm, s.confirm(sc, s.peer, s.own))
}
