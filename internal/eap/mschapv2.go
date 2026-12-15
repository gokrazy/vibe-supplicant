package eap

// MS-CHAPv2 (RFC 2759), the inner authentication of PEAP and TTLS.
// On its own it is broken: whoever records an exchange recovers
// the MD4 hash of the password, which is as good as the password.
// Only the TLS tunnel protects it.

import (
	"bytes"
	"crypto/des"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"

	//lint:ignore SA1019 MS-CHAPv2 hashes the password with MD4 (RFC 2759).
	"golang.org/x/crypto/md4"
)

const (
	challengeLen  = 16
	ntResponseLen = 24
)

// ntPasswordHash is MD4 over the password in UTF-16LE (RFC 2759, 8.3).
func ntPasswordHash(password string) []byte {
	h := md4.New()
	for _, c := range utf16.Encode([]rune(password)) {
		h.Write([]byte{byte(c), byte(c >> 8)})
	}
	return h.Sum(nil)
}

// userName is the identity without a Windows domain ("DOMAIN\user"),
// like wpa_supplicant. A realm ("user@realm") stays.
func userName(identity string) string {
	if i := strings.IndexByte(identity, '\\'); i >= 0 {
		return identity[i+1:]
	}
	return identity
}

// challengeHash is RFC 2759, 8.2.
func challengeHash(peerChallenge, authChallenge []byte, userName string) []byte {
	h := sha1.New()
	h.Write(peerChallenge)
	h.Write(authChallenge)
	h.Write([]byte(userName))
	return h.Sum(nil)[:8]
}

// ntResponse is GenerateNTResponse (RFC 2759, 8.1).
func ntResponse(authChallenge, peerChallenge []byte, userName, password string) []byte {
	return challengeResponse(challengeHash(peerChallenge, authChallenge, userName), ntPasswordHash(password))
}

// challengeResponse is RFC 2759, 8.5.
func challengeResponse(challenge, passwordHash []byte) []byte {
	var z [21]byte
	copy(z[:], passwordHash)
	resp := make([]byte, 0, ntResponseLen)
	for i := range 3 {
		c, err := des.NewCipher(desKey(z[7*i : 7*i+7]))
		if err != nil {
			panic(err) // cannot happen: the key has 8 bytes
		}
		var out [8]byte
		c.Encrypt(out[:], challenge)
		resp = append(resp, out[:]...)
	}
	return resp
}

// desKey spreads 56 bits over the 8 bytes of a DES key, 7 bits each.
func desKey(k []byte) []byte {
	v := uint64(0)
	for _, b := range k {
		v = v<<8 | uint64(b)
	}
	out := make([]byte, 8)
	for i := range out {
		out[i] = byte(v>>(56-7*(i+1))) << 1
	}
	return out
}

// authenticatorResponse is GenerateAuthenticatorResponse (RFC 2759, 8.7).
func authenticatorResponse(password string, ntResp, peerChallenge, authChallenge []byte, userName string) string {
	hashHash := md4.New()
	hashHash.Write(ntPasswordHash(password))
	h := sha1.New()
	h.Write(hashHash.Sum(nil))
	h.Write(ntResp)
	h.Write([]byte("Magic server to client signing constant"))
	digest := h.Sum(nil)
	h = sha1.New()
	h.Write(digest)
	h.Write(challengeHash(peerChallenge, authChallenge, userName))
	h.Write([]byte("Pad to make it do more than one iteration"))
	return "S=" + strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
}

type mschapv2 struct {
	// config
	identity, password string
	random             func([]byte)

	// state, from our response
	peerChallenge, authChallenge, ntResp []byte

	proven bool // the server's authenticator response checked out
}

func (m *mschapv2) respond(authChallenge []byte) (peerChallenge, ntResp []byte) {
	m.authChallenge = bytes.Clone(authChallenge)
	m.peerChallenge = make([]byte, challengeLen)
	m.random(m.peerChallenge)
	m.ntResp = ntResponse(m.authChallenge, m.peerChallenge, userName(m.identity), m.password)
	return m.peerChallenge, m.ntResp
}

// The authenticator response ("S=<40 hex digits>", then maybe " M=<message>")
// proves that the server knows the hash of our password.
func (m *mschapv2) checkSuccess(msg []byte) error {
	if m.ntResp == nil {
		return errors.New("MS-CHAPv2 success before our response")
	}
	want := authenticatorResponse(m.password, m.ntResp, m.peerChallenge, m.authChallenge, userName(m.identity))
	got, _, _ := strings.Cut(string(msg), " ")
	if !strings.EqualFold(got, want) {
		return errors.New("MS-CHAPv2: the server's authenticator response is wrong: it does not know our password (a rogue server?)")
	}
	m.proven = true
	return nil
}

// innerSessionKey is for PEAP's crypto binding, like wpa_supplicant's:
// our send key and then our receive key (RFC 3079, 3.4).
func (m *mschapv2) innerSessionKey() []byte {
	hashHash := md4.New()
	hashHash.Write(ntPasswordHash(m.password))
	h := sha1.New()
	h.Write(hashHash.Sum(nil))
	h.Write(m.ntResp)
	h.Write([]byte("This is the MPPE Master Key"))
	masterKey := h.Sum(nil)[:16]
	startKey := func(magic string) []byte {
		h := sha1.New()
		h.Write(masterKey)
		h.Write(make([]byte, 40)) // SHSpad1
		h.Write([]byte(magic))
		h.Write(bytes.Repeat([]byte{0xf2}, 40)) // SHSpad2
		return h.Sum(nil)[:16]
	}
	send := startKey("On the client side, this is the send key; on the server side, it is the receive key.")
	recv := startKey("On the client side, this is the receive key; on the server side, it is the send key.")
	return append(send, recv...)
}

// failure describes a failure message ("E=691 R=0 C=… V=3 M=…", RFC 2759, 6).
func failure(msg []byte) string {
	s := string(msg)
	code := ""
	for _, f := range strings.Fields(s) {
		if v, ok := strings.CutPrefix(f, "E="); ok {
			code = v
		}
	}
	switch code {
	case "691":
		return fmt.Sprintf("MS-CHAPv2: authentication failed (wrong user name or password): %q", s)
	case "648":
		return fmt.Sprintf("MS-CHAPv2: the password has expired: %q", s)
	}
	return fmt.Sprintf("MS-CHAPv2: failure %q", s)
}

// EAP-MSCHAPv2 (draft-kamath-pppext-eap-mschapv2-02), inside PEAP:
// opcode, MS-CHAPv2 identifier, MS-Length, then the message.
const (
	opChallenge = 1
	opResponse  = 2
	opSuccess   = 3
	opFailure   = 4

	responseValueLen = 49 // peer challenge, 8 reserved bytes, NT-Response, flags
)

func (m *mschapv2) handleEAP(data []byte, logf func(string, ...any)) ([]byte, error) {
	if len(data) < 4 {
		return nil, errors.New("EAP-MSCHAPv2 request too short")
	}
	op, id := data[0], data[1]
	if msLen := int(binary.BigEndian.Uint16(data[2:])); msLen > len(data) {
		return nil, errors.New("EAP-MSCHAPv2: inconsistent MS-Length")
	}
	body := data[4:]
	switch op {
	case opChallenge:
		if len(body) < 1+challengeLen || body[0] != challengeLen {
			return nil, errors.New("EAP-MSCHAPv2 challenge: invalid value size")
		}
		peerChallenge, ntResp := m.respond(body[1 : 1+challengeLen])
		resp := []byte{opResponse, id, 0, 0, responseValueLen}
		resp = append(resp, peerChallenge...)
		resp = append(resp, make([]byte, 8)...)
		resp = append(resp, ntResp...)
		resp = append(resp, 0) // flags
		// The name with its domain, like wpa_supplicant's (eap_mschapv2_challenge_reply):
		// only the hashes leave it out, and a server may need it to find the user.
		resp = append(resp, m.identity...)
		binary.BigEndian.PutUint16(resp[2:], uint16(len(resp)))
		return resp, nil
	case opSuccess:
		if err := m.checkSuccess(body); err != nil {
			return nil, err
		}
		return []byte{opSuccess}, nil
	case opFailure:
		logf("EAP: %s", failure(body))
		return []byte{opFailure}, nil
	}
	return nil, fmt.Errorf("EAP-MSCHAPv2: unexpected opcode %d", op)
}
