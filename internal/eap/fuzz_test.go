package eap

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"testing"
)

// FuzzPeer feeds a sequence of arbitrary EAP packets,
// as anyone in radio range may send before the 4-way handshake,
// to the peer of each method (the first byte picks it).
// Without the CA's private key, none can make the peer succeed.
// The seeds are the server's packets of whole conversations.
func FuzzPeer(f *testing.F) {
	pki := newTestPKI(f, "radius.uni.example")
	methods := []struct {
		typ    byte
		phase2 string
	}{
		{typePEAP, ""},
		{typeTTLS, "mschapv2"},
		{typeTTLS, "pap"},
		{typeTLS, ""},
	}
	newPeer := func(t testing.TB, i int) *Peer {
		cfg := pki.config(configName(methods[i].typ))
		cfg.Phase2 = methods[i].phase2
		s, err := cfg.Load()
		if err != nil {
			t.Fatal(err)
		}
		return NewPeer(s, func(string, ...any) {})
	}
	for i, m := range methods {
		peer := newPeer(f, i)
		srv := newTestServer(f, pki, m.typ)
		srv.phase2, srv.tls13 = m.phase2, true
		var seed []byte
		req := srv.request(typeIdentity, nil)
		for len(seed) < 1<<16 {
			seed = binary.BigEndian.AppendUint16(seed, uint16(len(req)))
			seed = append(seed, req...)
			resp, res, err := peer.Handle(req)
			if err != nil || res != Continue {
				break
			}
			if req, err = srv.next(resp); err != nil {
				f.Fatal(err)
			}
		}
		peer.Close()
		srv.close()
		f.Add(byte(i), seed)
	}
	f.Fuzz(func(t *testing.T, method byte, b []byte) {
		peer := newPeer(t, int(method)%len(methods))
		defer peer.Close()
		for len(b) >= 2 {
			n := min(int(binary.BigEndian.Uint16(b)), len(b)-2)
			pkt := b[2 : 2+n]
			b = b[2+n:]
			_, res, err := peer.Handle(pkt)
			if res == Succeeded || peer.MSK() != nil {
				t.Fatalf("forged packets made the peer succeed")
			}
			if fe := (*FatalError)(nil); errors.As(err, &fe) || res == Failed {
				return
			}
		}
	})
}

// FuzzInner feeds a sequence of inner messages
// (each with a 2-byte length in front), as they come out of the TLS tunnel,
// to PEAP's phase 2 or TTLS's (the first byte picks it):
// the parsers that FuzzPeer cannot reach,
// because the fuzzer cannot complete a TLS handshake.
// Without the password, nothing may make the method succeed:
// the server's MS-CHAPv2 proof takes the password's hash.
// It also depends on our random challenge, once we responded;
// before (PEAP, where the server's challenge comes first), no proof counts.
func FuzzInner(f *testing.F) {
	s := &Settings{identity: "alice@uni.example", password: "secret", random: func(b []byte) { rand.Read(b) }}
	logf := func(string, ...any) {}
	newInner := func(which byte) (*method, func([]byte) error) {
		m := &method{cfg: s, logf: logf, key: make([]byte, mskLen)}
		mschap := mschapv2{identity: s.identity, password: s.password, random: s.random}
		if which%2 == 0 {
			p := &peap{method: m, mschap: mschap}
			return m, func(b []byte) error { _, err := p.phase2(b); return err }
		}
		t := &ttls{method: m, mschap: mschap}
		t.mschap.respond(make([]byte, challengeLen))
		return m, t.reply
	}
	seed := func(which byte, msgs ...[]byte) []byte {
		b := []byte{which}
		for _, m := range msgs {
			b = binary.BigEndian.AppendUint16(b, uint16(len(m)))
			b = append(b, m...)
		}
		return b
	}
	chal := append([]byte{typeMSCHAPv2, opChallenge, 7, 0, 24, challengeLen}, make([]byte, challengeLen)...)
	chal = append(chal, "srv"...)
	success := append([]byte{typeMSCHAPv2, opSuccess, 7, 0, 46}, "S=0000000000000000000000000000000000000000"...)
	result := packet{code: codeRequest, id: 8, typ: typeTLV, data: append([]byte{0x80, tlvResult, 0, 2, 0, tlvResultSuccess, 0, tlvCryptoBinding, 0, cryptoBindingLen}, make([]byte, cryptoBindingLen)...)}.marshal()
	f.Add(seed(0, packet{code: codeRequest, id: 1, typ: typeIdentity}.marshal(), chal, success, result))
	// The proof that fits the state before our response, which is always the same.
	early := append([]byte{typeMSCHAPv2, opSuccess, 7, 0, 46}, authenticatorResponse(s.password, nil, nil, nil, userName(s.identity))...)
	f.Add(seed(0, early, packet{code: codeRequest, id: 8, typ: typeTLV, data: []byte{0x80, tlvResult, 0, 2, 0, tlvResultSuccess}}.marshal()))
	f.Add(seed(1, appendAVP(nil, avpMSCHAP2Success, vendorMicrosoft, append([]byte{0}, "S=0000000000000000000000000000000000000000"...))))
	f.Add(seed(1, appendAVP(appendAVP(nil, avpReplyMessage, 0, []byte("hi")), avpMSCHAPError, vendorMicrosoft, []byte("\x00E=691 R=0"))))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) < 1 {
			return
		}
		m, inner := newInner(b[0])
		b = b[1:]
		for len(b) >= 2 {
			n := min(int(binary.BigEndian.Uint16(b)), len(b)-2)
			msg := b[2 : 2+n]
			b = b[2+n:]
			if err := inner(msg); err != nil {
				break
			}
		}
		if m.finished {
			t.Fatalf("the method succeeded without the server's proof")
		}
	})
}
