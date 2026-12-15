package eap

// PEAP version 0 (draft-josefsson-pppext-eap-tls-eap-10, [MS-PEAP]).
// Inside the TLS tunnel, a second EAP conversation (phase 2)
// runs EAP-MSCHAPv2, and ends with a Result TLV, which we confirm.
//
// Version 0 leaves the EAP header off the inner packets,
// except off the Result TLV packets,
// and FreeRADIUS sends the inner identity request with its header.
// We tell them apart like wpa_supplicant (eap_peap_decrypt).

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	tlvMandatory     = 0x8000
	tlvTypeMask      = 0x3fff
	tlvResult        = 3
	tlvResultSuccess = 1
	tlvResultFailure = 2

	tlvCryptoBinding    = 12
	cryptoBindingLen    = 56 // the value of the Crypto-Binding TLV
	cryptoBindingNonce  = 4  // offset of the nonce in the value
	cryptoBindingMAC    = 36 // offset of the compound MAC in the value
	cryptoBindingSubReq = 0  // subtype of the server's TLV
	cryptoBindingSubRsp = 1  // subtype of ours
)

type peap struct {
	*method
	mschap mschapv2
}

func newPEAP(m *method) func(*tls.Conn, tls.ConnectionState) error {
	p := &peap{
		method: m,
		mschap: mschapv2{identity: m.cfg.identity, password: m.cfg.password, random: m.cfg.random},
	}
	return p.run
}

func (p *peap) run(conn *tls.Conn, _ tls.ConnectionState) error {
	buf := make([]byte, maxMessage)
	for {
		n, err := p.readMessage(conn, buf)
		if err != nil {
			return err
		}
		resp, err := p.phase2(buf[:n])
		if err != nil {
			return err
		}
		if _, err := conn.Write(resp); err != nil {
			return err
		}
	}
}

func (p *peap) phase2(b []byte) ([]byte, error) {
	full := len(b) == headerLen+1 && b[0] == codeRequest && binary.BigEndian.Uint16(b[2:]) == headerLen+1 && b[4] == typeIdentity ||
		len(b) > headerLen && b[0] == codeRequest && b[4] == typeTLV
	if !full {
		// The identifier does not matter: our response goes without one.
		b = append([]byte{codeRequest, 0, 0, 0}, b...)
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	}
	req, err := parsePacket(b)
	if err != nil {
		return nil, fmt.Errorf("phase 2: %w", err)
	}
	if req.code != codeRequest {
		return nil, fmt.Errorf("phase 2: EAP packet with code %d", req.code)
	}
	var data []byte
	typ := req.typ
	switch req.typ {
	case typeIdentity:
		data = []byte(p.cfg.identity)
	case typeMSCHAPv2:
		if data, err = p.mschap.handleEAP(req.data, p.logf); err != nil {
			return nil, err
		}
	case typeTLV:
		if data, err = p.result(req.data); err != nil {
			return nil, err
		}
	default:
		typ, data = typeNak, []byte{typeMSCHAPv2}
	}
	resp := packet{code: codeResponse, id: req.id, typ: typ, data: data}.marshal()
	if typ != typeTLV {
		resp = resp[headerLen:]
	}
	return resp, nil
}

// Our response to the server's Result TLV is the same result.
func (p *peap) result(b []byte) ([]byte, error) {
	status := 0
	var binding []byte // the Crypto-Binding TLV (nil: none)
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errors.New("phase 2: truncated TLV")
		}
		typ, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if 4+n > len(b) {
			return nil, errors.New("phase 2: truncated TLV")
		}
		v := b[:4+n] // with its header, which the compound MAC covers
		b = b[4+n:]
		switch {
		case typ&tlvTypeMask == tlvResult && n == 2:
			status = int(binary.BigEndian.Uint16(v[4:]))
		case typ&tlvTypeMask == tlvCryptoBinding:
			binding = v
		case typ&tlvMandatory != 0:
			return nil, fmt.Errorf("phase 2: mandatory TLV of type %d, which we do not implement", typ&tlvTypeMask)
		}
	}
	resp := []byte{tlvMandatory >> 8, tlvResult, 0, 2, 0, byte(status)}
	switch status {
	case tlvResultSuccess:
		// A server with the right certificate (its private key stolen, say)
		// must still show a proof that the password is known:
		// its own, or one it got from the real server by passing our exchange on.
		if !p.mschap.proven {
			return nil, errors.New("phase 2: the server reports success without having proven in MS-CHAPv2 that it knows our password")
		}
		if binding != nil {
			ours, err := p.cryptoBinding(binding)
			if err != nil {
				return nil, err
			}
			resp = append(resp, ours...)
		}
		p.finished = true
	case tlvResultFailure:
		p.logf("EAP: the server reports failure in phase 2")
	default:
		return nil, errors.New("phase 2: TLV request without a result")
	}
	return resp, nil
}

// cryptoBinding checks the server's Crypto-Binding TLV,
// returns ours, and makes the compound session key the MSK.
// The TLV is a MAC with a key from both the TLS tunnel (TK)
// and the inner MS-CHAPv2 exchange (ISK), which a server
// that relays the inner exchange from another tunnel cannot compute.
// NPS and hostapd send it. FreeRADIUS does not, and we go without,
// like wpa_supplicant by default, which computes ([MS-PEAP] 3.1.5.5):
//
//	IPMK | CMK = PRF+(TK[:40], "Inner Methods Compound Keys", ISK, 60)
//	compound MAC = HMAC-SHA1(CMK, the TLV with the MAC zero | 25)
//	MSK = PRF+(IPMK, "Session Key Generating Function", 0, 128)[:64]
func (p *peap) cryptoBinding(tlv []byte) ([]byte, error) {
	v := tlv[4:]
	switch {
	case len(v) != cryptoBindingLen:
		return nil, fmt.Errorf("phase 2: Crypto-Binding TLV of %d bytes, want %d", len(v), cryptoBindingLen)
	case v[1] != 0:
		return nil, fmt.Errorf("phase 2: Crypto-Binding TLV of version %d, want 0", v[1])
	case v[3] != cryptoBindingSubReq:
		return nil, fmt.Errorf("phase 2: Crypto-Binding TLV of subtype %d, want a request", v[3])
	}
	imck := peapPRF(p.key[:40], "Inner Methods Compound Keys", p.mschap.innerSessionKey(), 60)
	ipmk, cmk := imck[:40], imck[40:]
	compoundMAC := func(tlv []byte) []byte {
		m := hmac.New(sha1.New, cmk)
		m.Write(tlv[:4+cryptoBindingMAC])
		m.Write(make([]byte, sha1.Size))
		m.Write([]byte{typePEAP})
		return m.Sum(nil)
	}
	// Over the TLV as the server sent it, with the flags of its header:
	// so do wpa_supplicant and hostapd (eap_tlv_validate_cryptobinding).
	if !hmac.Equal(compoundMAC(tlv), v[cryptoBindingMAC:]) {
		return nil, errors.New("phase 2: the server's Crypto-Binding TLV has the wrong MAC: someone relays the inner exchange from another TLS tunnel, or the server derives other keys")
	}
	// Ours has the server's nonce and no flags, like wpa_supplicant's.
	ours := binary.BigEndian.AppendUint16(nil, tlvCryptoBinding)
	ours = binary.BigEndian.AppendUint16(ours, cryptoBindingLen)
	ours = append(ours, 0, 0, 0, cryptoBindingSubRsp)
	ours = append(ours, v[cryptoBindingNonce:cryptoBindingMAC]...)
	ours = append(ours, compoundMAC(append(ours, make([]byte, sha1.Size)...))...)
	p.key = peapPRF(ipmk, "Session Key Generating Function", []byte{0}, 128)[:mskLen]
	p.logf("EAP: PEAP crypto binding checked, the MSK comes from the tunnel and MS-CHAPv2")
	return ours, nil
}

// peapPRF is PRF+ ([MS-PEAP] 3.1.5.5.2.2): T1 | T2 | … with
// Ti = HMAC-SHA1(key, Ti-1 | label | seed | i | 0 | 0), cut to n bytes.
func peapPRF(key []byte, label string, seed []byte, n int) []byte {
	var out, t []byte
	for i := byte(1); len(out) < n; i++ {
		m := hmac.New(sha1.New, key)
		m.Write(t)
		m.Write([]byte(label))
		m.Write(seed)
		m.Write([]byte{i, 0, 0})
		t = m.Sum(nil)
		out = append(out, t...)
	}
	return out[:n]
}
