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
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errors.New("phase 2: truncated TLV")
		}
		typ, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if 4+n > len(b) {
			return nil, errors.New("phase 2: truncated TLV")
		}
		v := b[4 : 4+n]
		b = b[4+n:]
		if typ&tlvTypeMask == tlvResult && n == 2 {
			status = int(binary.BigEndian.Uint16(v))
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
	case tlvResultFailure:
		p.logf("EAP: the server reports failure in phase 2")
	default:
		return nil, errors.New("phase 2: TLV request without a result")
	}
	return resp, nil
}
