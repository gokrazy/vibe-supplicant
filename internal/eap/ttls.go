package eap

// EAP-TTLS version 0 (RFC 5281).
// Inside the TLS tunnel, we send the inner authentication as Diameter AVPs:
// MS-CHAPv2 (11.2.4), whose challenge both sides derive from the TLS session,
// or PAP (11.2.5), the password itself. Unlike with PEAP, we speak first.

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
)

// AVP codes (RADIUS attribute numbers) and flags (RFC 5281, 10.1).
const (
	avpUserName     = 1
	avpUserPassword = 2
	avpReplyMessage = 18

	// Microsoft's vendor-specific attributes (RFC 2548).
	vendorMicrosoft    = 311
	avpMSCHAPError     = 2
	avpMSCHAPChallenge = 11
	avpMSCHAP2Response = 25
	avpMSCHAP2Success  = 26

	avpFlagVendor    = 0x80
	avpFlagMandatory = 0x40
)

type ttls struct {
	*method
	mschap mschapv2
	ident  byte // the MS-CHAPv2 identifier of our response
}

func newTTLS(m *method) func(*tls.Conn, tls.ConnectionState) error {
	t := &ttls{
		method: m,
		mschap: mschapv2{identity: m.cfg.identity, password: m.cfg.password, random: m.cfg.random},
	}
	return t.run
}

func (t *ttls) run(conn *tls.Conn, cs tls.ConnectionState) error {
	avps := appendAVP(nil, avpUserName, 0, []byte(t.cfg.identity))
	if t.cfg.pap {
		// RADIUS wants User-Password padded to a multiple of 16 bytes.
		pw := []byte(t.cfg.password)
		pw = append(pw, make([]byte, (16-len(pw)%16)%16)...)
		avps = appendAVP(avps, avpUserPassword, 0, pw)
		// PAP gives the server nothing to prove.
		t.finished = true
	} else {
		// The challenge (16 bytes) and the MS-CHAPv2 identifier (1 byte)
		// come from the TLS session (RFC 5281, 11.1).
		chal, err := cs.ExportKeyingMaterial("ttls challenge", nil, challengeLen+1)
		if err != nil {
			return fmt.Errorf("exporting the challenge: %w", err)
		}
		peerChallenge, ntResp := t.mschap.respond(chal[:challengeLen])
		t.ident = chal[challengeLen]
		resp := []byte{t.ident, 0} // identifier, flags
		resp = append(resp, peerChallenge...)
		resp = append(resp, make([]byte, 8)...)
		resp = append(resp, ntResp...)
		avps = appendAVP(avps, avpMSCHAPChallenge, vendorMicrosoft, chal[:challengeLen])
		avps = appendAVP(avps, avpMSCHAP2Response, vendorMicrosoft, resp)
	}
	if _, err := conn.Write(avps); err != nil {
		return err
	}
	buf := make([]byte, maxMessage)
	for {
		n, err := t.readMessage(conn, buf)
		if err != nil {
			return err
		}
		// Our response is an ACK.
		if err := t.reply(buf[:n]); err != nil {
			return err
		}
	}
}

func (t *ttls) reply(b []byte) error {
	for len(b) > 0 {
		code, vendor, mandatory, data, rest, err := nextAVP(b)
		if err != nil {
			return err
		}
		b = rest
		switch {
		case vendor == vendorMicrosoft && code == avpMSCHAP2Success && !t.cfg.pap:
			// The identifier of our response (RFC 2548, 2.3.3) comes first.
			if len(data) < 1 || data[0] != t.ident {
				return fmt.Errorf("MS-CHAP2-Success with identifier %x, want %02x", data[:min(len(data), 1)], t.ident)
			}
			if err := t.mschap.checkSuccess(data[1:]); err != nil {
				return err
			}
			t.finished = true
		case vendor == vendorMicrosoft && code == avpMSCHAPError:
			if len(data) > 0 {
				data = data[1:] // the identifier
			}
			t.logf("EAP: %s", failure(data))
		case vendor == 0 && code == avpReplyMessage:
			t.logf("EAP: message from the server: %q", printable(data))
		case mandatory:
			// We cannot do what it asks for (RFC 5281, 10.1).
			return fmt.Errorf("mandatory AVP %d (vendor %d), which we do not implement", code, vendor)
		}
	}
	return nil
}

// Ours are all mandatory.
func appendAVP(b []byte, code, vendor uint32, data []byte) []byte {
	flags, hdr := byte(avpFlagMandatory), 8
	if vendor != 0 {
		flags |= avpFlagVendor
		hdr += 4
	}
	b = binary.BigEndian.AppendUint32(b, code)
	n := hdr + len(data)
	b = append(b, flags, byte(n>>16), byte(n>>8), byte(n))
	if vendor != 0 {
		b = binary.BigEndian.AppendUint32(b, vendor)
	}
	b = append(b, data...)
	return append(b, make([]byte, (4-n%4)%4)...)
}

func nextAVP(b []byte) (code, vendor uint32, mandatory bool, data, rest []byte, err error) {
	if len(b) < 8 {
		return 0, 0, false, nil, nil, errors.New("truncated AVP")
	}
	code = binary.BigEndian.Uint32(b)
	flags := b[4]
	n := int(b[5])<<16 | int(b[6])<<8 | int(b[7])
	hdr := 8
	if flags&avpFlagVendor != 0 {
		hdr = 12
	}
	if n < hdr || n > len(b) {
		return 0, 0, false, nil, nil, errors.New("AVP with an invalid length")
	}
	if flags&avpFlagVendor != 0 {
		vendor = binary.BigEndian.Uint32(b[8:])
	}
	data = b[hdr:n]
	padded := min(len(b), n+(4-n%4)%4)
	return code, vendor, flags&avpFlagMandatory != 0, data, b[padded:], nil
}
