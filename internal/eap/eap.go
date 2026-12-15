// Package eap is the peer side of EAP (RFC 3748) for WPA2/WPA3-Enterprise:
// EAP packets in, EAP packets out, and at the end the MSK,
// whose first 256 bits are the PMK of the 4-way handshake.
//
// The methods are those of eduroam, all in a TLS tunnel:
// EAP-TLS, PEAP with EAP-MSCHAPv2, and TTLS with MS-CHAPv2 or PAP.
package eap

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

// EAP codes and types (RFC 3748, IANA "EAP Method Types").
const (
	codeRequest  = 1
	codeResponse = 2
	codeSuccess  = 3
	codeFailure  = 4

	typeIdentity     = 1
	typeNotification = 2
	typeNak          = 3
	typeTLS          = 13
	typeTTLS         = 21
	typePEAP         = 25
	typeMSCHAPv2     = 26
	typeTLV          = 33 // PEAP's Result TLV

	headerLen = 4 // code, identifier, length
)

// Only requests and responses have a type and type data.
type packet struct {
	code, id byte
	typ      byte
	data     []byte
}

// Bytes after the packet's length are padding.
func parsePacket(b []byte) (packet, error) {
	if len(b) < headerLen {
		return packet{}, errors.New("EAP packet too short")
	}
	p := packet{code: b[0], id: b[1]}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n < headerLen || n > len(b) {
		return packet{}, fmt.Errorf("EAP packet: length %d, have %d bytes", n, len(b))
	}
	b = b[headerLen:n]
	switch p.code {
	case codeRequest, codeResponse:
		if len(b) < 1 {
			return packet{}, errors.New("EAP request or response without type")
		}
		p.typ, p.data = b[0], b[1:]
	case codeSuccess, codeFailure:
	default:
		return packet{}, fmt.Errorf("EAP packet with code %d", p.code)
	}
	return p, nil
}

func (p packet) marshal() []byte {
	b := []byte{p.code, p.id, 0, 0}
	if p.code == codeRequest || p.code == codeResponse {
		b = append(b, p.typ)
		b = append(b, p.data...)
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	return b
}

// Result is where a conversation stands after a packet.
type Result int

const (
	Continue  Result = iota
	Succeeded        // EAP-Success: MSK returns the key
	Failed           // EAP-Failure
)

// A FatalError ends the attempt: it is about the state of the method
// or a server we must not trust, not about a packet anyone could have sent.
type FatalError struct{ Err error }

func (e *FatalError) Error() string { return e.Err.Error() }
func (e *FatalError) Unwrap() error { return e.Err }

// packetError is about a packet that left the method's state as it was.
// Other errors of a method are fatal: crypto/tls cannot go back.
type packetError struct{ err error }

func (e *packetError) Error() string { return e.err.Error() }
func (e *packetError) Unwrap() error { return e.err }

func malformed(format string, args ...any) error {
	return &packetError{fmt.Errorf(format, args...)}
}

// RFC 4137's idleWhile, with wpa_supplicant's default.
const idleTimeout = 60 * time.Second

// Peer is our side of the EAP conversations of one association.
type Peer struct {
	// config
	cfg  *Settings
	logf func(string, ...any)

	// state
	method *method // nil until the server proposes our method
	nakked bool    // we proposed our method instead of the server's

	// the last request we answered, and our response
	lastID   byte
	lastHash [sha256.Size]byte
	lastResp []byte
	lastAt   time.Time

	talking   bool // we answered a request, and no success or failure since
	succeeded bool // the method is done, until the next identity request
}

func NewPeer(s *Settings, logf func(string, ...any)) *Peer {
	return &Peer{cfg: s, logf: logf}
}

// Handle processes an EAP packet from the AP.
// It returns our response (nil: none) and whether the conversation ended.
// Errors other than a *FatalError mean: ignore the packet.
func (p *Peer) Handle(b []byte) (resp []byte, _ Result, _ error) {
	pkt, err := parsePacket(b)
	if err != nil {
		return nil, Continue, err
	}
	switch pkt.code {
	case codeSuccess, codeFailure:
		res, err := p.final(pkt)
		return nil, res, err
	case codeResponse:
		return nil, Continue, errors.New("EAP response from the AP")
	}

	// RFC 3748, 4.1: a retransmitted request gets the same response again.
	hash := sha256.Sum256(b[:headerLen+1+len(pkt.data)])
	if p.lastResp != nil && pkt.id == p.lastID && hash == p.lastHash {
		p.lastAt = time.Now()
		return p.lastResp, Continue, nil
	}
	nakked := p.nakked
	data, err := p.request(pkt)
	if err != nil {
		p.nakked = nakked // a packet we ignore changes nothing
		return nil, Continue, err
	}
	typ := pkt.typ
	if p.nakked {
		typ = typeNak
	}
	resp = packet{code: codeResponse, id: pkt.id, typ: typ, data: data}.marshal()
	p.lastID, p.lastHash, p.lastResp = pkt.id, hash, resp
	// A notification starts no conversation that a success or failure could end.
	if pkt.typ != typeNotification {
		p.talking = true
	}
	p.lastAt = time.Now()
	return resp, Continue, nil
}

// Neither an EAP-Success nor an EAP-Failure is protected,
// so one counts only as the end of a conversation in progress
// (RFC 4137, 4.6).
func (p *Peer) final(pkt packet) (Result, error) {
	if !p.talking {
		return Continue, errors.New("EAP-Success or EAP-Failure without a conversation in progress")
	}
	if pkt.code == codeFailure {
		// Not the identifier plus 1 or 2 of some old servers,
		// which wpa_supplicant takes (eap_workaround).
		if pkt.id != p.lastID {
			return Continue, fmt.Errorf("EAP-Failure with identifier %d, but the last request had %d", pkt.id, p.lastID)
		}
		p.talking = false
		return Failed, nil
	}
	// A success's identifier proves nothing; the 4-way handshake does.
	if !p.LowerLayerSuccess() {
		return Continue, errors.New("EAP-Success before the method completed")
	}
	return Succeeded, nil
}

// LowerLayerSuccess ends the conversation like an EAP-Success,
// if its method has succeeded on our side:
// for a message 1/4 that comes instead of a lost EAP-Success (RFC 3748, 4.2).
func (p *Peer) LowerLayerSuccess() bool {
	if !p.talking || p.method == nil || !p.method.finished {
		return false
	}
	p.talking, p.succeeded = false, true
	// Ends its goroutine; the key stays.
	p.method.close()
	return true
}

func (p *Peer) request(pkt packet) ([]byte, error) {
	p.nakked = false
	switch pkt.typ {
	case typeIdentity:
		if p.method != nil && !p.succeeded {
			// Starting over would make the server's next request fail the method,
			// so RFC 4137 (4.6) discards it, unless the conversation has stalled.
			if time.Since(p.lastAt) < idleTimeout {
				return nil, fmt.Errorf("EAP identity request while %s is running", p.cfg.name)
			}
			p.logf("EAP: %s had no request for %v: giving it up for a new conversation", p.cfg.name, idleTimeout)
		}
		p.Close()
		p.succeeded = false
		p.logf("EAP: identity requested, answering %q", p.cfg.outerIdentity)
		return []byte(p.cfg.outerIdentity), nil
	case typeNotification:
		p.logf("EAP notification from the server: %q", printable(pkt.data))
		return nil, nil
	case typeNak:
		return nil, errors.New("EAP Nak from the AP")
	}
	if p.succeeded {
		// A reauthentication starts with an identity request.
		// A method error here would end an attempt
		// whose 4-way handshake has not completed,
		// and later make the supplicant close this peer:
		// the connection stays, the key of the conversation is gone.
		return nil, fmt.Errorf("EAP request of type %d after %s succeeded, without an identity request", pkt.typ, p.cfg.name)
	}
	if pkt.typ != p.cfg.method.typ {
		if p.method != nil {
			return nil, fmt.Errorf("EAP request of type %d while %s is running", pkt.typ, p.cfg.name)
		}
		// Propose ours (RFC 3748, 5.3.1).
		p.logf("EAP: the server proposes method %d, we want %s", pkt.typ, p.cfg.name)
		p.nakked = true
		return []byte{p.cfg.method.typ}, nil
	}
	if p.method == nil {
		p.method = newMethod(p.cfg, p.logf)
		p.logf("EAP: starting %s", p.cfg.name)
	}
	data, err := p.method.process(pkt.data)
	if pe := (*packetError)(nil); errors.As(err, &pe) {
		return nil, fmt.Errorf("%s: %w", p.cfg.name, err)
	}
	if err != nil {
		return nil, &FatalError{fmt.Errorf("%s: %w", p.cfg.name, err)}
	}
	return data, nil
}

// MSK returns the key (64 bytes) of the conversation that succeeded last.
func (p *Peer) MSK() []byte {
	if !p.succeeded || p.method == nil {
		return nil
	}
	return p.method.key
}

// Started reports whether the server has started our method:
// only then can an EAP-Failure be about our credentials.
func (p *Peer) Started() bool { return p.method != nil }

// Nakked reports whether our last response proposed our method instead.
func (p *Peer) Nakked() bool { return p.nakked }

// ServerRecheck returns the server certificate of the current method
// to check again once the clock is right, or nil.
func (p *Peer) ServerRecheck() *Recheck {
	if p.method == nil {
		return nil
	}
	return p.method.server.recheck
}

// Close ends the method's goroutine.
func (p *Peer) Close() {
	if p.method != nil {
		p.method.close()
		p.method = nil
	}
}

func printable(b []byte) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '.'
		}
		return r
	}, string(b))
}
