package eap

// The fragments of EAP-TLS messages.

import (
	"encoding/binary"
	"errors"
)

// Flags of EAP-TLS messages (RFC 5216, 3.1).
const (
	flagLength = 0x80 // a 4-byte total length follows
	flagMore   = 0x40 // more fragments follow
)

// EAPOL frames must fit into an 802.11 frame,
// and the AP's RADIUS packets need room for the rest
// (wpa_supplicant: 1398).
const fragmentSize = 1300

// framing reassembles the server's fragments and fragments our messages
// (RFC 5216, 3.2): each side acknowledges a fragment with an empty message.
type framing struct {
	in       []byte // fragments received so far
	out      []byte // what is left of our message to send (nil: nothing)
	outFirst bool   // the next fragment of out is the first
}

// receive returns the complete message once its last fragment arrived,
// or else our response: an ACK of the server's fragment, or our next fragment.
func (f *framing) receive(data []byte) (msg []byte, complete bool, resp []byte, _ error) {
	if len(data) < 1 {
		return nil, false, nil, errors.New("TLS message without flags")
	}
	flags := data[0]
	data = data[1:]
	if flags&flagLength != 0 {
		if len(data) < 4 {
			return nil, false, nil, errors.New("TLS message too short for its length field")
		}
		data = data[4:]
	}
	if f.out != nil {
		// The server's ACK of our fragment.
		return nil, false, f.nextFragment(), nil
	}
	f.in = append(f.in, data...)
	if flags&flagMore != 0 {
		return nil, false, []byte{0}, nil
	}
	msg, f.in = f.in, nil
	return msg, true, nil, nil
}

// send returns our response with the message out, or its first fragment.
func (f *framing) send(out []byte) []byte {
	if len(out) <= fragmentSize {
		return append([]byte{0}, out...)
	}
	f.out, f.outFirst = out, true
	return f.nextFragment()
}

// Only the first fragment carries the total length, like wpa_supplicant's.
func (f *framing) nextFragment() []byte {
	n := min(len(f.out), fragmentSize)
	b := []byte{0}
	if n < len(f.out) {
		b[0] |= flagMore
	}
	if f.outFirst {
		b[0] |= flagLength
		b = binary.BigEndian.AppendUint32(b, uint32(len(f.out)))
		f.outFirst = false
	}
	b = append(b, f.out[:n]...)
	if f.out = f.out[n:]; len(f.out) == 0 {
		f.out = nil
	}
	return b
}
