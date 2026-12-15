package eap

// The TLS tunnel of EAP-TLS, PEAP and TTLS.
// crypto/tls reads and writes a net.Conn as it pleases,
// while EAP is strictly request and response.
// So it runs in a goroutine of its own: when it wants to read
// and has nothing left, everything it wrote since the last request
// is our response (possibly nothing: an ACK).

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// Flags of EAP-TLS, PEAP and TTLS messages (RFC 5216, 3.1).
// PEAP and TTLS put their version into the lowest 3 bits:
// ours are 0, for version 0 of both, whatever the server proposes.
const (
	flagLength = 0x80 // a 4-byte total length follows
	flagMore   = 0x40 // more fragments follow
	flagStart  = 0x20 // the server's first message
)

const (
	// EAPOL frames must fit into an 802.11 frame,
	// and the AP's RADIUS packets need room for the rest
	// (wpa_supplicant: 1398).
	fragmentSize = 1300
	// What a server can make us buffer. Certificate chains have a few KiB.
	maxMessage = 64 << 10
	// For crypto/tls to react: only computation, no network.
	stepTimeout = 10 * time.Second

	recordHeaderLen = 5 // of a TLS record: type, version, length

	mskLen = 64
)

// framing reassembles the server's fragments and fragments our messages
// (RFC 5216, 3.2): each side acknowledges a fragment with an empty message.
type framing struct {
	in        []byte // fragments received so far (nil: none)
	inTotal   int    // the total length the first fragment announced…
	haveTotal bool   // …if it did
	out       []byte // what is left of our message to send (nil: nothing)
	outFirst  bool   // the next fragment of out is the first
}

// receive returns the complete message once its last fragment arrived,
// or else our response: an ACK of the server's fragment, or our next fragment.
func (f *framing) receive(data []byte) (msg []byte, complete bool, resp []byte, _ error) {
	if len(data) < 1 {
		return nil, false, nil, malformed("TLS message without flags")
	}
	flags := data[0]
	data = data[1:]
	var n uint32
	if flags&flagLength != 0 {
		if len(data) < 4 {
			return nil, false, nil, malformed("TLS message too short for its length field")
		}
		n, data = binary.BigEndian.Uint32(data), data[4:]
		if n > maxMessage {
			return nil, false, nil, malformed("TLS message of %d bytes (we take up to %d)", n, maxMessage)
		}
	}
	if f.out != nil {
		// The server's ACK of our fragment.
		// A length it announces there is about nothing.
		if len(data) != 0 || flags&flagMore != 0 {
			return nil, false, nil, malformed("data from the server while we send fragments")
		}
		return nil, false, f.nextFragment(), nil
	}
	if len(f.in)+len(data) > maxMessage {
		return nil, false, nil, malformed("TLS message longer than %d bytes", maxMessage)
	}
	if flags&flagLength != 0 && f.in == nil {
		// The first fragment's length counts (RFC 5216, 3.1), even 0.
		f.inTotal, f.haveTotal = int(n), true
	}
	f.in = append(f.in, data...)
	if flags&flagMore != 0 {
		if f.in == nil {
			f.in = []byte{}
		}
		return nil, false, []byte{0}, nil
	}
	msg, f.in = f.in, nil
	total, haveTotal := f.inTotal, f.haveTotal
	f.inTotal, f.haveTotal = 0, false
	if haveTotal && len(msg) != total {
		return nil, false, nil, fmt.Errorf("TLS message of %d bytes, announced %d", len(msg), total)
	}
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

// tunnel is the net.Conn that crypto/tls runs over.
// Reads come from the server's messages, writes collect our response.
type tunnel struct {
	in      chan []byte // the server's messages
	flushed chan flush  // our responses
	done    chan struct{}

	// state of the goroutine
	rbuf    []byte // what is left of the current message
	recLeft int    // what is left in rbuf of the TLS record that Read is in
	wbuf    []byte // written since the last flush

	// state of the EAP conversation
	ended bool
}

// flush is our response, and if the goroutine ended, why.
type flush struct {
	out   []byte
	ended bool
	err   error
}

func newTunnel() *tunnel {
	return &tunnel{
		in:      make(chan []byte),
		flushed: make(chan flush),
		done:    make(chan struct{}),
	}
}

func (t *tunnel) Read(b []byte) (int, error) {
	if len(t.rbuf) == 0 {
		if !t.flush(flush{}) {
			return 0, io.EOF
		}
		select {
		case t.rbuf = <-t.in:
		case <-t.done:
			return 0, io.EOF
		}
	}
	// One TLS record at a time: crypto/tls then holds nothing of the next,
	// and pending tells whether the message has more.
	if t.recLeft == 0 && len(t.rbuf) >= recordHeaderLen {
		t.recLeft = recordHeaderLen + int(binary.BigEndian.Uint16(t.rbuf[3:]))
	}
	if t.recLeft > 0 && len(b) > t.recLeft {
		b = b[:t.recLeft]
	}
	n := copy(b, t.rbuf)
	t.rbuf = t.rbuf[n:]
	t.recLeft = max(t.recLeft-n, 0)
	return n, nil
}

func (t *tunnel) pending() bool { return len(t.rbuf) > 0 }

// flush reports false if the tunnel is closed.
func (t *tunnel) flush(f flush) bool {
	f.out, t.wbuf = t.wbuf, nil
	select {
	case t.flushed <- f:
		return true
	case <-t.done:
		return false
	}
}

func (t *tunnel) Write(b []byte) (int, error) {
	t.wbuf = append(t.wbuf, b...)
	return len(b), nil
}

func (t *tunnel) Close() error                     { return nil }
func (t *tunnel) LocalAddr() net.Addr              { return addr{} }
func (t *tunnel) RemoteAddr() net.Addr             { return addr{} }
func (t *tunnel) SetDeadline(time.Time) error      { return nil }
func (t *tunnel) SetReadDeadline(time.Time) error  { return nil }
func (t *tunnel) SetWriteDeadline(time.Time) error { return nil }

type addr struct{}

func (addr) Network() string { return "eap" }
func (addr) String() string  { return "eap" }

// start returns the first response of the TLS side
// (tls.Client; tls.Server in tests).
func (t *tunnel) start(newConn func(net.Conn) *tls.Conn, run func(*tls.Conn) error) (flush, error) {
	go func() {
		err := run(newConn(t))
		if err == nil {
			err = errors.New("TLS tunnel ended")
		}
		t.flush(flush{ended: true, err: err})
	}()
	return t.wait()
}

func (t *tunnel) step(msg []byte) (flush, error) {
	if t.ended {
		return flush{}, errors.New("TLS tunnel already ended")
	}
	select {
	case t.in <- msg:
	case <-time.After(stepTimeout):
		return flush{}, errors.New("TLS did not take the server's message in time")
	}
	return t.wait()
}

func (t *tunnel) wait() (flush, error) {
	select {
	case f := <-t.flushed:
		t.ended = f.ended
		return f, nil
	case <-time.After(stepTimeout):
		return flush{}, errors.New("TLS did not respond in time")
	}
}

func (t *tunnel) close() {
	select {
	case <-t.done:
	default:
		close(t.done)
	}
}

// method is one run of EAP-TLS, PEAP or TTLS.
type method struct {
	// config
	cfg   *Settings
	logf  func(string, ...any)
	inner func(*tls.Conn, tls.ConnectionState) error

	// state
	framing framing
	tunnel  *tunnel
	server  *verifier
	key     []byte // the MSK, from the handshake on
	// finished: we checked the server,
	// and it accepted us as far as the method can tell.
	finished bool
}

func newMethod(s *Settings, logf func(string, ...any)) *method {
	m := &method{cfg: s, logf: logf, server: s.verifier()}
	m.inner = s.method.inner(m)
	return m
}

func (m *method) close() {
	if m.tunnel != nil {
		m.tunnel.close()
	}
}

func (m *method) process(data []byte) ([]byte, error) {
	if len(data) < 1 {
		return nil, malformed("message without flags")
	}
	if data[0]&flagStart != 0 {
		if m.tunnel != nil {
			return nil, malformed("the server started over")
		}
		m.tunnel = newTunnel()
		return m.respond(m.tunnel.start(func(c net.Conn) *tls.Conn { return tls.Client(c, m.tlsConfig()) }, m.run))
	}
	if m.tunnel == nil {
		return nil, malformed("message before the server's start")
	}
	msg, complete, resp, err := m.framing.receive(data)
	if err != nil || !complete {
		return resp, err
	}
	if len(msg) == 0 {
		// Cisco ACS ends PEAP with an empty message,
		// which wpa_supplicant acknowledges, too.
		if !m.finished {
			return nil, malformed("empty message from the server")
		}
		return []byte{0}, nil
	}
	return m.respond(m.tunnel.step(msg))
}

// If the TLS side ended (e.g. we rejected the server's certificate),
// crypto/tls has written an alert, which we do not send:
// the attempt ends here, and the server times out.
func (m *method) respond(f flush, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	if f.ended {
		return nil, f.err
	}
	return m.framing.send(f.out), nil
}

// No session resumption: the server would have to cache sessions across APs,
// and the full handshake is a few milliseconds of its time.
func (m *method) tlsConfig() *tls.Config {
	maxVersion := uint16(tls.VersionTLS12)
	if m.cfg.method.tls13 {
		maxVersion = tls.VersionTLS13
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   maxVersion,
		Certificates: m.cfg.certs,
		// Checked in VerifyConnection, not with the rules of HTTPS.
		InsecureSkipVerify:     true,
		VerifyConnection:       m.server.verify,
		SessionTicketsDisabled: true,
	}
}

func (m *method) run(conn *tls.Conn) error {
	if err := conn.Handshake(); err != nil {
		return err
	}
	cs := conn.ConnectionState()
	key, err := keyMaterial(cs, m.cfg.method.label, m.cfg.method.typ)
	if err != nil {
		return err
	}
	m.key = key
	m.logf("EAP: %s", m.server.verifiedMessage(cs))
	return m.inner(conn, cs)
}

// keyMaterial exports the MSK: with TLS 1.2, with the method's label
// (RFC 5216, 2.3; RFC 5281, 8); with TLS 1.3, with RFC 9190's.
// crypto/tls exports with TLS 1.2 only if the server supports
// Extended Master Secret (RFC 7627), as OpenSSL does.
func keyMaterial(cs tls.ConnectionState, label12 string, typ byte) ([]byte, error) {
	var km []byte
	var err error
	if cs.Version >= tls.VersionTLS13 {
		km, err = cs.ExportKeyingMaterial("EXPORTER_EAP_TLS_Key_Material", []byte{typ}, 128)
	} else {
		km, err = cs.ExportKeyingMaterial(label12, nil, 128)
	}
	if err != nil {
		return nil, fmt.Errorf("exporting the key: %w", err)
	}
	return km[:mskLen], nil
}

// readMessage reads what the server's current EAP message carries
// inside the tunnel, from all of its TLS records:
// servers use one record, but nothing says they must.
func (m *method) readMessage(conn *tls.Conn, buf []byte) (int, error) {
	n, err := conn.Read(buf)
	for err == nil && m.tunnel.pending() && n < len(buf) {
		var k int
		k, err = conn.Read(buf[n:])
		n += k
	}
	return n, err
}

// EAP-TLS: the handshake, with our client certificate,
// is the whole authentication.
func newEAPTLS(m *method) func(*tls.Conn, tls.ConnectionState) error {
	return func(conn *tls.Conn, cs tls.ConnectionState) error {
		var b [16]byte
		if cs.Version >= tls.VersionTLS13 {
			// With TLS 1.3, the server says that it accepted our certificate
			// with one byte, 0 (RFC 9190, 2.5).
			n, err := conn.Read(b[:])
			if err != nil {
				return err
			}
			if n != 1 || b[0] != 0 {
				return fmt.Errorf("unexpected application data from the server: %x", b[:n])
			}
		}
		m.finished = true
		// Our ACK goes out with this read, then the server sends EAP-Success.
		n, err := conn.Read(b[:])
		if err != nil {
			return err
		}
		return fmt.Errorf("unexpected application data from the server: %x", b[:n])
	}
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("TLS %#04x", v)
}
