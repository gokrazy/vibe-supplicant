package eap

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// testPKI is a CA with a server certificate and a client certificate.
type testPKI struct {
	caPEM      []byte
	caFile     string
	server     tls.Certificate
	clientCA   *x509.CertPool
	clientCert string // files
	clientKey  string
}

// The certificates are valid from before clockFloor on:
// in synctest bubbles, the clock says 2000,
// and they are checked as of the floor.
func newTestPKI(t testing.TB, serverName string) *testPKI {
	t.Helper()
	return newTestPKIValid(t, serverName, clockFloor.Add(-time.Hour), time.Now().AddDate(100, 0, 0))
}

func newTestPKIValid(t testing.TB, serverName string, notBefore, notAfter time.Time) *testPKI {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey := newKey()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, tmpl *x509.Certificate) tls.Certificate {
		k := newKey()
		tmpl.SerialNumber = big.NewInt(serial)
		tmpl.NotBefore, tmpl.NotAfter = notBefore, notAfter
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}
	p := &testPKI{caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})}
	p.server = issue(2, &x509.Certificate{
		Subject:     pkix.Name{CommonName: serverName},
		DNSNames:    []string{serverName},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	client := issue(3, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "alice@uni.example"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	p.clientCA = x509.NewCertPool()
	p.clientCA.AddCert(ca)
	dir := t.TempDir()
	p.caFile = filepath.Join(dir, "ca.pem")
	p.clientCert = filepath.Join(dir, "client.pem")
	p.clientKey = filepath.Join(dir, "client.key")
	keyDER, err := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		p.caFile:     p.caPEM,
		p.clientCert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: client.Certificate[0]}),
		p.clientKey:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(name, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

// config returns a configuration for alice with the password "secret",
// which the server of this PKI accepts.
func (p *testPKI) config(method string) Config {
	return Config{
		Method:         method,
		Identity:       "alice@uni.example",
		Password:       "secret",
		CAFile:         p.caFile,
		ServerNames:    []string{"uni.example"},
		ClientCertFile: p.clientCert,
		ClientKeyFile:  p.clientKey,
	}
}

func newTestPeer(t testing.TB, cfg Config) *Peer {
	t.Helper()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	s, err := cfg.Load()
	if err != nil {
		t.Fatal(err)
	}
	p := NewPeer(s, t.Logf)
	t.Cleanup(p.Close)
	return p
}

// testServer is the RADIUS server's side of EAP, as far as the tests need it:
// EAP-TLS, PEAP version 0 with EAP-MSCHAPv2, TTLS with PAP and MS-CHAPv2,
// with crypto/tls as the TLS server,
// over the same tunnel and framing as the peer.
type testServer struct {
	// config
	method   byte
	phase2   string // TTLS: "pap" or "mschapv2"
	pki      *testPKI
	identity string // the inner identity it knows…
	password string // …and the password
	tls13    bool   // allow TLS 1.3 (EAP-TLS)
	only13   bool   // do nothing but TLS 1.3
	nakFirst byte   // propose this method first (0: none)

	// a rogue server, which does not know the password
	noMSCHAPSuccess bool   // PEAP: the Result TLV with success right after the MS-CHAPv2 response
	wrongAuthResp   bool   // MS-CHAPv2: the authenticator response for another password
	commitment      []byte // EAP-TLS with TLS 1.3: the application data after the handshake (nil: the 0 byte)

	// PEAP's crypto binding, the server's Crypto-Binding TLV:
	// "" (like hostapd) with the right MAC, "none" (like FreeRADIUS), "wrongMAC",
	// and with the right MAC over what the peer must mind:
	// "mandatory" (the flag in the TLV's header), "version" 1, "subtype" response.
	binding string

	splitRecords bool   // PEAP, TTLS: write each inner message in two TLS records
	wrongIdent   bool   // TTLS: MS-CHAP2-Success with another identifier
	extraAVP     []byte // TTLS: AVPs after MS-CHAP2-Success (MS-CHAPv2), or after accepting (PAP)
	extraTLV     []byte // PEAP: TLVs after the Result TLV

	// state of a conversation
	id       byte
	framing  framing
	tunnel   *tunnel
	key      []byte // the MSK, from the server's TLS side
	tlsKey   []byte // the MSK without PEAP's crypto binding
	proved   bool   // the server's TLS side sent the last thing the peer checks
	accepted bool   // the server's TLS side accepted the peer
	rejected bool   // …or rejected it
	sentLast bool   // the server's TLS side has nothing more to say
	gotOuter string
	gotInner string
}

// newTestServer returns a server that knows alice with the password "secret".
func newTestServer(t testing.TB, pki *testPKI, method byte) *testServer {
	srv := &testServer{method: method, phase2: "mschapv2", pki: pki, identity: "alice@uni.example", password: "secret"}
	t.Cleanup(srv.close)
	return srv
}

func (srv *testServer) close() {
	if srv.tunnel != nil {
		srv.tunnel.close()
	}
}

func (srv *testServer) request(typ byte, data []byte) []byte {
	srv.id++
	return packet{code: codeRequest, id: srv.id, typ: typ, data: data}.marshal()
}

// final returns an EAP-Success or EAP-Failure,
// with the identifier of the response it answers (RFC 3748, 4.2),
// like hostapd and FreeRADIUS.
func (srv *testServer) final(code byte) []byte {
	return packet{code: code, id: srv.id}.marshal()
}

// converse runs a whole conversation with peer and returns how it ended for it.
func (srv *testServer) converse(peer *Peer) (Result, error) {
	req := srv.request(typeIdentity, nil)
	for range 100 {
		resp, res, err := peer.Handle(req)
		if err != nil || res != Continue {
			return res, err
		}
		if resp == nil {
			return Continue, errors.New("no response")
		}
		if req, err = srv.next(resp); err != nil {
			return Continue, fmt.Errorf("server: %w", err)
		}
	}
	return Continue, errors.New("too many rounds")
}

// next returns the server's next packet after the peer's response.
func (srv *testServer) next(b []byte) ([]byte, error) {
	resp, err := parsePacket(b)
	switch {
	case err != nil:
		return nil, err
	case resp.code != codeResponse || resp.id != srv.id:
		return nil, fmt.Errorf("unexpected packet %+v", resp)
	}
	switch resp.typ {
	case typeIdentity:
		srv.gotOuter = string(resp.data)
		if srv.nakFirst != 0 {
			return srv.request(srv.nakFirst, nil), nil
		}
		return srv.start(), nil
	case typeNak:
		if len(resp.data) != 1 || resp.data[0] != srv.method {
			return nil, fmt.Errorf("Nak with %x", resp.data)
		}
		return srv.start(), nil
	case srv.method:
	default:
		return nil, fmt.Errorf("response of type %d", resp.typ)
	}
	msg, complete, out, err := srv.framing.receive(resp.data)
	if err != nil {
		return nil, err
	}
	if !complete {
		return srv.request(srv.method, out), nil
	}
	if len(msg) == 0 && srv.sentLast {
		// The peer's ACK of our last message.
		switch {
		case srv.accepted:
			return srv.final(codeSuccess), nil
		case srv.rejected:
			return srv.final(codeFailure), nil
		}
	}
	f, err := srv.tunnel.step(msg)
	if err != nil {
		return nil, err
	}
	if f.ended {
		if srv.rejected {
			return srv.final(codeFailure), nil
		}
		return nil, f.err
	}
	switch {
	case len(f.out) == 0 && srv.accepted:
		return srv.final(codeSuccess), nil
	case len(f.out) == 0 && srv.rejected:
		return srv.final(codeFailure), nil
	}
	srv.sentLast = srv.accepted || srv.rejected
	return srv.request(srv.method, srv.framing.send(f.out)), nil
}

// start starts a new conversation's method.
func (srv *testServer) start() []byte {
	srv.close()
	srv.framing = framing{}
	srv.tunnel = newTunnel()
	srv.proved, srv.accepted, srv.rejected, srv.sentLast = false, false, false, false
	cfg := &tls.Config{
		Certificates: []tls.Certificate{srv.pki.server},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	}
	if srv.tls13 {
		cfg.MaxVersion = tls.VersionTLS13
	}
	if srv.only13 {
		cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	}
	if srv.method == typeTLS {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = srv.pki.clientCA
	}
	// The server's TLS side starts by reading the ClientHello:
	// its first flush is empty.
	if _, err := srv.tunnel.start(func(c net.Conn) *tls.Conn { return tls.Server(c, cfg) }, srv.runTLS); err != nil {
		panic(err)
	}
	return srv.request(srv.method, []byte{flagStart})
}

// msk exports the MSK as the RFCs have it, not with the peer's keyMaterial,
// which would only agree with itself:
// RFC 5216, 2.3 and RFC 5281, 8, and with TLS 1.3 (EAP-TLS only)
// RFC 9190, 2.3, where the context is the method's type, 13.
func (srv *testServer) msk(cs tls.ConnectionState) ([]byte, error) {
	label := map[byte]string{typeTLS: "client EAP encryption", typePEAP: "client EAP encryption", typeTTLS: "ttls keying material"}[srv.method]
	var context []byte
	if cs.Version == tls.VersionTLS13 {
		label, context = "EXPORTER_EAP_TLS_Key_Material", []byte{13}
	}
	km, err := cs.ExportKeyingMaterial(label, context, 128)
	if err != nil {
		return nil, err
	}
	return km[:64], nil
}

// runTLS is the server's TLS side.
func (srv *testServer) runTLS(conn *tls.Conn) error {
	if err := conn.Handshake(); err != nil {
		return err
	}
	cs := conn.ConnectionState()
	key, err := srv.msk(cs)
	if err != nil {
		return err
	}
	srv.key, srv.tlsKey = key, key
	switch srv.method {
	case typeTLS:
		return srv.runEAPTLS(conn, cs)
	case typePEAP:
		return srv.runPEAP(conn)
	case typeTTLS:
		return srv.runTTLS(conn, cs)
	}
	return fmt.Errorf("method %d", srv.method)
}

func (srv *testServer) runEAPTLS(conn *tls.Conn, cs tls.ConnectionState) error {
	srv.proved = true
	if cs.Version >= tls.VersionTLS13 {
		commitment := srv.commitment
		if commitment == nil {
			commitment = []byte{0}
		}
		if _, err := conn.Write(commitment); err != nil {
			return err
		}
	}
	srv.accepted = true
	_, err := conn.Read(make([]byte, 16))
	return err
}

func (srv *testServer) runPEAP(conn *tls.Conn) error {
	buf := make([]byte, maxMessage)
	write := func(b []byte) error { return srv.write(conn, b) }
	// Like FreeRADIUS: the identity request with its header.
	if err := write(packet{code: codeRequest, id: 1, typ: typeIdentity}.marshal()); err != nil {
		return err
	}
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	if buf[0] != typeIdentity {
		return fmt.Errorf("phase 2: expected identity, got %x", buf[:n])
	}
	srv.gotInner = string(buf[1:n])
	// The EAP-MSCHAPv2 challenge, without header.
	chal := make([]byte, challengeLen)
	rand.Read(chal)
	c := []byte{typeMSCHAPv2, opChallenge, 7, 0, 0, challengeLen}
	c = append(c, chal...)
	c = append(c, "testserver"...)
	binary.BigEndian.PutUint16(c[3:], uint16(len(c)-1))
	if err := write(c); err != nil {
		return err
	}
	if n, err = conn.Read(buf); err != nil {
		return err
	}
	r := buf[:n]
	if len(r) < 1+4+1+49 || r[0] != typeMSCHAPv2 || r[1] != opResponse || r[2] != 7 {
		return fmt.Errorf("phase 2: bad MS-CHAPv2 response %x", r)
	}
	val := r[6 : 6+49]
	peerChal, ntResp, name := val[:16], bytes.Clone(val[24:48]), string(r[6+49:])
	if !bytes.Equal(ntResp, ntResponse(chal, peerChal, name, srv.password)) || name != srv.identity {
		// Wrong password: failure, then the Result TLV with failure.
		if err := write(append([]byte{typeMSCHAPv2, opFailure, 7, 0, 0}, "E=691 R=0 V=3 M=wrong"...)); err != nil {
			return err
		}
		if _, err = conn.Read(buf); err != nil {
			return err
		}
		srv.rejected = true
		if err := write(packet{code: codeRequest, id: 9, typ: typeTLV, data: []byte{0x80, tlvResult, 0, 2, 0, tlvResultFailure}}.marshal()); err != nil {
			return err
		}
		_, err = conn.Read(buf)
		return err
	}
	if !srv.noMSCHAPSuccess {
		s := append([]byte{typeMSCHAPv2, opSuccess, 7, 0, 0}, authenticatorResponse(srv.authPassword(), ntResp, peerChal, chal, name)+" M=welcome"...)
		if err := write(s); err != nil {
			return err
		}
		if n, err = conn.Read(buf); err != nil {
			return err
		}
		if !bytes.Equal(buf[:n], []byte{typeMSCHAPv2, opSuccess}) {
			return fmt.Errorf("phase 2: expected MS-CHAPv2 success response, got %x", buf[:n])
		}
	}
	// The Result TLV, and the Crypto-Binding TLV
	// as hostapd's EAP server builds it (eap_peap_build_phase2_tlv).
	tlv := []byte{0x80, tlvResult, 0, 2, 0, tlvResultSuccess}
	wantResp := bytes.Clone(tlv)
	var ipmk []byte
	if srv.binding != "none" {
		isk := (&mschapv2{password: srv.password, ntResp: ntResp}).innerSessionKey()
		imck := peapPRF(srv.tlsKey[:40], "Inner Methods Compound Keys", isk, 60)
		cmk := imck[40:]
		ipmk = imck[:40]
		mac := func(tlv []byte) []byte {
			b := bytes.Clone(tlv)
			clear(b[40:60])
			m := hmac.New(sha1.New, cmk)
			m.Write(append(b, typePEAP))
			return m.Sum(nil)
		}
		nonce := make([]byte, 32)
		rand.Read(nonce)
		cb := append([]byte{0, tlvCryptoBinding, 0, 56, 0, 0, 0, 0}, nonce...)
		switch srv.binding {
		case "mandatory":
			cb[0] = tlvMandatory >> 8
		case "version":
			cb[5] = 1
		case "subtype":
			cb[7] = cryptoBindingSubRsp
		}
		cb = append(cb, make([]byte, 20)...)
		copy(cb[40:], mac(cb))
		if srv.binding == "wrongMAC" {
			cb[59] ^= 1
		}
		tlv = append(tlv, cb...)
		ours := append([]byte{0, tlvCryptoBinding, 0, 56, 0, 0, 0, 1}, nonce...)
		ours = append(ours, make([]byte, 20)...)
		copy(ours[40:], mac(ours))
		wantResp = append(wantResp, ours...)
	}
	tlv = append(tlv, srv.extraTLV...)
	srv.proved = true
	if err := write(packet{code: codeRequest, id: 8, typ: typeTLV, data: tlv}.marshal()); err != nil {
		return err
	}
	if n, err = conn.Read(buf); err != nil {
		return err
	}
	want := packet{code: codeResponse, id: 8, typ: typeTLV, data: wantResp}.marshal()
	if !bytes.Equal(buf[:n], want) {
		return fmt.Errorf("phase 2: Result TLV response %x, want %x", buf[:n], want)
	}
	if ipmk != nil {
		// The compound session key (eap_peap_getKey).
		srv.key = peapPRF(ipmk, "Session Key Generating Function", []byte{0}, 128)[:64]
	}
	srv.accepted = true
	_, err = conn.Read(buf)
	return err
}

func (srv *testServer) runTTLS(conn *tls.Conn, cs tls.ConnectionState) error {
	buf := make([]byte, maxMessage)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	avps := map[uint32][]byte{}
	for b := buf[:n]; len(b) > 0; {
		code, vendor, _, data, rest, err := nextAVP(b)
		if err != nil {
			return err
		}
		avps[vendor<<16|code] = bytes.Clone(data)
		b = rest
	}
	srv.gotInner = string(avps[avpUserName])
	ok := srv.gotInner == srv.identity
	if srv.phase2 == "pap" {
		ok = ok && string(bytes.TrimRight(avps[avpUserPassword], "\x00")) == srv.password && len(avps[avpUserPassword])%16 == 0
		srv.accepted, srv.rejected = ok, !ok
		if srv.extraAVP != nil {
			if err := srv.write(conn, srv.extraAVP); err != nil {
				return err
			}
		}
		_, err := conn.Read(buf)
		return err
	}
	chal, err := cs.ExportKeyingMaterial("ttls challenge", nil, 17)
	if err != nil {
		return err
	}
	r := avps[vendorMicrosoft<<16|avpMSCHAP2Response]
	if len(r) != 50 || r[0] != chal[16] || !bytes.Equal(avps[vendorMicrosoft<<16|avpMSCHAPChallenge], chal[:16]) {
		return fmt.Errorf("bad MS-CHAP2-Response %x", r)
	}
	peerChal, ntResp := r[2:18], r[26:50]
	if !ok || !bytes.Equal(ntResp, ntResponse(chal[:16], peerChal, srv.gotInner, srv.password)) {
		srv.rejected = true
		if _, err := conn.Write(appendAVP(nil, avpMSCHAPError, vendorMicrosoft, append([]byte{chal[16]}, "E=691 R=0"...))); err != nil {
			return err
		}
		_, err := conn.Read(buf)
		return err
	}
	ident := chal[16]
	if srv.wrongIdent {
		ident++
	}
	success := append([]byte{ident}, authenticatorResponse(srv.authPassword(), ntResp, peerChal, chal[:16], srv.gotInner)...)
	srv.proved = true
	if err := srv.write(conn, append(appendAVP(nil, avpMSCHAP2Success, vendorMicrosoft, success), srv.extraAVP...)); err != nil {
		return err
	}
	srv.accepted = true
	_, err = conn.Read(buf)
	return err
}

// write writes b to the peer, in two TLS records with splitRecords.
func (srv *testServer) write(conn *tls.Conn, b []byte) error {
	if srv.splitRecords && len(b) > 1 {
		if _, err := conn.Write(b[:len(b)/2]); err != nil {
			return err
		}
		b = b[len(b)/2:]
	}
	_, err := conn.Write(b)
	return err
}

// authPassword is the password
// from which the server computes its authenticator response.
func (srv *testServer) authPassword() string {
	if srv.wrongAuthResp {
		return srv.password + "!"
	}
	return srv.password
}

var _ net.Conn = (*tunnel)(nil)
