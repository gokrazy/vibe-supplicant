package eap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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
	server     tls.Certificate
	clientCA   *x509.CertPool
	clientCert string // files
	clientKey  string
}

func newTestPKI(t testing.TB, serverName string) *testPKI {
	t.Helper()
	notBefore, notAfter := time.Now().Add(-time.Hour), time.Now().AddDate(1, 0, 0)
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
	p := &testPKI{}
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
	p.clientCert = filepath.Join(dir, "client.pem")
	p.clientKey = filepath.Join(dir, "client.key")
	keyDER, err := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		p.clientCert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: client.Certificate[0]}),
		p.clientKey:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(name, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

// config returns a configuration for alice,
// which the server of this PKI accepts.
func (p *testPKI) config(method string) Config {
	return Config{
		Method:         method,
		Identity:       "alice@uni.example",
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

// testServer is the RADIUS server's side of EAP-TLS,
// as far as the tests need it: with crypto/tls as the TLS server,
// over the same tunnel and framing as the peer.
type testServer struct {
	// config
	method   byte
	pki      *testPKI
	tls13    bool // allow TLS 1.3
	nakFirst byte // propose this method first (0: none)

	// state of a conversation
	id       byte
	framing  framing
	tunnel   *tunnel
	key      []byte // the MSK, from the server's TLS side
	accepted bool   // the server's TLS side accepted the peer
	sentLast bool   // the server's TLS side has nothing more to say
	gotOuter string
}

func newTestServer(t testing.TB, pki *testPKI, method byte) *testServer {
	srv := &testServer{method: method, pki: pki}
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
		return srv.final(codeSuccess), nil
	}
	f, err := srv.tunnel.step(msg)
	if err != nil {
		return nil, err
	}
	if f.ended {
		return nil, f.err
	}
	if len(f.out) == 0 && srv.accepted {
		return srv.final(codeSuccess), nil
	}
	srv.sentLast = srv.accepted
	return srv.request(srv.method, srv.framing.send(f.out)), nil
}

// start starts a new conversation's method.
func (srv *testServer) start() []byte {
	srv.close()
	srv.framing = framing{}
	srv.tunnel = newTunnel()
	srv.accepted, srv.sentLast = false, false
	cfg := &tls.Config{
		Certificates: []tls.Certificate{srv.pki.server},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	}
	if srv.tls13 {
		cfg.MaxVersion = tls.VersionTLS13
	}
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	cfg.ClientCAs = srv.pki.clientCA
	// The server's TLS side starts by reading the ClientHello:
	// its first flush is empty.
	if _, err := srv.tunnel.start(func(c net.Conn) *tls.Conn { return tls.Server(c, cfg) }, srv.runTLS); err != nil {
		panic(err)
	}
	return srv.request(srv.method, []byte{flagStart})
}

// runTLS is the server's TLS side.
func (srv *testServer) runTLS(conn *tls.Conn) error {
	if err := conn.Handshake(); err != nil {
		return err
	}
	cs := conn.ConnectionState()
	key, err := keyMaterial(cs, "client EAP encryption", srv.method)
	if err != nil {
		return err
	}
	srv.key = key
	if cs.Version >= tls.VersionTLS13 {
		if _, err := conn.Write([]byte{0}); err != nil {
			return err
		}
	}
	srv.accepted = true
	_, err = conn.Read(make([]byte, 16))
	return err
}

var _ net.Conn = (*tunnel)(nil)
