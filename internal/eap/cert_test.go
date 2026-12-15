package eap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

// testCert issues a certificate from tmpl, signed by parent (nil: self-signed).
func testCert(t *testing.T, tmpl, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if parent == nil {
		parent, parentKey = tmpl, k
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &k.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, k
}

func TestVerifyServer(t *testing.T) {
	now := time.Now()
	ca := func(cn string, serial int64) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             now.Add(-3 * time.Hour),
			NotAfter:              now.AddDate(10, 0, 0),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
	}
	root, rootKey := testCert(t, ca("root CA", 1), nil, nil)
	inter, interKey := testCert(t, ca("intermediate CA", 2), root, rootKey)
	other, otherKey := testCert(t, ca("other CA", 1), nil, nil)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	leaf := func(parent *x509.Certificate, parentKey *ecdsa.PrivateKey, mod func(*x509.Certificate)) *x509.Certificate {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(3),
			Subject:      pkix.Name{CommonName: "radius.uni.example"},
			DNSNames:     []string{"radius.uni.example"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.AddDate(1, 0, 0),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		if mod != nil {
			mod(tmpl)
		}
		c, _ := testCert(t, tmpl, parent, parentKey)
		return c
	}
	fromRoot := func(mod func(*x509.Certificate)) []*x509.Certificate {
		return []*x509.Certificate{leaf(root, rootKey, mod)}
	}
	viaInter := leaf(inter, interKey, nil)
	for _, tt := range []struct {
		name    string
		certs   []*x509.Certificate
		wantErr string // "": accepted
	}{
		{name: "OK", certs: fromRoot(nil)},
		{name: "NoCertificate", wantErr: "no certificate"},
		{name: "OtherCA", certs: []*x509.Certificate{leaf(other, otherKey, nil)}, wantErr: "unknown authority"},
		// Go's crypto/x509 takes a certificate without extended key usage
		// as good for anything.
		{name: "NoEKU", certs: fromRoot(func(c *x509.Certificate) { c.ExtKeyUsage = nil })},
		// A client certificate from the same CA,
		// e.g. another user's for EAP-TLS, with a name of the network's.
		{
			name: "ClientAuthOnly",
			certs: fromRoot(func(c *x509.Certificate) {
				c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			}),
			wantErr: "incompatible key usage",
		},
		{
			name: "Expired",
			certs: fromRoot(func(c *x509.Certificate) {
				c.NotBefore, c.NotAfter = now.Add(-2*time.Hour), now.Add(-time.Hour)
			}),
			wantErr: "expired",
		},
		// The root CA as configured, the intermediate from the server.
		{name: "Intermediate", certs: []*x509.Certificate{viaInter, inter}},
		{name: "IntermediateMissing", certs: []*x509.Certificate{viaInter}, wantErr: "unknown authority"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := verifyServer(tt.certs, roots, now)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("verifyServer: %v, want no error", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Errorf("verifyServer: %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}
