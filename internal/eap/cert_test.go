package eap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"testing/synctest"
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
	// CAs that the root lets issue only for some names,
	// and the first one's certificate again without that limit.
	permittedTmpl, excludedTmpl := ca("limited CA", 4), ca("other limited CA", 5)
	permittedTmpl.PermittedDNSDomainsCritical, permittedTmpl.PermittedDNSDomains = true, []string{"dept.uni.example"}
	excludedTmpl.ExcludedDNSDomains = []string{"radius.uni.example"}
	permitted, permittedKey := testCert(t, permittedTmpl, root, rootKey)
	excluded, excludedKey := testCert(t, excludedTmpl, root, rootKey)
	freeDER, err := x509.CreateCertificate(rand.Reader, ca("limited CA", 6), root, &permittedKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	free, err := x509.ParseCertificate(freeDER)
	if err != nil {
		t.Fatal(err)
	}
	// Another root, limited itself, and a CA below it that is not.
	limitedRootTmpl := ca("limited root CA", 7)
	limitedRootTmpl.PermittedDNSDomains = []string{"dept.uni.example"}
	limitedRoot, limitedRootKey := testCert(t, limitedRootTmpl, nil, nil)
	below, belowKey := testCert(t, ca("CA below the limited root", 8), limitedRoot, limitedRootKey)
	noDNSName := func(c *x509.Certificate) { c.DNSNames = nil }
	onlyCN := func(cn string) func(*x509.Certificate) {
		return func(c *x509.Certificate) { c.DNSNames, c.Subject.CommonName = nil, cn }
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	roots.AddCert(limitedRoot)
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
		exact   []string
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

		{name: "Exact", certs: fromRoot(nil), exact: []string{"radius.uni.example"}},
		{
			name: "NotExact",
			certs: fromRoot(func(c *x509.Certificate) {
				c.DNSNames = []string{"x.radius.uni.example"}
			}),
			exact:   []string{"radius.uni.example"},
			wantErr: `not for ["radius.uni.example"]`,
		},
		{
			name: "OtherName",
			certs: fromRoot(func(c *x509.Certificate) {
				c.DNSNames, c.Subject.CommonName = []string{"radius.other.example"}, "radius.other.example"
			}),
			wantErr: "not for",
		},
		// With a DNS name, the common name does not count,
		// as with wpa_supplicant.
		{
			name: "CNWithDNSName",
			certs: fromRoot(func(c *x509.Certificate) {
				c.DNSNames = []string{"radius.other.example"}
			}),
			wantErr: "not for",
		},
		// Without one, it does, also with other subjectAltNames…
		{
			name: "CNWithEmail",
			certs: fromRoot(func(c *x509.Certificate) {
				c.DNSNames, c.EmailAddresses = nil, []string{"radius@uni.example"}
			}),
		},
		// …but only if it is a host name:
		// a user's certificate from the same CA, without extended key usage,
		// is not the server's.
		{
			name: "EmailCN",
			certs: fromRoot(func(c *x509.Certificate) {
				c.DNSNames, c.ExtKeyUsage, c.Subject.CommonName = nil, nil, "alice@radius.uni.example"
			}),
			wantErr: "not for",
		},
		// A wildcard certificate:
		// below the suffix, but not exactly any name (as wpa_supplicant).
		{
			name: "Wildcard",
			certs: fromRoot(func(c *x509.Certificate) {
				c.DNSNames, c.Subject.CommonName = []string{"*.uni.example"}, "*.uni.example"
			}),
		},
		{
			name: "WildcardExact",
			certs: fromRoot(func(c *x509.Certificate) {
				c.DNSNames, c.Subject.CommonName = []string{"*.uni.example"}, "*.uni.example"
			}),
			exact:   []string{"radius.uni.example"},
			wantErr: "not for",
		},
		// crypto/x509 holds DNS names to the name constraints of the CAs…
		{
			name:    "ConstrainedDNSName",
			certs:   []*x509.Certificate{leaf(permitted, permittedKey, nil), permitted},
			wantErr: "not permitted",
		},
		{
			name: "ConstrainedDNSNameOK",
			certs: []*x509.Certificate{leaf(permitted, permittedKey, func(c *x509.Certificate) {
				c.DNSNames = []string{"radius.dept.uni.example"}
			}), permitted},
		},
		// …but not the common name, which we hold to them ourselves,
		{
			name:    "ConstrainedCN",
			certs:   []*x509.Certificate{leaf(permitted, permittedKey, noDNSName), permitted},
			wantErr: "name constraints",
		},
		{
			name:  "ConstrainedCNOK",
			certs: []*x509.Certificate{leaf(permitted, permittedKey, onlyCN("radius.dept.uni.example")), permitted},
		},
		{
			name:    "ExcludedCN",
			certs:   []*x509.Certificate{leaf(excluded, excludedKey, noDNSName), excluded},
			wantErr: "name constraints",
		},
		{
			name:  "ExcludedCNOK",
			certs: []*x509.Certificate{leaf(excluded, excludedKey, onlyCN("other.uni.example")), excluded},
		},
		// to those of every CA up to the root, not only of the one that issued it,
		{
			name:    "ConstrainedRootCN",
			certs:   []*x509.Certificate{leaf(below, belowKey, noDNSName), below},
			wantErr: "name constraints",
		},
		{
			name:  "ConstrainedRootCNOK",
			certs: []*x509.Certificate{leaf(below, belowKey, onlyCN("radius.dept.uni.example")), below},
		},
		// unless the CA is also one without constraints.
		{
			name:  "ConstrainedAndFreeCN",
			certs: []*x509.Certificate{leaf(permitted, permittedKey, noDNSName), permitted, free},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := verifyServer(tt.certs, roots, []string{"uni.example"}, tt.exact, now)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("verifyServer: %v, want no error", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Errorf("verifyServer: %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

// TestCommonNameConstraints checks that a common name fares
// with name constraints as crypto/x509 lets the same name fare as a DNS name.
func TestCommonNameConstraints(t *testing.T) {
	now := time.Now()
	for _, tt := range []struct {
		name                string
		permitted, excluded []string
		want                bool
	}{
		{"radius.dept.uni.example", []string{"dept.uni.example"}, nil, true},
		{"dept.uni.example", []string{"dept.uni.example"}, nil, true},
		{"radius.uni.example", []string{"dept.uni.example"}, nil, false},
		{"xdept.uni.example", []string{"dept.uni.example"}, nil, false},
		{"Radius.DEPT.uni.example", []string{"dept.UNI.example"}, nil, true},
		{"radius.uni.example", []string{"other.example", "uni.example"}, nil, true},
		// With a leading dot, only the names below.
		{"radius.dept.uni.example", []string{".dept.uni.example"}, nil, true},
		{"dept.uni.example", []string{".dept.uni.example"}, nil, false},
		// The empty constraint is every name.
		{"radius.uni.example", []string{""}, nil, true},
		{"radius.uni.example", nil, []string{""}, false},
		{"radius.uni.example", nil, []string{"radius.uni.example"}, false},
		{"a.radius.uni.example", nil, []string{"radius.uni.example"}, false},
		{"other.uni.example", nil, []string{"radius.uni.example"}, true},
		{"dept.uni.example", nil, []string{".dept.uni.example"}, true},
		{"radius.uni.example", []string{"uni.example"}, []string{"radius.uni.example"}, false},
		{"radius", []string{"uni.example"}, nil, false},
		// A common name that is no host name is not held to the constraints
		// (but neither does it match a name that the network asks for).
		{"RADIUS server of the department", []string{"dept.uni.example"}, nil, true},
		{"alice@uni.example", nil, []string{"uni.example"}, true},
		// A wildcard is excluded with a name it stands for.
		{"*.uni.example", []string{"uni.example"}, nil, true},
		{"*.uni.example", []string{"radius.uni.example"}, nil, false},
		{"*.uni.example", nil, []string{"radius.uni.example"}, false},
		{"*.uni.example", nil, []string{"a.radius.uni.example"}, true},
		{"*.uni.example", nil, []string{".uni.example"}, false},
		{"*.uni.example", nil, []string{"example"}, false},
		{"*.uni.example", nil, []string{"other.example"}, true},
	} {
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "limited CA"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
			PermittedDNSDomains:   tt.permitted,
			ExcludedDNSDomains:    tt.excluded,
		}
		ca, caKey := testCert(t, caTmpl, nil, nil)
		roots := x509.NewCertPool()
		roots.AddCert(ca)
		for _, dnsNames := range [][]string{{tt.name}, nil} {
			if dnsNames != nil && !validHostName(strings.TrimPrefix(tt.name, "*.")) {
				continue // nothing to compare with: crypto/x509 refuses it as a DNS name
			}
			c, _ := testCert(t, &x509.Certificate{
				SerialNumber: big.NewInt(2),
				Subject:      pkix.Name{CommonName: tt.name},
				DNSNames:     dnsNames,
				NotBefore:    caTmpl.NotBefore,
				NotAfter:     caTmpl.NotAfter,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}, ca, caKey)
			if err := verifyServer([]*x509.Certificate{c}, roots, nil, nil, now); (err == nil) != tt.want {
				t.Errorf("%q with DNS names %q, below a CA that permits %q and excludes %q: %v; want accepted: %v", tt.name, dnsNames, tt.permitted, tt.excluded, err, tt.want)
			}
		}
	}
}

func TestMatchesServerName(t *testing.T) {
	for _, tt := range []struct {
		name, want string
		ok, exact  bool // matches as a suffix, exactly
	}{
		{"radius.uni.example", "radius.uni.example", true, true},
		{"radius.uni.example", "uni.example", true, false},
		{"RADIUS.Uni.Example", "uni.example.", true, false},
		{"RADIUS.Uni.Example", "radius.uni.example.", true, true},
		{"eviluni.example", "uni.example", false, false},
		{"uni.example", "radius.uni.example", false, false},
		{"radius.uni.example", "", false, false},
		{"rad_1.uni.example", "uni.example", true, false},
		// Not host names.
		{"a b@..uni.example", "uni.example", false, false},
		{"alice@radius.uni.example", "uni.example", false, false},
		{"x..uni.example", "uni.example", false, false},
		// The Kelvin sign, which ToLower turns into "k".
		{"radius.\u212ait.example", "kit.example", false, false},
		{"radius.\u212ait.example", "radius.kit.example", false, false},
		{"*.\u212ait.example", "kit.example", false, false},
		// A wildcard as the whole leftmost label of a certificate name
		// stands only for itself.
		// It matches the configured suffix below it, but no name exactly,
		// not even the one it would cover.
		{"*.uni.example", "uni.example", true, false},
		{"*.UNI.example", "example", true, false},
		{"*.uni.example", "other.example", false, false},
		{"*.uni.example", "radius.uni.example", false, false},
		{"*.uni.example", "*.uni.example", false, false}, // not a configured name (Validate)
		{"*", "uni.example", false, false},
		{"*.", "uni.example", false, false},
		{"r*.uni.example", "uni.example", false, false},
		{"radius.*.uni.example", "uni.example", false, false},
		{"*.*.uni.example", "uni.example", false, false},
		{"**.uni.example", "uni.example", false, false},
		{"radius.uni.example", ".uni.example", false, false},
		{"radius.uni.example\x00", "uni.example", false, false},
		{strings.Repeat("a", 64) + ".uni.example", "uni.example", false, false},
	} {
		if got := matchesServerName(tt.name, tt.want, false); got != tt.ok {
			t.Errorf("matchesServerName(%q, %q, false) = %v, want %v", tt.name, tt.want, got, tt.ok)
		}
		if got := matchesServerName(tt.name, tt.want, true); got != tt.exact {
			t.Errorf("matchesServerName(%q, %q, true) = %v, want %v", tt.name, tt.want, got, tt.exact)
		}
	}
}

func TestValidityTime(t *testing.T) {
	issued := clockFloor.AddDate(0, 0, 12)
	for _, tt := range []struct {
		name      string
		now       time.Time
		notBefore time.Time
		want      time.Time
	}{
		{"ClockRight", issued.Add(time.Hour), issued, issued.Add(time.Hour)},
		{"ClockWrongNewCert", time.Unix(4, 0), issued, issued},
		{"ClockWrongOldCert", time.Unix(4, 0), clockFloor.AddDate(-1, 0, 0), clockFloor},
		// Issued long after the floor: as of the floor, when it was not valid yet.
		// As of its start, it would pass however long it has been expired.
		{"ClockWrongFarCert", time.Unix(4, 0), clockFloor.Add(newCertWindow + time.Hour), clockFloor},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := validityTime(tt.now, &x509.Certificate{NotBefore: tt.notBefore}, clockFloor); !got.Equal(tt.want) {
				t.Errorf("validityTime = %v, want %v", got, tt.want)
			}
		})
	}
}

// With the clock in the past (synctest's 2000, like a Pi that just booted in 1970),
// the server's certificate is accepted, to be checked again,
// and a rogue one still is not.
func TestWrongClock(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	rogue := newTestPKI(t, "radius.uni.example")
	synctest.Test(t, func(t *testing.T) {
		if !time.Now().Before(clockFloor) {
			t.Fatalf("the bubble's clock says %v, want a time before %v", time.Now(), clockFloor)
		}
		srv := newTestServer(t, pki, typePEAP)
		peer := newTestPeer(t, pki.config("peap"))
		if res, err := srv.converse(peer); err != nil || res != Succeeded {
			t.Errorf("with the right server: %v, %v; want success", res, err)
		}
		r := peer.ServerRecheck()
		if r == nil {
			t.Fatal("no recheck for a certificate checked with the clock wrong")
		}
		if done, err := r.Check(time.Now()); done || err != nil || r.Done() {
			t.Errorf("Check with the clock wrong = %v, %v; want not done", done, err)
		}
		if done, err := r.Check(clockFloor.Add(time.Hour)); !done || err != nil || !r.Done() || r.Err() != nil {
			t.Errorf("Check with the clock right = %v, %v; want done, without an error", done, err)
		}

		srv = newTestServer(t, rogue, typePEAP)
		peer = newTestPeer(t, pki.config("peap"))
		// Not for a reason that has to do with the time.
		if _, err := srv.converse(peer); err == nil || strings.Contains(err.Error(), "the clock") {
			t.Errorf("with a rogue server: %v; want an error, and not about the clock", err)
		}
	})
}

// While the clock is wrong, a server certificate that expired after the floor
// is accepted only if its validity started shortly after the floor,
// and then only until the clock is right.
func TestWrongClockExpired(t *testing.T) {
	verify := func(t *testing.T, p *testPKI, floor time.Time) (*verifier, error) {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(p.caPEM)
		leaf, err := x509.ParseCertificate(p.server.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		v := &verifier{roots: roots, serverNames: []string{"uni.example"}, floor: floor}
		return v, v.verify(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}})
	}
	day := 24 * time.Hour
	// Valid for a day, long after the floor: never while the clock is wrong.
	far := newTestPKIValid(t, "radius.uni.example", clockFloor.Add(newCertWindow+day), clockFloor.Add(newCertWindow+2*day))
	// Valid for a day, shortly after the floor.
	near := newTestPKIValid(t, "radius.uni.example", clockFloor.Add(day), clockFloor.Add(2*day))
	// Valid at the floor, but a client's.
	ca, caKey := testCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "CA"},
		NotBefore:             clockFloor.Add(-day),
		NotAfter:              clockFloor.Add(365 * day),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, nil, nil)
	client, _ := testCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "radius.uni.example"},
		DNSNames:     []string{"radius.uni.example"},
		NotBefore:    ca.NotBefore,
		NotAfter:     ca.NotAfter,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca, caKey)
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(ca)
	synctest.Test(t, func(t *testing.T) {
		// The error says whose time that is: here the build's.
		refused := func(err error, floor time.Time, origin string) bool {
			return err != nil && strings.Contains(err.Error(), "the clock cannot be before "+floor.Format(time.RFC3339)+", "+origin)
		}
		if _, err := verify(t, far, clockFloor); !refused(err, clockFloor, "when this program was built") {
			t.Errorf("certificate valid only long after the floor: %v; want an error that names the floor, from the build", err)
		}
		v, err := verify(t, near, clockFloor)
		if err != nil {
			t.Fatalf("certificate valid shortly after the floor: %v", err)
		}
		r := v.recheck
		if r == nil {
			t.Fatal("no recheck for a certificate checked as of another time")
		}
		if done, err := r.Check(time.Now()); done || err != nil {
			t.Errorf("Check with the clock wrong = %v, %v; want not done", done, err)
		}
		if done, err := r.Check(clockFloor.Add(3 * day)); !done || err == nil {
			t.Errorf("Check with the clock right = %v, %v; want done, with an error", done, err)
		}
		// The first result with the clock right is kept.
		if done, err := r.Check(clockFloor.Add(day + time.Hour)); !done || err == nil || r.Err() == nil {
			t.Errorf("Check again = %v, %v; want the first result", done, err)
		}

		// With a later floor (the time the device last knew),
		// it is refused: it expired before.
		if _, err := verify(t, near, clockFloor.Add(3*day)); !refused(err, clockFloor.Add(3*day), "the last time this device knew") {
			t.Errorf("certificate that expired before the floor: %v; want an error that names the floor, from the time the device last knew", err)
		}

		// Only a refusal for the time, as of the floor, names the floor:
		// not one with the clock right (the floor before it)…
		if _, err := verify(t, near, time.Now().Add(-day)); err == nil || !strings.Contains(err.Error(), "not yet valid") || strings.Contains(err.Error(), "the clock") {
			t.Errorf("certificate not valid yet, with the clock right: %v; want crypto/x509's error, without the floor", err)
		}
		// …and not one for another reason.
		v = &verifier{roots: clientRoots, floor: clockFloor}
		err = v.verify(tls.ConnectionState{PeerCertificates: []*x509.Certificate{client}})
		if err == nil || !strings.Contains(err.Error(), "incompatible key usage") || strings.Contains(err.Error(), "the clock") {
			t.Errorf("a client's certificate, as of the floor: %v; want crypto/x509's error, without the floor", err)
		}
	})
}
