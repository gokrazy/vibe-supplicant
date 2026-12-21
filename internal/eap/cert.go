package eap

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

// verifier checks the RADIUS server's certificate.
// Without the check, anyone with an AP of the network's name
// gets the MS-CHAPv2 exchange, or with PAP the password itself.
type verifier struct {
	// config
	roots       *x509.CertPool
	serverNames []string
	exactNames  []string
	floor       time.Time

	// result: the time of the check, the time the certificates were valid at,
	// and if the two differ, the certificates to check again
	now, at time.Time
	recheck *Recheck
}

func (s *Settings) verifier() *verifier {
	return &verifier{roots: s.roots, serverNames: s.serverNames, exactNames: s.serverNamesExact, floor: s.floor}
}

func (v *verifier) verify(cs tls.ConnectionState) error {
	now := time.Now()
	at := now
	if len(cs.PeerCertificates) > 0 {
		at = validityTime(now, cs.PeerCertificates[0], v.floor)
	}
	err := verifyServer(cs.PeerCertificates, v.roots, v.serverNames, v.exactNames, at)
	if inv, ok := errors.AsType[x509.CertificateInvalidError](err); ok && inv.Reason == x509.Expired && !at.Equal(now) {
		// crypto/x509 names the time, but not that it is not the clock's:
		// a floor that is wrong (a clock that once ran ahead) refuses every certificate.
		return fmt.Errorf("%w (checked as of that time, not the clock's %s: the clock cannot be before %s, %s)",
			err, now.Format(time.RFC3339), v.floor.UTC().Format(time.RFC3339), floorOrigin(v.floor))
	}
	if err != nil {
		return err
	}
	v.now, v.at, v.recheck = now, at, nil
	if !at.Equal(now) {
		v.recheck = &Recheck{Certs: cs.PeerCertificates, Roots: v.roots, Floor: v.floor}
	}
	return nil
}

func (v *verifier) verifiedMessage(cs tls.ConnectionState) string {
	msg := fmt.Sprintf("%s, server certificate %q verified", versionName(cs.Version), cs.PeerCertificates[0].Subject)
	if v.recheck != nil {
		msg += fmt.Sprintf(" (valid as of %s: the clock says %s, which cannot be right; checking again once it is past %s)",
			v.at.UTC().Format(time.RFC3339), v.now.Format(time.RFC3339), v.floor.UTC().Format(time.RFC3339))
	}
	return msg
}

// verifyServer checks the server's certificate chain (its own first).
// roots is the CA the network's operator names,
// or the system's CAs, and then exactNames is set (see Config.Validate).
// serverNames is wpa_supplicant's domain_suffix_match,
// exactNames its domain_match.
func verifyServer(certs []*x509.Certificate, roots *x509.CertPool, serverNames, exactNames []string, at time.Time) error {
	if len(certs) == 0 {
		return errors.New("the server sent no certificate")
	}
	chains, err := certs[0].Verify(verifyOptions(certs, roots, at))
	if err != nil {
		return fmt.Errorf("server certificate %q: %w", certs[0].Subject, err)
	}
	// crypto/x509 holds the DNS names to the name constraints of the CAs,
	// but not the common name, which we take in their place:
	// a CA that may issue only for its own names could put ours there.
	// So we hold it to them, as OpenSSL does (NAME_CONSTRAINTS_check_CN),
	// unless it is no host name: then it is no name of the server's at all.
	if cn := certs[0].Subject.CommonName; len(certs[0].DNSNames) == 0 && validHostName(strings.TrimPrefix(cn, "*.")) && !permits(chains, cn) {
		return fmt.Errorf("server certificate %q has no DNS name, and the name constraints of its CA do not permit its common name", certs[0].Subject)
	}
	names := certNames(certs[0])
	matches := func(wants []string, exact bool) bool {
		for _, n := range names {
			for _, want := range wants {
				if matchesServerName(n, want, exact) {
					return true
				}
			}
		}
		return false
	}
	if len(serverNames) > 0 && !matches(serverNames, false) {
		return fmt.Errorf("server certificate is for %q, not for %q or a name below", names, serverNames)
	}
	if len(exactNames) > 0 && !matches(exactNames, true) {
		return fmt.Errorf("server certificate is for %q, not for %q", names, exactNames)
	}
	return nil
}

func verifyOptions(certs []*x509.Certificate, roots *x509.CertPool, at time.Time) x509.VerifyOptions {
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	return x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CurrentTime:   at,
	}
}

// permits reports whether one of the chains to a root
// has no CA, the root included, that may not issue for name.
func permits(chains [][]*x509.Certificate, name string) bool {
	for _, chain := range chains {
		ok := true
		for _, ca := range chain[1:] {
			ok = ok && !rulesOut(ca, name)
		}
		if ok {
			return true
		}
	}
	return false
}

// rulesOut reports whether ca's DNS name constraints keep it from issuing
// for name: outside its permitted subtrees, if it has any, or in an excluded one.
// The rules are those of crypto/x509 for DNS names (its dnsConstraints),
// which it does not export.
func rulesOut(ca *x509.Certificate, name string) bool {
	permitted := len(ca.PermittedDNSDomains) == 0
	for _, base := range ca.PermittedDNSDomains {
		permitted = permitted || inSubtree(name, base)
	}
	for _, base := range ca.ExcludedDNSDomains {
		// A wildcard is also out with a name it stands for.
		_, parent, _ := strings.Cut(base, ".")
		if rest, wild := strings.CutPrefix(name, "*."); inSubtree(name, base) || wild && strings.EqualFold(rest, parent) {
			return true
		}
	}
	return !permitted
}

// inSubtree reports whether name is base or a name below it:
// only below, if base starts with a dot, and anything, if base is empty.
func inSubtree(name, base string) bool {
	name, base = strings.ToLower(name), strings.ToLower(base)
	return base == "" || name == base || strings.HasSuffix(name, "."+strings.TrimPrefix(base, "."))
}

// Like wpa_supplicant: the common name only without DNS names.
func certNames(c *x509.Certificate) []string {
	if len(c.DNSNames) > 0 {
		return c.DNSNames
	}
	if c.Subject.CommonName != "" {
		return []string{c.Subject.CommonName}
	}
	return nil
}

// matchesServerName reports whether name is want
// or, unless exact, a name below it, ignoring case.
// Both must be host names: a user's certificate from the same CA
// for "alice@radius.uni.example" matches nothing.
// A "*" as the leftmost label stands for itself, like in wpa_supplicant:
// "*.uni.example" matches the suffix "uni.example", but no name exactly.
func matchesServerName(name, want string, exact bool) bool {
	// Before the case is folded: ToLower maps the Kelvin sign to "k".
	want = strings.TrimSuffix(want, ".")
	if !validHostName(strings.TrimPrefix(name, "*.")) || !validHostName(want) {
		return false
	}
	name, want = strings.ToLower(name), strings.ToLower(want)
	return name == want || !exact && strings.HasSuffix(name, "."+want)
}

// Underscores count, as for crypto/x509.
func validHostName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for _, c := range []byte(label) {
			switch {
			case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '-', c == '_':
			default:
				return false
			}
		}
	}
	return true
}

// clockFloor is before this code was written: the clock cannot say less.
// A Raspberry Pi starts in 1970 and sets its clock over the network,
// which with WiFi it reaches only once connected.
var clockFloor = time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)

// BuildFloor returns a time before which the clock cannot be right:
// the time of the commit the binary was built from, if it knows it.
var BuildFloor = sync.OnceValue(func() time.Time {
	floor := clockFloor
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return floor
	}
	for _, s := range bi.Settings {
		if s.Key != "vcs.time" {
			continue
		}
		if t, err := time.Parse(time.RFC3339, s.Value); err == nil && t.After(floor) {
			floor = t
		}
	}
	return floor
})

// floorOrigin says for messages where a floor comes from:
// a later one than the build's is the caller's (see Settings.SetFloor).
func floorOrigin(floor time.Time) string {
	if floor.After(BuildFloor()) {
		return "the last time this device knew, which it keeps across restarts"
	}
	return "when this program was built"
}

const newCertWindow = 30 * 24 * time.Hour

// validityTime returns the time at which to check the certificates:
// now, unless the clock is wrong. Then it is floor,
// or the start of leaf's validity if that is less than newCertWindow later
// (a certificate issued shortly after the binary was built).
// Otherwise a Pi that booted in 1970 never gets to set its clock.
func validityTime(now time.Time, leaf *x509.Certificate, floor time.Time) time.Time {
	if !now.Before(floor) {
		return now
	}
	if leaf.NotBefore.After(floor) && leaf.NotBefore.Before(floor.Add(newCertWindow)) {
		return leaf.NotBefore
	}
	return floor
}

// Recheck is a server certificate chain that was accepted
// as valid at a time other than now, because the clock was wrong.
// Once the clock is right, the chain must be valid then, too.
type Recheck struct {
	// config
	Certs []*x509.Certificate // the server's first
	Roots *x509.CertPool
	Floor time.Time // before it, the clock is wrong

	// state
	done bool  // checked with the clock right…
	err  error // …with this result
}

// Check reports, once the clock is right, whether the chain is valid now.
// The first result with the clock right is kept.
func (r *Recheck) Check(now time.Time) (done bool, err error) {
	if r.done {
		return true, r.err
	}
	if now.Before(r.Floor) {
		return false, nil
	}
	r.done = true
	if _, err := r.Certs[0].Verify(verifyOptions(r.Certs, r.Roots, now)); err != nil {
		r.err = fmt.Errorf("server certificate %q: %w", r.Certs[0].Subject, err)
	}
	return true, r.err
}

// Subject names the server's certificate.
func (r *Recheck) Subject() string { return r.Certs[0].Subject.String() }

// Done reports whether Check has checked the chain with the clock right.
func (r *Recheck) Done() bool { return r.done }

// Err is the result of that check.
func (r *Recheck) Err() error { return r.err }
