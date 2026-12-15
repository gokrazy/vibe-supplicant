package eap

import (
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"
)

// verifyServer checks the server's certificate chain (its own first).
// Without the check, anyone with an AP of the network's name
// gets the MS-CHAPv2 exchange, or with PAP the password itself.
// roots is the CA the network's operator names, never the system's:
// any web server's certificate would do.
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
