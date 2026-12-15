package eap

import (
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// verifyServer checks the server's certificate chain (its own first).
// Without the check, anyone with an AP of the network's name
// gets the MS-CHAPv2 exchange, or with PAP the password itself.
// roots is the CA the network's operator names, never the system's:
// any web server's certificate would do.
func verifyServer(certs []*x509.Certificate, roots *x509.CertPool, at time.Time) error {
	if len(certs) == 0 {
		return errors.New("the server sent no certificate")
	}
	if _, err := certs[0].Verify(verifyOptions(certs, roots, at)); err != nil {
		return fmt.Errorf("server certificate %q: %w", certs[0].Subject, err)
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
