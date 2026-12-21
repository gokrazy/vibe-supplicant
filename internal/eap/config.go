package eap

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

// Config says how we authenticate to the network's RADIUS server:
// what an eduroam institution's configuration says.
type Config struct {
	// Method is "peap" (with EAP-MSCHAPv2 inside), "ttls",
	// or "tls" (EAP-TLS, with a client certificate).
	Method string `json:"method"`

	// Identity is the user name, e.g. "alice@uni.example".
	Identity string `json:"identity"`

	// AnonymousIdentity is the identity sent in the clear,
	// of which eduroam needs only the realm.
	// Empty means "anonymous@" and Identity's realm with PEAP and TTLS,
	// and Identity with EAP-TLS.
	AnonymousIdentity string `json:"anonymous_identity"`

	Password string `json:"password"`

	// Phase2 is the inner authentication of TTLS:
	// "mschapv2" (default) or "pap".
	Phase2 string `json:"phase2"`

	// CAFile is a PEM file with the CAs
	// that may have issued the server's certificate.
	// Empty, or one of the places of the system's CAs (see IsSystemCAs),
	// means the system's CAs (x509.SystemCertPool),
	// for a server whose certificate is from a public CA.
	// Those issue certificates for every web server,
	// so then ServerNamesExact must name the server.
	CAFile string `json:"ca_file"`

	// ServerNames are the names the server's certificate may be for:
	// one of them, or a name below one
	// ("uni.example" accepts "radius.uni.example").
	ServerNames []string `json:"server_names"`

	// ServerNamesExact, if set, are names
	// one of which the server's certificate must be for exactly.
	ServerNamesExact []string `json:"server_names_exact"`

	// ClientCertFile (with the intermediate certificates)
	// and ClientKeyFile are PEM files, for EAP-TLS.
	ClientCertFile string `json:"client_cert_file"`
	ClientKeyFile  string `json:"client_key_file"`
}

// String leaves out the password.
func (c *Config) String() string {
	return fmt.Sprintf("{Method:%s Identity:%q AnonymousIdentity:%q Phase2:%s CAFile:%s ServerNames:%q ServerNamesExact:%q ClientCertFile:%s}",
		c.Method, c.Identity, c.AnonymousIdentity, c.Phase2, c.CAFile, c.ServerNames, c.ServerNamesExact, c.ClientCertFile)
}

type methodInfo struct {
	config string // in Config.Method
	typ    byte
	name   string
	label  string // of the key export with TLS 1.2
	tls13  bool
	tunnel bool // identity and password go inside the TLS tunnel
	// inner returns what the method does in the tunnel after the handshake.
	inner func(*method) func(*tls.Conn, tls.ConnectionState) error
}

var methods = []*methodInfo{
	{config: "peap", typ: typePEAP, name: "PEAP (EAP-MSCHAPv2)", label: "client EAP encryption", tunnel: true, inner: newPEAP},
	{config: "ttls", typ: typeTTLS, name: "EAP-TTLS", label: "ttls keying material", tunnel: true, inner: newTTLS},
	{config: "tls", typ: typeTLS, name: "EAP-TLS", label: "client EAP encryption", tls13: true, inner: newEAPTLS},
}

// systemCAs are where crypto/x509 looks for the system's CAs
// (root_linux.go, which it does not export): files, then directories.
var systemCAs = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/etc/pki/tls/cacert.pem",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/ssl/cert.pem",
	"/etc/ssl/certs",
	"/etc/pki/tls/certs",
}

// IsSystemCAs reports whether path is a place of the system's CAs.
// NetworkManager names one for 802-1x.system-ca-certs
// (its build option system_ca_path: /etc/ssl/certs,
// on NixOS /etc/ssl/certs/ca-certificates.crt),
// and some networks' instructions name the file as the CA certificate.
func IsSystemCAs(path string) bool { return slices.Contains(systemCAs, path) }

func (c *Config) systemCAs() bool { return c.CAFile == "" || IsSystemCAs(c.CAFile) }

func methodOf(config string) *methodInfo {
	i := slices.IndexFunc(methods, func(m *methodInfo) bool { return m.config == config })
	if i < 0 {
		return nil
	}
	return methods[i]
}

// Validate does not read the files.
func (c *Config) Validate() error {
	switch m := methodOf(c.Method); {
	case m == nil:
		return fmt.Errorf("EAP method %q: want \"peap\", \"ttls\" or \"tls\"", c.Method)
	case m.tunnel && (c.Identity == "" || c.Password == ""):
		return fmt.Errorf("EAP method %q needs an identity and a password", c.Method)
	case !m.tunnel && (c.ClientCertFile == "" || c.ClientKeyFile == ""):
		return fmt.Errorf("EAP method %q needs a client certificate and key", c.Method)
	case !m.tunnel && c.Identity == "" && c.AnonymousIdentity == "":
		return fmt.Errorf("EAP method %q needs an identity", c.Method)
	}
	switch c.Phase2 {
	case "", "mschapv2":
	case "pap":
		if c.Method != "ttls" {
			return fmt.Errorf("phase 2 %q only with EAP method \"ttls\"", c.Phase2)
		}
	default:
		return fmt.Errorf("phase 2 %q: want \"mschapv2\" or \"pap\"", c.Phase2)
	}
	switch {
	case c.systemCAs() && len(c.ServerNamesExact) == 0:
		// A name below one of ServerNames would do:
		// any web server's certificate from a public CA, say www.uni.example's.
		return errors.New("EAP with the system's CAs (no ca_file, or theirs) checks the server's certificate against CAs that issue certificates for every web server: name the server exactly (server_names_exact)")
	case len(c.ServerNames) == 0 && len(c.ServerNamesExact) == 0:
		return errors.New("EAP needs the names the server certificate may be for (server_names): without them, any certificate from the CA will do")
	}
	for _, n := range slices.Concat(c.ServerNames, c.ServerNamesExact) {
		if !validHostName(strings.TrimSuffix(n, ".")) {
			return fmt.Errorf("server name %q: not a host name (e.g. \"uni.example\", without wildcards)", n)
		}
	}
	return nil
}

// Settings is a Config with its files read.
type Settings struct {
	method                  *methodInfo
	name                    string // of the method, for messages
	outerIdentity, identity string
	password                string
	pap                     bool
	roots                   *x509.CertPool
	serverNames             []string
	serverNamesExact        []string
	certs                   []tls.Certificate
	floor                   time.Time // see SetFloor
	random                  func([]byte)
}

// Load reads the files of a configuration that Validate accepted.
func (c *Config) Load() (*Settings, error) {
	s := &Settings{
		method:           methodOf(c.Method),
		identity:         c.Identity,
		password:         c.Password,
		pap:              c.Phase2 == "pap",
		serverNames:      c.ServerNames,
		serverNamesExact: c.ServerNamesExact,
		floor:            BuildFloor(),
		random:           func(b []byte) { rand.Read(b) },
	}
	s.name = s.method.name
	switch {
	case s.method.typ == typeTTLS && s.pap:
		s.name += " (PAP)"
	case s.method.typ == typeTTLS:
		s.name += " (MS-CHAPv2)"
	}
	s.outerIdentity = c.AnonymousIdentity
	if s.outerIdentity == "" {
		s.outerIdentity = c.Identity
		if s.method.tunnel {
			// Not the user name in the clear, which wpa_supplicant sends:
			// the server learns it inside the tunnel.
			s.outerIdentity = "anonymous"
			if _, realm, ok := strings.Cut(c.Identity, "@"); ok {
				s.outerIdentity += "@" + realm
			}
		}
	}
	if c.systemCAs() {
		roots, err := x509.SystemCertPool()
		if err != nil {
			return nil, err
		}
		s.roots = roots
	} else {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, err
		}
		s.roots = x509.NewCertPool()
		if !s.roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no PEM certificates", c.CAFile)
		}
	}
	if !s.method.tunnel {
		cert, err := tls.LoadX509KeyPair(c.ClientCertFile, c.ClientKeyFile)
		if err != nil {
			return nil, err
		}
		s.certs = []tls.Certificate{cert}
	}
	return s, nil
}

// Method names the method, e.g. "PEAP (EAP-MSCHAPv2)".
func (s *Settings) Method() string { return s.name }

// OuterIdentity is the identity sent in the clear.
func (s *Settings) OuterIdentity() string { return s.outerIdentity }

// SetFloor sets the time before which the clock cannot be right
// (default: BuildFloor), e.g. to the last time the caller saw it right.
func (s *Settings) SetFloor(t time.Time) { s.floor = t }
