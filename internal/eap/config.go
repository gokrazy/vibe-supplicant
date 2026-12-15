package eap

import (
	"crypto/tls"
	"fmt"
	"slices"
)

// Config says how we authenticate to the network's RADIUS server:
// what an eduroam institution's configuration says.
type Config struct {
	// Method is "tls" (EAP-TLS, with a client certificate).
	Method string `json:"method"`

	// Identity is the user name, e.g. "alice@uni.example".
	Identity string `json:"identity"`

	// AnonymousIdentity is the identity sent in the clear,
	// of which eduroam needs only the realm.
	// Empty means Identity.
	AnonymousIdentity string `json:"anonymous_identity"`

	// ClientCertFile (with the intermediate certificates)
	// and ClientKeyFile are PEM files.
	ClientCertFile string `json:"client_cert_file"`
	ClientKeyFile  string `json:"client_key_file"`
}

type methodInfo struct {
	config string // in Config.Method
	typ    byte
	name   string
	label  string // of the key export with TLS 1.2
	tls13  bool
	// inner returns what the method does in the tunnel after the handshake.
	inner func(*method) func(*tls.Conn, tls.ConnectionState) error
}

var methods = []*methodInfo{
	{config: "tls", typ: typeTLS, name: "EAP-TLS", label: "client EAP encryption", tls13: true, inner: newEAPTLS},
}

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
		return fmt.Errorf("EAP method %q: want \"tls\"", c.Method)
	case c.ClientCertFile == "" || c.ClientKeyFile == "":
		return fmt.Errorf("EAP method %q needs a client certificate and key", c.Method)
	case c.Identity == "" && c.AnonymousIdentity == "":
		return fmt.Errorf("EAP method %q needs an identity", c.Method)
	}
	return nil
}

// Settings is a Config with its files read.
type Settings struct {
	method        *methodInfo
	name          string // of the method, for messages
	outerIdentity string
	certs         []tls.Certificate
}

// Load reads the files of a configuration that Validate accepted.
func (c *Config) Load() (*Settings, error) {
	cert, err := tls.LoadX509KeyPair(c.ClientCertFile, c.ClientKeyFile)
	if err != nil {
		return nil, err
	}
	s := &Settings{
		method:        methodOf(c.Method),
		outerIdentity: c.AnonymousIdentity,
		certs:         []tls.Certificate{cert},
	}
	s.name = s.method.name
	if s.outerIdentity == "" {
		s.outerIdentity = c.Identity
	}
	return s, nil
}

// Method names the method, e.g. "EAP-TLS".
func (s *Settings) Method() string { return s.name }

// OuterIdentity is the identity sent in the clear.
func (s *Settings) OuterIdentity() string { return s.outerIdentity }
