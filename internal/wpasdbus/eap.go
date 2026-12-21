package wpasdbus

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/prop"
	"github.com/gokrazy/vibe-supplicant/internal/eap"
)

// eapFromOptions translates the options of a WPA2/WPA3-Enterprise network.
// What we would do differently than the profile says is refused:
// ignoring it would accept servers that wpa_supplicant refuses.
func (i *iface) eapFromOptions(o options) (*eap.Config, error) {
	c := &eap.Config{
		Method:            strings.ToLower(o.get("eap")),
		Identity:          o.get("identity"),
		AnonymousIdentity: o.get("anonymous_identity"),
		Password:          o.get("password"),
	}
	if strings.Contains(c.Method, " ") {
		return nil, fmt.Errorf("eap %q: want one method", o.get("eap"))
	}
	switch phase2 := strings.ToLower(o.get("phase2")); {
	case phase2 == "":
	case strings.Contains(phase2, "autheap="):
		return nil, fmt.Errorf("phase2 %q: an EAP method inside TTLS is not supported (use MSCHAPv2 or PAP, not EAP-MSCHAPv2)", o.get("phase2"))
	case strings.Contains(phase2, "mschapv2"):
		c.Phase2 = "mschapv2"
	case strings.Contains(phase2, "auth=pap"):
		c.Phase2 = "pap"
	default:
		return nil, fmt.Errorf("phase2 %q is not supported (MSCHAPV2 or PAP)", o.get("phase2"))
	}
	if c.Method == "peap" {
		if c.Phase2 == "pap" {
			return nil, fmt.Errorf("phase2 %q is not supported with PEAP (MSCHAPV2)", o.get("phase2"))
		}
		// Our settings have no name for what is inside PEAP: EAP-MSCHAPv2.
		c.Phase2 = ""
	}
	// NetworkManager sends phase1 only for what the profile sets
	// (802-1x.phase1-peapver, -peaplabel, -auth-flags).
	// We accept what we do anyway,
	// and the permission to use TLS 1.0 and 1.1, which we do not use.
	// PEAP and TTLS never offer TLS 1.3; EAP-TLS does, and cannot be told not to.
	for _, opt := range strings.Fields(o.get("phase1")) {
		switch opt {
		case "peapver=0", "peaplabel=0",
			"tls_disable_tlsv1_0=1", "tls_disable_tlsv1_1=1", "tls_disable_tlsv1_2=0", "tls_disable_tlsv1_3=0",
			"tls_disable_tlsv1_0=0", "tls_disable_tlsv1_1=0":
			continue
		case "tls_disable_tlsv1_3=1":
			if c.Method != "tls" {
				continue
			}
		}
		return nil, fmt.Errorf("phase1 %q: %q is not supported", o.get("phase1"), opt)
	}
	var err error
	switch {
	case o.get("ca_cert") != "":
		if c.CAFile, err = i.file(o.get("ca_cert")); err != nil {
			return nil, err
		}
	case eap.IsSystemCAs(o.get("ca_path")):
		// 802-1x.system-ca-certs, where NetworkManager's system_ca_path is a directory.
		c.CAFile = o.get("ca_path")
	case o.get("ca_path") != "":
		return nil, fmt.Errorf("a CA directory (ca_path %q) is not supported: set the network's CA certificate, or use the system's CAs (802-1x.system-ca-certs)", o.get("ca_path"))
	default:
		// wpa_supplicant would accept any server.
		return nil, errors.New("the network names no CA certificate, without which any AP with its name gets the credentials: set the network's CA certificate, or use the system's CAs (802-1x.system-ca-certs)")
	}
	if err := serverNames(c, o); err != nil {
		return nil, err
	}
	if c.ClientCertFile, err = i.file(o.get("client_cert")); err != nil {
		return nil, err
	}
	if v := o.get("openssl_ciphers"); v != "" {
		// The profile's choice of TLS ciphers, which we would not keep to.
		return nil, fmt.Errorf("openssl_ciphers %q is not supported", v)
	}
	if o.get("private_key_passwd") != "" {
		return nil, errors.New("encrypted private keys are not supported")
	}
	if c.ClientKeyFile, err = i.file(o.get("private_key")); err != nil {
		return nil, err
	}
	return c, nil
}

// serverNames sets the names the server's certificate may be for.
//
// wpa_supplicant checks each of these options that is set (tls_verify_cb):
// one name of domain_suffix_match as a suffix,
// one of domain_match and one of altsubject_match exactly.
// An exact name must not become a suffix:
// a profile for radius.example.org must not accept x.radius.example.org.
//
// One difference remains.
// The DNS: names of altsubject_match become exact server names,
// for which a certificate without DNS names counts with its common name.
// wpa_supplicant looks only at the certificate's alternative names there
// (tls_match_altsubject_component), and refuses such a certificate.
func serverNames(c *eap.Config, o options) error {
	names := func(k string) []string {
		var out []string
		for n := range strings.SplitSeq(o.get(k), ";") {
			if n = strings.TrimSpace(n); n != "" {
				out = append(out, n)
			}
		}
		return out
	}
	c.ServerNames = names("domain_suffix_match")
	c.ServerNamesExact = names("domain_match")
	var alt []string
	others := false // names of altsubject_match that are not DNS names
	for _, a := range names("altsubject_match") {
		if n, ok := strings.CutPrefix(a, "DNS:"); ok {
			alt = append(alt, n)
		} else {
			others = true
		}
	}
	switch {
	case others && len(alt) == 0:
		// Only EMAIL: or URI: names: without them, any name would do.
		// (Next to DNS: names, leaving them out accepts fewer servers.)
		return fmt.Errorf("altsubject_match %q without a DNS: name is not supported: set the server's domain (domain-suffix-match) in the network's 802.1X settings", o.get("altsubject_match"))
	case len(alt) > 0 && len(c.ServerNamesExact) > 0:
		// Both must match: the names that are in both.
		both := slices.DeleteFunc(alt, func(n string) bool {
			return !slices.ContainsFunc(c.ServerNamesExact, func(m string) bool { return strings.EqualFold(m, n) })
		})
		if len(both) == 0 {
			return fmt.Errorf("domain_match %q and altsubject_match %q have no name in common, which is not supported", o.get("domain_match"), o.get("altsubject_match"))
		}
		c.ServerNamesExact = both
	case len(alt) > 0:
		c.ServerNamesExact = alt
	}
	if o.get("subject_match") != "" {
		// A substring of the subject's distinguished name, in OpenSSL's format.
		return errors.New("subject_match is not supported: set the server's domain (domain-suffix-match or domain-match) in the network's 802.1X settings instead")
	}
	return nil
}

// NetworkManager hands over certificates that are not files as blobs.

func (i *iface) addBlob(name string, data []byte) *dbus.Error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.ctx.Err() != nil {
		// close has removed the files of the blobs: this one would stay.
		return dbusErr(errUnknownIface, "the interface was removed")
	}
	if _, ok := i.blobs[name]; ok {
		return dbusErr(errBlobExists, "blob %q exists", name)
	}
	i.blobs[name] = data
	return nil
}

func (i *iface) removeBlob(name string) *dbus.Error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if _, ok := i.blobs[name]; !ok {
		return dbusErr(errBlobUnknown, "no blob %q", name)
	}
	delete(i.blobs, name)
	i.removeBlobFile(name)
	return nil
}

// ifaceProps are the properties of an interface, with Blobs.
// NetworkManager reads Blobs before it associates,
// removes the blobs listed, and adds its own:
// one that is not listed is in the way of the one it adds (BlobExists).
//
// Not a property like the others:
// godbus stores a map by adding its keys to the map it has,
// so the blobs removed would stay.
type ifaceProps struct {
	*prop.Properties
	i *iface
}

func (p ifaceProps) blobs() dbus.Variant {
	p.i.mu.Lock()
	defer p.i.mu.Unlock()
	return dbus.MakeVariant(maps.Clone(p.i.blobs))
}

func (p ifaceProps) Get(iface, name string) (dbus.Variant, *dbus.Error) {
	if iface == ifaceIface && name == "Blobs" {
		return p.blobs(), nil
	}
	return p.Properties.Get(iface, name)
}

func (p ifaceProps) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	all, err := p.Properties.GetAll(iface)
	if err == nil && iface == ifaceIface {
		all["Blobs"] = p.blobs()
	}
	return all, err
}

func (i *iface) getBlob(name string) ([]byte, *dbus.Error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	b, ok := i.blobs[name]
	if !ok {
		return nil, dbusErr(errBlobUnknown, "no blob %q", name)
	}
	return b, nil
}

// file returns the file for a certificate or key option:
// a path as it is, a blob written to the state directory,
// because the supplicant reads files.
func (i *iface) file(v string) (string, error) {
	name, ok := strings.CutPrefix(v, "blob://")
	if !ok {
		return v, nil
	}
	// Held until the file is written:
	// a RemoveBlob in between would leave the file behind.
	i.mu.Lock()
	defer i.mu.Unlock()
	data, ok := i.blobs[name]
	if !ok {
		return "", fmt.Errorf("no blob %q", name)
	}
	f := i.blobFile(name)
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		return "", err
	}
	return f, os.WriteFile(f, data, 0o600)
}

func (i *iface) blobFile(name string) string {
	// The name is NetworkManager's: it does not get to choose the directory.
	flat := strings.Map(func(r rune) rune {
		if r == '/' || r == 0 {
			return '_'
		}
		return r
	}, name)
	return filepath.Join(i.s.cfg.StateDir, "blobs", i.name+"-"+flat)
}

// A blob can be a private key: its file goes when the blob does.
func (i *iface) removeBlobFile(name string) {
	if err := os.Remove(i.blobFile(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		i.logf("%v", err)
	}
}
