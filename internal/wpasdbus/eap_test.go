package wpasdbus

import (
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/gokrazy/vibe-supplicant/internal/eap"
	"github.com/gokrazy/vibe-supplicant/internal/supplicant"
	"github.com/google/go-cmp/cmp"
)

func TestEAPFromOptions(t *testing.T) {
	v := dbus.MakeVariant
	// A profile for PEAP with the server's domain, less the SSID:
	// the tests add what they are about.
	peap := func(more options) options {
		o := options{
			"ssid": v([]byte("e")), "key_mgmt": v("WPA-EAP"), "eap": v("PEAP"),
			"identity": v([]byte("a@b")), "password": v([]byte("p")), "ca_cert": v([]byte("/ca")),
		}
		maps.Copy(o, more)
		return o
	}
	suffix := options{"domain_suffix_match": v([]byte("b"))}
	with := func(a, b options) options {
		o := maps.Clone(a)
		maps.Copy(o, b)
		return o
	}
	plain := &eap.Config{Method: "peap", Identity: "a@b", Password: "p", CAFile: "/ca", ServerNames: []string{"b"}}
	for _, tt := range []struct {
		name    string
		opts    options
		want    supplicant.Network
		wantErr string
	}{
		{
			// What NetworkManager 1.58 sent wpa_supplicant (see _hwsim/nm.sh).
			name: "PEAP",
			opts: options{
				"bgscan":                v([]byte("simple:30:-65:300")),
				"phase2":                v("auth=MSCHAPV2"),
				"ssid":                  v([]byte("vibe-hwsim")),
				"scan_ssid":             v(int32(1)),
				"eap":                   v("PEAP"),
				"fragment_size":         v(int32(1266)),
				"anonymous_identity":    v([]byte("anonymous@hwsim.example")),
				"password":              v([]byte("correct-horse-battery")),
				"identity":              v([]byte("alice@hwsim.example")),
				"ca_cert":               v([]byte("/etc/ca.pem")),
				"key_mgmt":              v("WPA-EAP FT-EAP FT-EAP-SHA384 WPA-EAP-SHA256"),
				"domain_suffix_match":   v([]byte("radius.hwsim.example")),
				"proactive_key_caching": v(int32(1)),
			},
			want: supplicant.Network{SSID: "vibe-hwsim", Hidden: true, EAP: &eap.Config{
				Method: "peap", Identity: "alice@hwsim.example", AnonymousIdentity: "anonymous@hwsim.example",
				Password: "correct-horse-battery", CAFile: "/etc/ca.pem", ServerNames: []string{"radius.hwsim.example"},
			}},
		},
		{
			name: "management frame protection required",
			opts: peap(with(suffix, options{"key_mgmt": v("WPA-EAP-SHA256"), "phase2": v("auth=MSCHAPV2"), "ieee80211w": v(int32(2))})),
			want: supplicant.Network{SSID: "e", RequireMFP: true, EAP: plain},
		},
		{
			// The names of other kinds only narrow what the DNS names accept.
			name: "TTLS with PAP, altsubject_match",
			opts: options{
				"ssid": v([]byte("eduroam")), "key_mgmt": v("WPA-EAP"), "eap": v("TTLS"), "phase2": v("auth=PAP"),
				"identity": v([]byte("a@b")), "password": v([]byte("p")), "ca_cert": v([]byte("/etc/ca.pem")),
				"altsubject_match": v([]byte("DNS:radius1.b;DNS:radius2.b;EMAIL:x@b")),
			},
			want: supplicant.Network{SSID: "eduroam", EAP: &eap.Config{
				Method: "ttls", Identity: "a@b", Password: "p", Phase2: "pap", CAFile: "/etc/ca.pem",
				ServerNamesExact: []string{"radius1.b", "radius2.b"},
			}},
		},
		{
			name: "TTLS with MSCHAPv2",
			opts: options{
				"ssid": v([]byte("e")), "key_mgmt": v("WPA-EAP"), "eap": v("TTLS"), "phase2": v("auth=MSCHAPV2"),
				"identity": v([]byte("a@b")), "password": v([]byte("p")), "ca_cert": v([]byte("/ca")), "domain_suffix_match": v([]byte("b")),
			},
			want: supplicant.Network{SSID: "e", EAP: &eap.Config{Method: "ttls", Identity: "a@b", Password: "p", Phase2: "mschapv2", CAFile: "/ca", ServerNames: []string{"b"}}},
		},
		{
			name: "EAP-TLS",
			opts: options{
				"ssid": v([]byte("e")), "key_mgmt": v("WPA-EAP"), "eap": v("TLS"), "identity": v([]byte("a@b")), "ca_cert": v([]byte("/ca")),
				"client_cert": v([]byte("/cert")), "private_key": v([]byte("/key")), "domain_suffix_match": v([]byte("b")),
			},
			want: supplicant.Network{SSID: "e", EAP: &eap.Config{Method: "tls", Identity: "a@b", CAFile: "/ca", ServerNames: []string{"b"}, ClientCertFile: "/cert", ClientKeyFile: "/key"}},
		},
		{
			name: "EAP-TLS with an encrypted key",
			opts: options{
				"ssid": v([]byte("e")), "key_mgmt": v("WPA-EAP"), "eap": v("TLS"), "identity": v([]byte("a@b")), "ca_cert": v([]byte("/ca")),
				"client_cert": v([]byte("/cert")), "private_key": v([]byte("/key")), "private_key_passwd": v([]byte("secret")), "domain_suffix_match": v([]byte("b")),
			},
			wantErr: "encrypted private keys are not supported",
		},
		{
			// domain_match is exact, and checked next to domain_suffix_match.
			name: "domain_match",
			opts: peap(with(suffix, options{"domain_match": v([]byte("radius.b"))})),
			want: supplicant.Network{SSID: "e", EAP: &eap.Config{Method: "peap", Identity: "a@b", Password: "p", CAFile: "/ca", ServerNames: []string{"b"}, ServerNamesExact: []string{"radius.b"}}},
		},
		{
			name: "domain_match and altsubject_match",
			opts: peap(options{"domain_match": v([]byte("radius1.b;radius2.b")), "altsubject_match": v([]byte("DNS:RADIUS2.b;DNS:radius3.b"))}),
			want: supplicant.Network{SSID: "e", EAP: &eap.Config{Method: "peap", Identity: "a@b", Password: "p", CAFile: "/ca", ServerNamesExact: []string{"RADIUS2.b"}}},
		},
		{
			name:    "domain_match and altsubject_match without a common name",
			opts:    peap(options{"domain_match": v([]byte("radius1.b")), "altsubject_match": v([]byte("DNS:radius3.b"))}),
			wantErr: "no name in common",
		},
		{
			name:    "altsubject_match with only an e-mail address",
			opts:    peap(with(suffix, options{"altsubject_match": v([]byte("EMAIL:radius@b"))})),
			wantErr: "without a DNS: name",
		},
		{
			// It narrows what domain_suffix_match accepts.
			name:    "subject_match",
			opts:    peap(with(suffix, options{"subject_match": v([]byte("/CN=radius.b"))})),
			wantErr: "subject_match is not supported",
		},
		{
			name: "phase1 with what we do anyway",
			opts: peap(with(suffix, options{"phase1": v("peapver=0 peaplabel=0 tls_disable_tlsv1_0=1 tls_disable_tlsv1_1=1 tls_disable_tlsv1_2=0 tls_disable_tlsv1_3=0")})),
			want: supplicant.Network{SSID: "e", EAP: plain},
		},
		{
			// 802-1x.phase1-auth-flags tls-1-3-disable, tls-1-0-enable, tls-1-1-enable.
			name: "phase1 without TLS 1.3, with TLS 1.0 and 1.1 allowed",
			opts: peap(with(suffix, options{"phase1": v("tls_disable_tlsv1_3=1 tls_disable_tlsv1_0=0 tls_disable_tlsv1_1=0")})),
			want: supplicant.Network{SSID: "e", EAP: plain},
		},
		{
			name: "EAP-TLS without TLS 1.3",
			opts: options{
				"ssid": v([]byte("e")), "key_mgmt": v("WPA-EAP"), "eap": v("TLS"), "identity": v([]byte("a@b")), "ca_cert": v([]byte("/ca")),
				"client_cert": v([]byte("/cert")), "private_key": v([]byte("/key")), "domain_suffix_match": v([]byte("b")), "phase1": v("tls_disable_tlsv1_3=1"),
			},
			wantErr: `"tls_disable_tlsv1_3=1" is not supported`,
		},
		{
			name:    "phase1 without TLS 1.2",
			opts:    peap(with(suffix, options{"phase1": v("tls_disable_tlsv1_2=1")})),
			wantErr: `"tls_disable_tlsv1_2=1" is not supported`,
		},
		{
			name:    "PEAP version 1",
			opts:    peap(with(suffix, options{"phase1": v("peapver=1")})),
			wantErr: `"peapver=1" is not supported`,
		},
		{
			name:    "the other PEAP label, no time checks",
			opts:    peap(with(suffix, options{"phase1": v("peaplabel=1 tls_disable_time_checks=1")})),
			wantErr: `"peaplabel=1" is not supported`,
		},
		{
			name: "an EAP method inside TTLS",
			opts: options{
				"ssid": v([]byte("e")), "key_mgmt": v("WPA-EAP"), "eap": v("TTLS"), "phase2": v("autheap=MSCHAPV2"),
				"identity": v([]byte("a@b")), "password": v([]byte("p")), "ca_cert": v([]byte("/ca")), "domain_suffix_match": v([]byte("b")),
			},
			wantErr: "an EAP method inside TTLS",
		},
		{
			name:    "GTC inside PEAP",
			opts:    peap(with(suffix, options{"phase2": v("auth=GTC")})),
			wantErr: `phase2 "auth=GTC" is not supported`,
		},
		{
			// 802-1x.system-ca-certs yes, 802-1x.domain-match radius.b.
			name: "the system's CAs",
			opts: with(peap(options{"domain_match": v([]byte("radius.b"))}), options{"ca_cert": v([]byte("")), "ca_path": v([]byte("/etc/ssl/certs"))}),
			want: supplicant.Network{SSID: "e", EAP: &eap.Config{Method: "peap", Identity: "a@b", Password: "p", CAFile: "/etc/ssl/certs", ServerNamesExact: []string{"radius.b"}}},
		},
		{
			name:    "a CA directory",
			opts:    with(peap(suffix), options{"ca_cert": v([]byte("")), "ca_path": v([]byte("/etc/uni-cas"))}),
			wantErr: "a CA directory",
		},
		{
			// 802-1x.ca-cert unset, "No CA certificate is required".
			name:    "no CA",
			opts:    with(peap(suffix), options{"ca_cert": v([]byte(""))}),
			wantErr: "the network names no CA certificate",
		},
		{
			name:    "two methods",
			opts:    peap(with(suffix, options{"eap": v("PEAP TTLS")})),
			wantErr: "want one method",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := testIface(t).networkFromOptions(tt.opts)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("networkFromOptions() = %v, %v, want an error containing %q", got, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("networkFromOptions() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestBlobFile(t *testing.T) {
	i := testIface(t)
	i.blobs = make(map[string][]byte)
	if err := i.addBlob("../../ca", []byte("PEM")); err != nil {
		t.Fatal(err)
	}
	if err := i.addBlob("../../ca", []byte("other")); err == nil {
		t.Error("a second blob of the same name was accepted")
	}
	f, err := i.file("blob://../../ca")
	if err != nil {
		t.Fatal(err)
	}
	// The name is NetworkManager's, the directory ours.
	if want := filepath.Join(i.s.cfg.StateDir, "blobs", "wlan0-.._.._ca"); f != want {
		t.Errorf("file() = %s, want %s", f, want)
	}
	if b, err := os.ReadFile(f); err != nil || string(b) != "PEM" {
		t.Errorf("%s: %q, %v, want the blob", f, b, err)
	}
	if fi, err := os.Stat(f); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%s: %v, %v, want mode 0600", f, fi, err)
	}
	if f, err := i.file("/etc/ca.pem"); f != "/etc/ca.pem" || err != nil {
		t.Errorf("file(a path) = %q, %v, want the path", f, err)
	}
	if _, err := i.file("blob://missing"); err == nil {
		t.Error("file() of a blob we do not have succeeded")
	}
	if err := i.removeBlob("../../ca"); err != nil {
		t.Error(err)
	}
	if _, err := i.getBlob("../../ca"); err == nil {
		t.Error("the blob is still there after RemoveBlob")
	}
	if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s is still there after RemoveBlob: %v", f, err)
	}
}

// A blob can be a private key: it must not outlive the interface.
func TestBlobFileGoesWithInterface(t *testing.T) {
	i, _ := busIface(t)
	if err := i.addBlob("private_key", []byte("PEM")); err != nil {
		t.Fatal(err)
	}
	f, err := i.file("blob://private_key")
	if err != nil {
		t.Fatal(err)
	}
	i.close()
	if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s is still there without the interface: %v", f, err)
	}
}

// What NetworkManager does for each association
// (assoc_set_ap_scan_cb and what follows):
// read Blobs, remove those, add its own.
func TestBlobsProperty(t *testing.T) {
	i, _ := busIface(t)
	props := ifaceProps{i.props, i}
	for range 2 {
		v, err := props.Get(ifaceIface, "Blobs")
		if err != nil {
			t.Fatal(err)
		}
		blobs, ok := v.Value().(map[string][]byte)
		if !ok {
			t.Fatalf("Blobs is %s, want a{say}", v.Signature())
		}
		for name := range blobs {
			if err := i.removeBlob(name); err != nil {
				t.Error(err)
			}
		}
		if err := i.addBlob("ca_cert", []byte("PEM")); err != nil {
			t.Fatalf("AddBlob: %v", err)
		}
	}
	all, err := props.GetAll(ifaceIface)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]byte{"ca_cert": []byte("PEM")}
	if diff := cmp.Diff(want, all["Blobs"].Value()); diff != "" {
		t.Errorf("Blobs mismatch (-want +got):\n%s", diff)
	}
	if _, ok := all["State"]; !ok {
		t.Error("GetAll has lost the other properties")
	}
}

// RemoveBlob while the blob's file is being written: the file must go too.
func TestRemoveBlobWhileWritten(t *testing.T) {
	i := testIface(t)
	i.blobs = make(map[string][]byte)
	// More than a pipe takes: the write waits until we read.
	if err := i.addBlob("private_key", make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	f := i.blobFile("private_key")
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(f, 0o600); err != nil {
		t.Fatal(err)
	}
	pipe, err := os.OpenFile(f, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	written := make(chan error, 1)
	go func() {
		_, err := i.file("blob://private_key")
		written <- err
	}()
	if _, err := pipe.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	removed := make(chan *dbus.Error, 1)
	go func() { removed <- i.removeBlob("private_key") }()
	select {
	case err := <-removed:
		t.Errorf("RemoveBlob returned (%v) while the blob's file was being written", err)
		removed <- err
	case <-time.After(50 * time.Millisecond):
	}
	go io.Copy(io.Discard, pipe)
	if err := <-written; err != nil {
		t.Error(err)
	}
	if err := <-removed; err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s is still there after RemoveBlob: %v", f, err)
	}
}

// NetworkManager reads Blobs over the bus:
// the properties exported there must be the ones that have it.
func TestBlobsPropertyOnBus(t *testing.T) {
	conn, p := testPeer(t)
	i := ifaceOn(t, conn)
	if err := i.addBlob("ca_cert", []byte("PEM")); err != nil {
		t.Fatal(err)
	}
	want := map[string][]byte{"ca_cert": []byte("PEM")}
	var got any
	if body := p.call(t, i.path, propsIface, "Get", ifaceIface, "Blobs"); len(body) == 1 {
		got = body[0].(dbus.Variant).Value()
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Get: Blobs mismatch (-want +got):\n%s", diff)
	}
	got = nil
	if body := p.call(t, i.path, propsIface, "GetAll", ifaceIface); len(body) == 1 {
		got = body[0].(map[string]dbus.Variant)["Blobs"].Value()
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("GetAll: Blobs mismatch (-want +got):\n%s", diff)
	}
}

// What we would do differently than the profile says is refused.
func TestOpenSSLCiphers(t *testing.T) {
	v := dbus.MakeVariant
	_, err := testIface(t).networkFromOptions(options{
		"ssid": v([]byte("e")), "key_mgmt": v("WPA-EAP"), "eap": v("PEAP"),
		"identity": v([]byte("a@b")), "password": v([]byte("p")), "ca_cert": v([]byte("/ca")),
		"domain_suffix_match": v([]byte("b")),
		"openssl_ciphers":     v([]byte("ECDHE+AESGCM")),
	})
	if err == nil {
		t.Error("openssl_ciphers accepted, and ignored")
	}
}

// A call that godbus looked up before RemoveInterface can run after it:
// the file of the blob would stay.
func TestAddBlobAfterRemove(t *testing.T) {
	i, _ := busIface(t)
	i.close()
	if err := i.addBlob("ca", []byte("x")); err == nil {
		t.Error("AddBlob on a removed interface succeeded")
	}
}

// A blob file of a run that ended without closing its interfaces
// (a crash, SIGKILL, power loss) can be a private key.
func TestStaleBlobFiles(t *testing.T) {
	conn, _ := testBus(t)
	dir := t.TempDir()
	stale := filepath.Join(dir, "blobs", "wlan0-uuid-private-key")
	if err := os.MkdirAll(filepath.Dir(stale), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("-----BEGIN PRIVATE KEY-----"), 0o600); err != nil {
		t.Fatal(err)
	}
	serving := make(chan struct{})
	logf := func(format string, v ...any) {
		if strings.HasPrefix(format, "serving ") {
			close(serving)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, conn, Config{StateDir: dir, Logf: logf}) }()
	<-serving
	if _, err := os.Stat(stale); err == nil {
		t.Errorf("%s of an earlier run is still there", stale)
	}
	cancel()
	<-done
}
