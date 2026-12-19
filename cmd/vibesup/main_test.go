package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gokrazy/vibe-supplicant/internal/eap"
	"github.com/google/go-cmp/cmp"
)

func TestLoadEAP(t *testing.T) {
	for _, tt := range []struct {
		name    string
		json    string
		want    *eap.Config
		wantErr string
	}{
		{
			name: "EAP-TLS",
			json: `{"method": "tls", "identity": "alice@example.org", "anonymous_identity": "anonymous@example.org", "client_cert_file": "/etc/alice.pem", "client_key_file": "/etc/alice.key"}`,
			want: &eap.Config{Method: "tls", Identity: "alice@example.org", AnonymousIdentity: "anonymous@example.org", ClientCertFile: "/etc/alice.pem", ClientKeyFile: "/etc/alice.key"},
		},
		// The user name would go out in the clear.
		{
			name:    "a misspelled key",
			json:    `{"method": "tls", "identity": "alice@example.org", "anonymus_identity": "anonymous@example.org"}`,
			wantErr: `unknown field "anonymus_identity"`,
		},
		{name: "two objects", json: `{"method": "tls"} {"method": "tls"}`, wantErr: "data after the JSON object"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			name := filepath.Join(t.TempDir(), "eap.json")
			if err := os.WriteFile(name, []byte(tt.json), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := loadEAP(name, t.Logf)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("loadEAP() = %v, %v, want an error containing %q", got, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("loadEAP() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestLoadEAPWarns(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "alice.key")
	if err := os.WriteFile(key, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		json string
		mode os.FileMode
		want []string // the files warned about
	}{
		{"a password, for all to read", `{"method": "peap", "password": "secret"}`, 0o644, []string{"eap.json"}},
		{"a password", `{"method": "peap", "password": "secret"}`, 0o600, nil},
		{"a key that the group can read", `{"method": "tls", "client_key_file": "` + key + `"}`, 0o644, []string{"alice.key"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			name := filepath.Join(dir, "eap.json")
			if err := os.WriteFile(name, []byte(tt.json), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(name, tt.mode); err != nil {
				t.Fatal(err)
			}
			var got []string
			warnf := func(_ string, v ...any) { got = append(got, filepath.Base(v[0].(string))) }
			if _, err := loadEAP(name, warnf); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("warnings mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// NetworkManager says which interface and which network:
// a flag that -dbus would ignore is a mistake to report.
func TestIgnoredWithDBus(t *testing.T) {
	for _, tt := range []struct {
		args       []string
		passphrase string
		want       []string
	}{
		{args: []string{"-dbus"}},
		{args: []string{"-dbus", "-roam-threshold=-60"}},
		{args: []string{"-dbus", "-no-beacon-protection"}},
		{args: []string{"-dbus", "-interface=wlan1", "-ssid=home"}, want: []string{"-interface", "-ssid"}},
		{args: []string{"-dbus"}, passphrase: "correct horse", want: []string{"PASSPHRASE"}},
		// Set to its default, it is still set.
		{args: []string{"-dbus", "-require-sae=false"}, want: []string{"-require-sae"}},
	} {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			fs := flag.NewFlagSet("vibesup", flag.ContinueOnError)
			fs.Bool("dbus", false, "")
			fs.String("interface", "wlan0", "")
			fs.String("ssid", "", "")
			fs.Bool("require-sae", false, "")
			fs.Int("roam-threshold", 0, "")
			fs.Bool("no-beacon-protection", false, "")
			if err := fs.Parse(tt.args); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, ignoredWithDBus(fs, tt.passphrase)); diff != "" {
				t.Errorf("ignoredWithDBus mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
