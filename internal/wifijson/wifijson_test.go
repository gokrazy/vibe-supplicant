package wifijson

import (
	"strings"
	"testing"

	"github.com/gokrazy/vibe-supplicant/internal/eap"
	"github.com/gokrazy/vibe-supplicant/internal/supplicant"
	"github.com/google/go-cmp/cmp"
)

func TestParse(t *testing.T) {
	for _, tt := range []struct {
		name       string
		json       string
		want       []supplicant.Network
		wantRegion string
		wantErr    string
	}{
		{
			name:       "gokrazy/wifi's",
			json:       `{"ssid": "I/O Tee", "psk": "secret passphrase", "region": "CH"}`,
			want:       []supplicant.Network{{SSID: "I/O Tee", Passphrase: "secret passphrase"}},
			wantRegion: "CH",
		},
		{
			name: "the options",
			json: `{"ssid": "home", "psk": "correct horse", "hidden": true, "require_wpa3": true, "require_mfp": true}`,
			want: []supplicant.Network{{SSID: "home", Passphrase: "correct horse", Hidden: true, RequireSAE: true, RequireMFP: true}},
		},
		{
			name: "EAP",
			json: `{"ssid": "eduroam", "eap": {"method": "peap", "identity": "alice@example.org", "password": "secret", "ca_file": "/etc/ca.pem", "server_names": ["radius.example.org"]}}`,
			want: []supplicant.Network{{SSID: "eduroam", EAP: &eap.Config{Method: "peap", Identity: "alice@example.org", Password: "secret", CAFile: "/etc/ca.pem", ServerNames: []string{"radius.example.org"}}}},
		},
		{
			name: "several networks",
			json: `{"region": "CH", "networks": [{"ssid": "home", "psk": "correct horse"}, {"ssid": "work", "psk": "battery staple", "hidden": true}]}`,
			want: []supplicant.Network{
				{SSID: "home", Passphrase: "correct horse"},
				{SSID: "work", Passphrase: "battery staple", Hidden: true},
			},
			wantRegion: "CH",
		},
		{name: "both forms", json: `{"ssid": "home", "networks": [{"ssid": "work", "psk": "battery staple"}]}`, wantErr: "not in both"},
		{name: "a misspelled key", json: `{"ssid": "home", "psk": "correct horse", "require-wpa3": true}`, wantErr: `unknown field "require-wpa3"`},
		{name: "a misspelled key of a network", json: `{"networks": [{"ssid": "home", "pks": "correct horse"}]}`, wantErr: `unknown field "pks"`},
		// The server's name would go unchecked.
		{name: "a misspelled key of EAP", json: `{"ssid": "eduroam", "eap": {"method": "peap", "server_name": "radius.example.org"}}`, wantErr: `unknown field "server_name"`},
		{name: "two objects", json: `{"ssid": "home", "psk": "correct horse"} {"ssid": "work"}`, wantErr: "data after the JSON object"},
		{name: "not JSON", json: `ssid=home`, wantErr: "invalid character"},
		// gokrazy/wifi's open network, which we do not join.
		{name: "no passphrase", json: `{"ssid": "I/O Tee"}`, wantErr: `neither "psk" nor "eap"`},
		{name: "an empty passphrase", json: `{"ssid": "home", "psk": ""}`, wantErr: `neither "psk" nor "eap"`},
		{name: "a null passphrase", json: `{"ssid": "home", "psk": null}`, wantErr: `neither "psk" nor "eap"`},
		{name: "no passphrase of a network", json: `{"networks": [{"ssid": "home", "psk": "correct horse"}, {"ssid": "café"}]}`, wantErr: `network "café" has neither`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Parse([]byte(tt.json))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Parse() = %v, want an error containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, c.Supplicant()); diff != "" {
				t.Errorf("networks mismatch (-want +got):\n%s", diff)
			}
			if c.Region != tt.wantRegion {
				t.Errorf("region %q, want %q", c.Region, tt.wantRegion)
			}
		})
	}
}

func TestSecretFiles(t *testing.T) {
	for _, tt := range []struct {
		name string
		json string
		want []string
	}{
		{"a passphrase", `{"ssid": "home", "psk": "correct horse"}`, []string{"wifi.json"}},
		{"a password", `{"ssid": "eduroam", "eap": {"method": "peap", "password": "secret"}}`, []string{"wifi.json"}},
		{"a private key", `{"ssid": "eduroam", "eap": {"method": "tls", "client_key_file": "/perm/key.pem"}}`, []string{"/perm/key.pem"}},
		{"several networks", `{"networks": [{"ssid": "home", "psk": "correct horse"}, {"ssid": "eduroam", "eap": {"method": "tls", "client_key_file": "/perm/key.pem"}}]}`, []string{"wifi.json", "/perm/key.pem"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Parse([]byte(tt.json))
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, c.SecretFiles("wifi.json")); diff != "" {
				t.Errorf("SecretFiles() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
