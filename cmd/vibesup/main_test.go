package main

import (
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
			got, err := loadEAP(name)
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
