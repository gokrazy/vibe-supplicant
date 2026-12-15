package eap

import (
	"strings"
	"testing"
)

func TestConfigValidate(t *testing.T) {
	ok := Config{Method: "peap", Identity: "a@b", Password: "p", CAFile: "ca.pem"}
	for _, tt := range []struct {
		name    string
		mod     func(*Config)
		wantErr bool
	}{
		{name: "OK", mod: func(c *Config) {}},
		{name: "TTLSPAP", mod: func(c *Config) { c.Method, c.Phase2 = "ttls", "pap" }},
		{name: "TLS", mod: func(c *Config) {
			c.Method, c.Password, c.ClientCertFile, c.ClientKeyFile = "tls", "", "c.pem", "c.key"
		}},
		{name: "UnknownMethod", mod: func(c *Config) { c.Method = "md5" }, wantErr: true},
		{name: "NoPassword", mod: func(c *Config) { c.Password = "" }, wantErr: true},
		{name: "NoIdentity", mod: func(c *Config) { c.Identity = "" }, wantErr: true},
		{name: "PAPWithPEAP", mod: func(c *Config) { c.Phase2 = "pap" }, wantErr: true},
		{name: "UnknownPhase2", mod: func(c *Config) { c.Method, c.Phase2 = "ttls", "chap" }, wantErr: true},
		{name: "TLSNoCert", mod: func(c *Config) { c.Method = "tls" }, wantErr: true},
		{name: "NoCA", mod: func(c *Config) { c.CAFile = "" }, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := ok
			tt.mod(&c)
			if err := c.Validate(); (err != nil) != tt.wantErr {
				t.Errorf("Validate() = %v, want an error: %v", err, tt.wantErr)
			}
		})
	}
}

func TestConfigString(t *testing.T) {
	c := Config{Method: "peap", Identity: "a@b", Password: "hunter2"}
	if s := c.String(); len(s) == 0 || strings.Contains(s, "hunter2") {
		t.Errorf("String() = %s, want the configuration without the password", s)
	}
}
