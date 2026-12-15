package eap

import "testing"

func TestConfigValidate(t *testing.T) {
	ok := Config{Method: "tls", Identity: "a@b", ClientCertFile: "c.pem", ClientKeyFile: "c.key"}
	for _, tt := range []struct {
		name    string
		mod     func(*Config)
		wantErr bool
	}{
		{name: "OK", mod: func(c *Config) {}},
		{name: "AnonymousIdentityOnly", mod: func(c *Config) { c.Identity, c.AnonymousIdentity = "", "@b" }},
		{name: "UnknownMethod", mod: func(c *Config) { c.Method = "md5" }, wantErr: true},
		{name: "NoIdentity", mod: func(c *Config) { c.Identity = "" }, wantErr: true},
		{name: "NoCert", mod: func(c *Config) { c.ClientCertFile = "" }, wantErr: true},
		{name: "NoKey", mod: func(c *Config) { c.ClientKeyFile = "" }, wantErr: true},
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
