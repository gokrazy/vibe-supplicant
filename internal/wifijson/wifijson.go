// Package wifijson reads wifi.json, the configuration file of gokrazy/wifi,
// with the keys that the software supplicant adds:
//
//	{"ssid": "My Network", "psk": "secret passphrase"}
//
// Without "psk" and "eap", the network is an open one, as with gokrazy/wifi.
// An empty "psk" is an error.
package wifijson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/gokrazy/vibe-supplicant/internal/eap"
	"github.com/gokrazy/vibe-supplicant/internal/supplicant"
)

// Network is one network in the file.
type Network struct {
	SSID string `json:"ssid"`
	// PSK is the passphrase, or the PSK as 64 hexadecimal digits.
	PSK string `json:"psk"`
	// Hidden: the network does not announce its SSID.
	Hidden bool `json:"hidden"`
	// RequireWPA3: only WPA3 (SAE), never WPA2.
	RequireWPA3 bool `json:"require_wpa3"`
	// RequireMFP: no AP without management frame protection.
	RequireMFP bool `json:"require_mfp"`
	// EAP makes the network one with WPA2/WPA3-Enterprise.
	EAP *eap.Config `json:"eap"`
}

// Config is the content of the file.
type Config struct {
	Network
	// Networks, instead of the keys of one network:
	// several, in order of preference.
	Networks []Network `json:"networks"`
	// Region is the regulatory domain (ISO 3166-1 alpha-2).
	Region string `json:"region"`
}

// Load reads the file.
func Load(name string) (*Config, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	c, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return c, nil
}

// Parse refuses keys that it does not know.
// A misspelled key would otherwise be ignored without a word,
// and the setting it was meant for be off:
// "require-wpa3", or "server_name", which leaves the server's name unchecked.
func Parse(b []byte) (*Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("data after the JSON object")
	}
	if len(c.Networks) > 0 && c.Network != (Network{}) {
		return nil, errors.New(`networks go either in "networks", or in "ssid", "psk", "eap", "hidden", "require_wpa3" and "require_mfp", not in both`)
	}
	// An empty passphrase is not an open network: no "psk" is.
	// A file that lost its secret on the way would otherwise make us join
	// anyone's network of that name, without encryption.
	type network struct {
		PSK json.RawMessage `json:"psk"`
	}
	var given struct {
		network
		Networks []network `json:"networks"`
	}
	if err := json.Unmarshal(b, &given); err != nil {
		return nil, err
	}
	for _, n := range append(given.Networks, given.network) {
		if psk := string(n.PSK); psk == `""` || psk == "null" {
			return nil, errors.New(`"psk" is empty: leave it out for an open network`)
		}
	}
	return &c, nil
}

// Supplicant returns the networks as supplicant.Config takes them.
func (c *Config) Supplicant() []supplicant.Network {
	var out []supplicant.Network
	for _, n := range c.networks() {
		out = append(out, supplicant.Network{
			SSID:       n.SSID,
			Passphrase: n.PSK,
			EAP:        n.EAP,
			Hidden:     n.Hidden,
			RequireSAE: n.RequireWPA3,
			RequireMFP: n.RequireMFP,
			Open:       n.PSK == "" && n.EAP == nil,
		})
	}
	return out
}

// networks returns the networks of either form.
func (c *Config) networks() []Network {
	if len(c.Networks) == 0 {
		return []Network{c.Network}
	}
	return c.Networks
}

// SecretFiles returns the files that hold secrets:
// name itself if it has a passphrase or password,
// and the private keys of EAP-TLS.
func (c *Config) SecretFiles(name string) []string {
	var files []string
	secret := false
	for _, n := range append([]Network{c.Network}, c.Networks...) {
		secret = secret || n.PSK != ""
		if n.EAP != nil {
			secret = secret || n.EAP.Password != ""
			if n.EAP.ClientKeyFile != "" {
				files = append(files, n.EAP.ClientKeyFile)
			}
		}
	}
	if secret {
		files = append([]string{name}, files...)
	}
	return files
}
