// Program vibesup joins a WPA2 or WPA3 network, and stays connected.
//
//	PASSPHRASE=… vibesup -interface wlan0 -ssid mynet
//	vibesup -interface wlan0 -ssid eduroam -eap eduroam.json
//	vibesup -interface wlan0 -config wifi.json
//
// With -dbus, it joins no network by itself,
// and offers itself to NetworkManager in place of wpa_supplicant
// (see package wpasdbus):
//
//	vibesup -dbus
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"slices"
	"strings"

	"github.com/godbus/dbus/v5"
	"github.com/gokrazy/vibe-supplicant/internal/eap"
	"github.com/gokrazy/vibe-supplicant/internal/supplicant"
	"github.com/gokrazy/vibe-supplicant/internal/wifijson"
	"github.com/gokrazy/vibe-supplicant/internal/wpasdbus"
	"github.com/stapelberg/stampit"
	"golang.org/x/sys/unix"
)

func main() {
	stampit.HandleVersion() // -version
	ifname := flag.String("interface", "wlan0", "WiFi interface")
	configFile := flag.String("config", "", "wifi.json with the network to join, or several (see internal/wifijson), instead of -ssid, PASSPHRASE, -eap, -hidden, -require-sae and -require-mfp")
	ssid := flag.String("ssid", "", "network name")
	hidden := flag.Bool("hidden", false, "the network does not announce its name: ask for it when scanning")
	requireSAE := flag.Bool("require-sae", false, "use only WPA3 (SAE), never WPA2")
	requireMFP := flag.Bool("require-mfp", false, "refuse APs without management frame protection")
	eapFile := flag.String("eap", "", "JSON file with the EAP settings of a WPA2/WPA3-Enterprise network (see eap.Config), instead of PASSPHRASE")
	stateFile := flag.String("state-file", "", "remember here which networks disabled WPA3 transition mode")
	eapol := flag.String("eapol", "", "how to exchange EAPOL frames: nl80211 or packet (default: what the driver supports; for testing)")
	roamThreshold := flag.Int("roam-threshold", 0, "look for a better AP when the signal is below this many dBm on 2.4 GHz, and 6 dB lower on 5 and 6 GHz (default: -70, so -76 on 5 and 6 GHz; for testing)")
	noPTKRekey := flag.Bool("no-ptk-rekey", false, "reconnect when the AP renews the pairwise key, as with drivers that cannot replace it safely (for testing)")
	noBeaconProt := flag.Bool("no-beacon-protection", false, "do not install the AP's beacon protection key: take any beacon in its name, for an AP whose beacon protection is broken")
	onDBus := flag.Bool("dbus", false, "serve wpa_supplicant's D-Bus API (fi.w1.wpa_supplicant1) on the system bus, for NetworkManager, instead of joining a network")
	stateDir := flag.String("dbus-state-dir", "/var/lib/vibe-supplicant", "with -dbus: where the state files go, one per interface")
	flag.Parse()
	// Always, also without a revision: the log then says that it is missing,
	// where stampit.Log would say nothing.
	log.Printf("vibesup version %s", stampit.Read())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, unix.SIGTERM)
	defer stop()
	if *onDBus {
		if ignored := ignoredWithDBus(flag.CommandLine, os.Getenv("PASSPHRASE")); len(ignored) > 0 {
			log.Fatalf("-dbus goes without %s: NetworkManager says which interface and which network", strings.Join(ignored, ", "))
		}
		conn, err := dbus.ConnectSystemBus()
		if err != nil {
			log.Fatal(err)
		}
		defer conn.Close()
		err = wpasdbus.Serve(ctx, conn, wpasdbus.Config{
			StateDir:           *stateDir,
			RoamThreshold:      *roamThreshold,
			NoBeaconProtection: *noBeaconProt,
			// Wait for wpa_supplicant to stop, if it runs.
			Queue: true,
		})
		if ctx.Err() == nil {
			log.Fatal(err)
		}
		return
	}

	var networks []supplicant.Network
	if *configFile != "" {
		if *ssid != "" || os.Getenv("PASSPHRASE") != "" || *eapFile != "" || *hidden || *requireSAE || *requireMFP {
			log.Fatal("-config goes without -ssid, PASSPHRASE, -eap, -hidden, -require-sae and -require-mfp")
		}
		c, err := wifijson.Load(*configFile)
		if err != nil {
			log.Fatal(err)
		}
		warnModes(c.SecretFiles(*configFile), log.Printf)
		if c.Region != "" {
			log.Printf("%s: leaving the regulatory region as it is; \"region\" is for gokrazy", *configFile)
		}
		networks = c.Supplicant()
	}
	var eapConfig *eap.Config
	if *eapFile != "" {
		var err error
		if eapConfig, err = loadEAP(*eapFile, log.Printf); err != nil {
			log.Fatal(err)
		}
	}

	err := supplicant.Run(ctx, supplicant.Config{
		Interface:     *ifname,
		SSID:          *ssid,
		Passphrase:    os.Getenv("PASSPHRASE"),
		EAP:           eapConfig,
		Hidden:        *hidden,
		RequireSAE:    *requireSAE,
		RequireMFP:    *requireMFP,
		Networks:      networks,
		StateFile:     *stateFile,
		NoPTKRekey:    *noPTKRekey,
		RoamThreshold: *roamThreshold,

		EAPOLTransport:     *eapol,
		NoBeaconProtection: *noBeaconProt,
	})
	if ctx.Err() == nil {
		log.Fatal(err)
	}
}

// dbusFlags are the flags that -dbus uses.
var dbusFlags = []string{"dbus", "dbus-state-dir", "roam-threshold", "no-beacon-protection"}

// ignoredWithDBus returns the flags set in fs that -dbus does not use,
// and PASSPHRASE if passphrase is set.
func ignoredWithDBus(fs *flag.FlagSet, passphrase string) []string {
	var ignored []string
	fs.Visit(func(f *flag.Flag) {
		if !slices.Contains(dbusFlags, f.Name) {
			ignored = append(ignored, "-"+f.Name)
		}
	})
	if passphrase != "" {
		ignored = append(ignored, "PASSPHRASE")
	}
	return ignored
}

// warnModes warns about the files that group or others can read:
// names are files with secrets.
func warnModes(names []string, warnf func(format string, v ...any)) {
	for _, name := range names {
		if fi, err := os.Stat(name); err == nil && fi.Mode().Perm()&0o044 != 0 {
			warnf("warning: %s holds a secret, but group or others can read it (mode %v): chmod 600 it", name, fi.Mode().Perm())
		}
	}
}

// loadEAP reads the file of -eap, and warns like -config does.
// It refuses keys that it does not know:
// a misspelled key is a setting that is off without a word,
// e.g. "anonymous_identity", without which the user name goes out in the clear.
func loadEAP(name string, warnf func(format string, v ...any)) (*eap.Config, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var c eap.Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New(name + ": data after the JSON object")
	}
	warnModes((&wifijson.Config{Network: wifijson.Network{EAP: &c}}).SecretFiles(name), warnf)
	return &c, nil
}
