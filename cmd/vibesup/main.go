// Program vibesup joins a WPA2 or WPA3 network, and stays connected.
//
//	PASSPHRASE=… vibesup -interface wlan0 -ssid mynet
//	vibesup -interface wlan0 -ssid eduroam -eap eduroam.json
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

	"github.com/gokrazy/vibe-supplicant/internal/eap"
	"github.com/gokrazy/vibe-supplicant/internal/supplicant"
	"golang.org/x/sys/unix"
)

func main() {
	ifname := flag.String("interface", "wlan0", "WiFi interface")
	ssid := flag.String("ssid", "", "network name")
	hidden := flag.Bool("hidden", false, "the network does not announce its name: ask for it when scanning")
	requireSAE := flag.Bool("require-sae", false, "use only WPA3 (SAE), never WPA2")
	requireMFP := flag.Bool("require-mfp", false, "refuse APs without management frame protection")
	eapFile := flag.String("eap", "", "JSON file with the EAP settings of a WPA2/WPA3-Enterprise network (see eap.Config), instead of PASSPHRASE")
	stateFile := flag.String("state-file", "", "remember here which networks disabled WPA3 transition mode")
	eapol := flag.String("eapol", "", "how to exchange EAPOL frames: nl80211 or packet (default: what the driver supports; for testing)")
	roamThreshold := flag.Int("roam-threshold", 0, "look for a better AP when the signal is below this many dBm (default: -70; for testing)")
	noPTKRekey := flag.Bool("no-ptk-rekey", false, "reconnect when the AP renews the pairwise key, as with drivers that cannot replace it safely (for testing)")
	flag.Parse()

	var eapConfig *eap.Config
	if *eapFile != "" {
		var err error
		if eapConfig, err = loadEAP(*eapFile); err != nil {
			log.Fatal(err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, unix.SIGTERM)
	defer stop()
	err := supplicant.Run(ctx, supplicant.Config{
		Interface:     *ifname,
		SSID:          *ssid,
		Passphrase:    os.Getenv("PASSPHRASE"),
		EAP:           eapConfig,
		Hidden:        *hidden,
		RequireSAE:    *requireSAE,
		RequireMFP:    *requireMFP,
		StateFile:     *stateFile,
		NoPTKRekey:    *noPTKRekey,
		RoamThreshold: *roamThreshold,

		EAPOLTransport: *eapol,
	})
	if ctx.Err() == nil {
		log.Fatal(err)
	}
}

// loadEAP reads the file of -eap.
// It refuses keys that it does not know:
// a misspelled key is a setting that is off without a word,
// e.g. "anonymous_identity", without which the user name goes out in the clear.
func loadEAP(name string) (*eap.Config, error) {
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
	return &c, nil
}
