// Program vibesup joins a WPA2 or WPA3 network with a passphrase, and stays connected.
//
//	PASSPHRASE=… vibesup -interface wlan0 -ssid mynet
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"

	"github.com/gokrazy/vibe-supplicant/internal/supplicant"
	"golang.org/x/sys/unix"
)

func main() {
	ifname := flag.String("interface", "wlan0", "WiFi interface")
	ssid := flag.String("ssid", "", "network name")
	hidden := flag.Bool("hidden", false, "the network does not announce its name: ask for it when scanning")
	requireSAE := flag.Bool("require-sae", false, "use only WPA3 (SAE), never WPA2")
	requireMFP := flag.Bool("require-mfp", false, "refuse APs without management frame protection")
	stateFile := flag.String("state-file", "", "remember here which networks disabled WPA3 transition mode")
	eapol := flag.String("eapol", "", "how to exchange EAPOL frames: nl80211 or packet (default: what the driver supports; for testing)")
	noPTKRekey := flag.Bool("no-ptk-rekey", false, "reconnect when the AP renews the pairwise key, as with drivers that cannot replace it safely (for testing)")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, unix.SIGTERM)
	defer stop()
	err := supplicant.Run(ctx, supplicant.Config{
		Interface:  *ifname,
		SSID:       *ssid,
		Passphrase: os.Getenv("PASSPHRASE"),
		Hidden:     *hidden,
		RequireSAE: *requireSAE,
		RequireMFP: *requireMFP,
		StateFile:  *stateFile,
		NoPTKRekey: *noPTKRekey,

		EAPOLTransport: *eapol,
	})
	if ctx.Err() == nil {
		log.Fatal(err)
	}
}
