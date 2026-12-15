// Program vibesup joins a WPA2-PSK network:
// it asks the kernel to associate,
// proves to the access point (AP) that it knows the passphrase
// (the 4-way handshake of IEEE 802.11-2020, 12.7.6),
// hands the kernel the resulting keys,
// and then takes each new group key that the AP sends
// (the group key handshake, 12.7.7) until the connection ends.
//
//	ip link set wlan0 up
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
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, unix.SIGTERM)
	defer stop()
	log.Fatal(supplicant.Run(ctx, supplicant.Config{
		Interface:  *ifname,
		SSID:       *ssid,
		Passphrase: os.Getenv("PASSPHRASE"),
		Hidden:     *hidden,
	}))
}
