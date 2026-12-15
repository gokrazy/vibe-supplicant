// Program vibesup joins a WPA2-PSK network and stays connected.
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
	err := supplicant.Run(ctx, supplicant.Config{
		Interface:  *ifname,
		SSID:       *ssid,
		Passphrase: os.Getenv("PASSPHRASE"),
		Hidden:     *hidden,
	})
	if ctx.Err() == nil {
		log.Fatal(err)
	}
}
