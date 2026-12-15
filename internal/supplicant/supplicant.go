// Package supplicant is a WPA supplicant:
// it joins a WiFi network and keeps the keys of the connection current.
package supplicant

import (
	"context"
	"fmt"
	"log"
	"net"
)

type Config struct {
	Interface  string // must be up
	SSID       string
	Passphrase string

	// Logf is where the log goes (nil: log.Printf).
	Logf func(format string, v ...any)
}

// Run joins the network
// and keeps the keys of the connection current until it ends.
// It returns why the connection ended.
func Run(ctx context.Context, cfg Config) error {
	logf := cfg.Logf
	if logf == nil {
		logf = log.Printf
	}
	pmk, err := pmkFromPassphrase(cfg.Passphrase, cfg.SSID)
	if err != nil {
		return err
	}
	ifi, err := net.InterfaceByName(cfg.Interface)
	if err != nil {
		return err
	}
	nl, err := dialNL80211(ifi.Index)
	if err != nil {
		return err
	}
	defer nl.close()
	// Before we connect, so that no frame gets lost.
	eapol, err := listenEAPOL(ifi)
	if err != nil {
		return err
	}
	defer eapol.close()

	events := make(chan event)
	done := make(chan struct{})
	defer close(done)
	go nl.forwardEvents(events, done)
	go eapol.forwardEvents(events, done)

	if err := nl.connect([]byte(cfg.SSID), rsne); err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	s := &session{
		drv:  nl,
		pmk:  pmk,
		own:  ifi.HardwareAddr,
		send: eapol.send,
		logf: logf,
	}
	return s.run(ctx, events)
}
