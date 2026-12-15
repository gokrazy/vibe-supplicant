// Package supplicant is a WPA supplicant:
// it joins a WiFi network and keeps the keys of the connection current.
//
// The kernel scans, associates, and encrypts all frames once it has keys.
// We choose the AP, do the key handshakes with it (see handshake)
// and hand the keys to the kernel (see session.apply).
package supplicant

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync"
)

type Config struct {
	Interface  string // must be up
	SSID       string
	Passphrase string

	// Hidden says that the network does not announce its SSID:
	// we then ask for it by name when scanning,
	// which tells everyone in range which network we look for.
	Hidden bool

	// Logf is where the log goes (nil: log.Printf).
	Logf func(format string, v ...any)
}

// Run joins the network
// and keeps the keys of the connection current until it ends.
// It returns why the connection ended.
func Run(ctx context.Context, cfg Config) error {
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	pmk, err := pmkFromPassphrase(cfg.Passphrase, cfg.SSID)
	if err != nil {
		return err
	}
	c := &conn{
		cfg:  cfg,
		ssid: []byte(cfg.SSID),
		pmk:  pmk,
		logf: cfg.Logf,
	}
	return c.connect(ctx)
}

// conn is the network we join, and how.
type conn struct {
	// config
	cfg  Config
	ssid []byte
	pmk  []byte
	logf func(string, ...any)
}

// connect connects to the AP of our choice
// and follows the connection until it is lost or ctx is canceled.
func (c *conn) connect(ctx context.Context) error {
	ifi, err := net.InterfaceByName(c.cfg.Interface)
	if err != nil {
		return err
	}
	nl, err := dialNL80211(ifi.Index)
	if err != nil {
		return err
	}
	// Before we connect, so that no frame gets lost.
	eapol, err := listenEAPOL(ifi)
	if err != nil {
		nl.close()
		return err
	}
	// Closing the sockets makes the goroutines return,
	// for which we wait: none outlives the attempt.
	events := make(chan event)
	done := make(chan struct{})
	var forwarding sync.WaitGroup
	defer forwarding.Wait()
	defer eapol.close()
	defer nl.close()
	defer close(done)
	forwarding.Go(func() { nl.forwardEvents(events, done) })
	forwarding.Go(func() { eapol.forwardEvents(events, done) })

	c.logf("scanning for SSID %q", c.ssid)
	probe := []byte{}
	if c.cfg.Hidden {
		probe = c.ssid
	}
	maxAge, err := nl.scan(ctx, probe, events)
	if err != nil {
		return err
	}
	bsses, err := nl.scanResults()
	if err != nil {
		return err
	}
	ap, err := c.chooseAP(bsses, maxAge)
	if err != nil {
		return err
	}

	c.logf("connecting to %v (%d MHz)", ap.bssid, ap.freqMHz)
	if err := nl.connect(ap, ownRSNE); err != nil {
		return fmt.Errorf("connecting: %w", err)
	}
	s := &session{
		drv:  nl,
		ap:   ap.bssid,
		hs:   newHandshake(c.pmk, ap.bssid, ifi.HardwareAddr, ownRSNE),
		send: eapol.send,
		logf: c.logf,
	}
	return s.run(ctx, events)
}
