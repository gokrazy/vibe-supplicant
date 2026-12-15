package supplicant

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// linkUp brings the network interface up, like "ip link set up":
// the kernel refuses to scan otherwise.
// Nothing else brings it up again after e.g. rfkill took it down.
func linkUp(name string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	if ifr.Uint16()&unix.IFF_UP != 0 {
		return nil
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	err = unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
	if errors.Is(err, unix.ERFKILL) {
		return fmt.Errorf("the radio is switched off (rfkill): %w", err)
	}
	return err
}

// checkStation checks that our interface is one that joins networks,
// not e.g. an access point or a monitor interface.
// It returns the SSID the interface is connected or connecting to (nil: none).
func (nl *nl80211) checkStation() (ssid []byte, err error) {
	msg, err := nl.message(unix.NL80211_CMD_GET_INTERFACE, nil)
	if err != nil {
		return nil, err
	}
	msgs, err := nl.commands.Execute(msg, nl.family.ID, netlink.Request)
	if err != nil {
		return nil, err
	}
	for _, m := range msgs {
		a, err := parseAttrs(m.Data)
		if err != nil {
			return nil, err
		}
		if t, ok := a.uint32(unix.NL80211_ATTR_IFTYPE); ok && t != unix.NL80211_IFTYPE_STATION {
			return nil, fmt.Errorf("interface type %d, want %d (station)", t, unix.NL80211_IFTYPE_STATION)
		}
		if b := a[unix.NL80211_ATTR_SSID]; len(b) > 0 {
			ssid = b
		}
	}
	return ssid, nil
}

// How long we wait for the kernel to end a connection that is not ours.
const (
	takeoverWait = 2 * time.Second
	takeoverPoll = 50 * time.Millisecond
	// takeoverSettle is how long the firmware gets to finish leaving,
	// once the kernel says that the connection is over.
	// brcmfmac's firmware is not done by then
	// (the Pi 4B's BCM4345/6, firmware 7.45.234):
	// a scan that starts at once does not report the channel it was on,
	// and the AP we just left would count as gone (3 of 3 scans).
	// After a second, it does (3 of 3).
	takeoverSettle = time.Second
)

// takeOver ends a connection of the interface that is not ours.
// Ours end with our socket, which owns them (see nl80211).
// A connection of a program that left the key handshakes to the firmware
// does not end with that program,
// and the kernel refuses to connect to another network meanwhile (EALREADY).
// wpa_supplicant disconnects when it meets that error
// (wpa_driver_nl80211_connect); we look before we scan.
//
// The kernel refuses if another program owns the connection:
// two supplicants on one interface would only disconnect each other.
func (nl *nl80211) takeOver(ctx context.Context) error {
	err := nl.command(unix.NL80211_CMD_DISCONNECT, func(ae *netlink.AttributeEncoder) {
		ae.Uint16(unix.NL80211_ATTR_REASON_CODE, reasonDeauthLeaving)
	})
	if err != nil {
		return fmt.Errorf("ending the interface's connection, which is not ours: %w", err)
	}
	// Until it is over: before, the kernel refuses to connect (EALREADY).
	deadline := time.Now().Add(takeoverWait)
	for {
		ssid, err := nl.checkStation()
		if err != nil {
			return err
		}
		if ssid == nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(takeoverSettle):
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the interface is still connected to %q, %v after we asked the kernel to disconnect", ssid, takeoverWait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(takeoverPoll):
		}
	}
}
