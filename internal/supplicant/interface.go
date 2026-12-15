package supplicant

import (
	"errors"
	"fmt"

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
func (nl *nl80211) checkStation() error {
	msg, err := nl.message(unix.NL80211_CMD_GET_INTERFACE, nil)
	if err != nil {
		return err
	}
	msgs, err := nl.commands.Execute(msg, nl.family.ID, netlink.Request)
	if err != nil {
		return err
	}
	for _, m := range msgs {
		a, err := parseAttrs(m.Data)
		if err != nil {
			return err
		}
		if t, ok := a.uint32(unix.NL80211_ATTR_IFTYPE); ok && t != unix.NL80211_IFTYPE_STATION {
			return fmt.Errorf("interface type %d, want %d (station)", t, unix.NL80211_IFTYPE_STATION)
		}
	}
	return nil
}
