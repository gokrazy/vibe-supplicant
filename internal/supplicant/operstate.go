package supplicant

import (
	"encoding/binary"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// The operational state of an interface (RFC 2863;
// /sys/class/net/<interface>/operstate) tells others,
// e.g. systemd-networkd, whether the interface can carry traffic.
// The kernel says "up" once associated, before the 4-way handshake.
// Like wpa_supplicant, we put the interface in link mode dormant,
// in which the kernel says "dormant" instead,
// until we say "up": once the connection is authorized.
// Only then does networkd start DHCP,
// and IPv6 its duplicate address detection.

// From linux/if.h; golang.org/x/sys/unix does not have them.
const (
	linkModeDefault = 0
	linkModeDormant = 1

	operDormant = 5
	operUp      = 6
)

func setOperstate(ifindex int, linkMode, state uint8) error {
	c, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Execute(operstateMessage(ifindex, linkMode, state))
	return err
}

func operstateMessage(ifindex int, linkMode, state uint8) netlink.Message {
	// struct ifinfomsg: family, padding, type, index, flags, change.
	b := make([]byte, 16)
	b[0] = unix.AF_UNSPEC
	binary.NativeEndian.PutUint32(b[4:], uint32(ifindex))
	ae := netlink.NewAttributeEncoder()
	ae.Uint8(unix.IFLA_LINKMODE, linkMode)
	ae.Uint8(unix.IFLA_OPERSTATE, state)
	attrs, _ := ae.Encode() // no nested attributes: cannot fail
	return netlink.Message{
		Header: netlink.Header{Type: unix.RTM_SETLINK, Flags: netlink.Request | netlink.Acknowledge},
		Data:   append(b, attrs...),
	}
}
