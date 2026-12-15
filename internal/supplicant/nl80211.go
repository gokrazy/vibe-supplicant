package supplicant

import (
	"encoding/binary"
	"net"
)

// attrs holds the top-level attributes of a netlink message, by type.
// The values are copies.
type attrs map[uint16][]byte

func (a attrs) uint16(typ uint16) (uint16, bool) {
	if v, ok := a[typ]; ok && len(v) == 2 {
		return binary.NativeEndian.Uint16(v), true
	}
	return 0, false
}

// event is something that happened on the connection:
// an nl80211 notification (cmd and attrs),
// or an EAPOL frame (frame and from).
type event struct {
	cmd   uint8
	attrs attrs
	frame []byte
	from  net.HardwareAddr
	err   error // no more events will follow
}
