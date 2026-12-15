package supplicant

import (
	"encoding/binary"
	"net"

	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	cipherCCMP = 0x000fac04 // suite selectors: OUI 00-0F-AC (IEEE 802.11) and a number
	akmPSK     = 0x000fac02
)

// nl80211 talks to the kernel's WiFi configuration interface
// (generic netlink family "nl80211") for one network interface.
// It uses two sockets,
// so that the answers to commands cannot get mixed up with events.
type nl80211 struct {
	family   genetlink.Family
	ifindex  uint32
	events   *genetlink.Conn
	commands *genetlink.Conn
}

func dialNL80211(ifindex int) (*nl80211, error) {
	nl := &nl80211{ifindex: uint32(ifindex)}
	var err error
	if nl.events, err = genetlink.Dial(nil); err != nil {
		return nil, err
	}
	if nl.commands, err = genetlink.Dial(nil); err != nil {
		nl.events.Close()
		return nil, err
	}
	if nl.family, err = nl.commands.GetFamily("nl80211"); err != nil {
		nl.close()
		return nil, err
	}
	// With extended acknowledgements,
	// the kernel says what it does not like about a command, not just EINVAL.
	nl.commands.SetOption(netlink.ExtendedAcknowledge, true)
	for _, g := range nl.family.Groups {
		if g.Name != "mlme" { // connected, disconnected
			continue
		}
		if err := nl.events.JoinGroup(g.ID); err != nil {
			nl.close()
			return nil, err
		}
	}
	return nl, nil
}

// close makes forwardEvents return.
func (nl *nl80211) close() {
	nl.events.Close()
	nl.commands.Close()
}

// command executes cmd for our interface
// and waits for the kernel's acknowledgement.
func (nl *nl80211) command(cmd uint8, encode func(ae *netlink.AttributeEncoder)) error {
	ae := netlink.NewAttributeEncoder()
	ae.Uint32(unix.NL80211_ATTR_IFINDEX, nl.ifindex)
	encode(ae)
	data, err := ae.Encode()
	if err != nil {
		return err
	}
	_, err = nl.commands.Execute(genetlink.Message{
		Header: genetlink.Header{Command: cmd, Version: nl.family.Version},
		Data:   data,
	}, nl.family.ID, netlink.Request|netlink.Acknowledge)
	return err
}

// attrs holds the top-level attributes of a netlink message, by type.
// The values are copies.
type attrs map[uint16][]byte

func parseAttrs(b []byte) (attrs, error) {
	list, err := netlink.UnmarshalAttributes(b)
	if err != nil {
		return nil, err
	}
	m := make(attrs)
	for _, a := range list {
		m[a.Type&^(unix.NLA_F_NESTED|unix.NLA_F_NET_BYTEORDER)] = a.Data
	}
	return m, nil
}

func (a attrs) uint16(typ uint16) (uint16, bool) {
	if v, ok := a[typ]; ok && len(v) == 2 {
		return binary.NativeEndian.Uint16(v), true
	}
	return 0, false
}

func (a attrs) uint32(typ uint16) (uint32, bool) {
	if v, ok := a[typ]; ok && len(v) == 4 {
		return binary.NativeEndian.Uint32(v), true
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

// forwardEvents sends the notifications for our interface to ch
// until done is closed or reading fails.
func (nl *nl80211) forwardEvents(ch chan<- event, done <-chan struct{}) {
	send := func(ev event) bool {
		select {
		case ch <- ev:
			return true
		case <-done:
			return false
		}
	}
	for {
		msgs, _, err := nl.events.Receive()
		if err != nil {
			send(event{err: err})
			return
		}
		for _, m := range msgs {
			if ev, ok := eventFromMessage(m, nl.ifindex); ok && !send(ev) {
				return
			}
		}
	}
}

// eventFromMessage returns the event for a notification,
// and false if it is not for interface ifindex.
func eventFromMessage(m genetlink.Message, ifindex uint32) (event, bool) {
	a, err := parseAttrs(m.Data)
	if err != nil {
		return event{}, false
	}
	if i, ok := a.uint32(unix.NL80211_ATTR_IFINDEX); !ok || i != ifindex {
		return event{}, false
	}
	return event{cmd: m.Header.Command, attrs: a}, true
}

// connect asks the kernel (or the WiFi chip's firmware) to find an AP,
// authenticate ("open system": a formality) and associate.
// The result is an NL80211_CMD_CONNECT event.
func (nl *nl80211) connect(ssid []byte, rsne []byte) error {
	return nl.command(unix.NL80211_CMD_CONNECT, func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.NL80211_ATTR_SSID, ssid)
		ae.Uint32(unix.NL80211_ATTR_AUTH_TYPE, unix.NL80211_AUTHTYPE_OPEN_SYSTEM)
		ae.Flag(unix.NL80211_ATTR_PRIVACY, true)
		ae.Uint32(unix.NL80211_ATTR_WPA_VERSIONS, unix.NL80211_WPA_VERSION_2)
		ae.Uint32(unix.NL80211_ATTR_CIPHER_SUITES_PAIRWISE, cipherCCMP)
		ae.Uint32(unix.NL80211_ATTR_CIPHER_SUITE_GROUP, cipherCCMP)
		ae.Uint32(unix.NL80211_ATTR_AKM_SUITES, akmPSK)
		ae.Bytes(unix.NL80211_ATTR_IE, rsne)
		// Until we say otherwise (authorize), let only EAPOL frames pass.
		ae.Flag(unix.NL80211_ATTR_CONTROL_PORT, true)
	})
}

// disconnect deauthenticates from the AP.
// The kernel confirms with an NL80211_CMD_DISCONNECT event.
func (nl *nl80211) disconnect(reason uint16) error {
	return nl.command(unix.NL80211_CMD_DISCONNECT, func(ae *netlink.AttributeEncoder) {
		ae.Uint16(unix.NL80211_ATTR_REASON_CODE, reason)
	})
}

// installPairwiseKey hands the kernel the key
// with which it encrypts and decrypts the frames between us and the AP
// (or has the WiFi chip do it).
func (nl *nl80211) installPairwiseKey(ap net.HardwareAddr, tk []byte) error {
	return nl.command(unix.NL80211_CMD_NEW_KEY, func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.NL80211_ATTR_MAC, ap)
		ae.Nested(unix.NL80211_ATTR_KEY, func(ae *netlink.AttributeEncoder) error {
			ae.Uint32(unix.NL80211_KEY_TYPE, unix.NL80211_KEYTYPE_PAIRWISE)
			ae.Uint32(unix.NL80211_KEY_CIPHER, cipherCCMP)
			ae.Uint8(unix.NL80211_KEY_IDX, 0)
			ae.Bytes(unix.NL80211_KEY_DATA, tk)
			return nil
		})
	})
}

// installGroupKey hands the kernel the key
// with which the AP encrypts broadcast frames.
// Stations only receive with it:
// our own broadcast frames go to the AP, under the pairwise key.
func (nl *nl80211) installGroupKey(g *groupKey) error {
	return nl.command(unix.NL80211_CMD_NEW_KEY, func(ae *netlink.AttributeEncoder) {
		ae.Nested(unix.NL80211_ATTR_KEY, func(ae *netlink.AttributeEncoder) error {
			ae.Uint32(unix.NL80211_KEY_TYPE, unix.NL80211_KEYTYPE_GROUP)
			ae.Uint32(unix.NL80211_KEY_CIPHER, cipherCCMP)
			ae.Uint8(unix.NL80211_KEY_IDX, g.index)
			ae.Bytes(unix.NL80211_KEY_DATA, g.key)
			// Frames with a lower packet number are replays.
			ae.Bytes(unix.NL80211_KEY_SEQ, g.rsc[:])
			return nil
		})
	})
}

// authorize opens the connection for all frames, not just EAPOL.
func (nl *nl80211) authorize(ap net.HardwareAddr) error {
	// struct nl80211_sta_flag_update { __u32 mask; __u32 set; }
	const authorized = 1 << unix.NL80211_STA_FLAG_AUTHORIZED
	flags := binary.NativeEndian.AppendUint32(nil, authorized)
	flags = binary.NativeEndian.AppendUint32(flags, authorized)
	return nl.command(unix.NL80211_CMD_SET_STATION, func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.NL80211_ATTR_MAC, ap)
		ae.Bytes(unix.NL80211_ATTR_STA_FLAGS2, flags)
	})
}
