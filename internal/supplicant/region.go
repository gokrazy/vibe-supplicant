package supplicant

import (
	"fmt"

	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// SetRegion tells the kernel in which country the radios are
// (ISO 3166-1 alpha-2, or "00" for anywhere: the rules that hold worldwide).
// The country decides the channels and the transmit power they may use.
//
// The kernel reads the rules from /lib/firmware/regulatory.db
// when its WiFi subsystem starts, which on gokrazy is before the root file
// system is there: we have it read the file again first.
func SetRegion(alpha2 string) error {
	c, err := genetlink.Dial(nil)
	if err != nil {
		return err
	}
	defer c.Close()
	family, err := c.GetFamily("nl80211")
	if err != nil {
		return err
	}
	for _, m := range regionMessages(alpha2) {
		m.Header.Version = family.Version
		if _, err := c.Execute(m, family.ID, netlink.Request|netlink.Acknowledge); err != nil {
			return fmt.Errorf("regulatory region %s: %w", alpha2, err)
		}
	}
	return nil
}

func regionMessages(alpha2 string) []genetlink.Message {
	ae := netlink.NewAttributeEncoder()
	ae.String(unix.NL80211_ATTR_REG_ALPHA2, alpha2)
	ae.Uint32(unix.NL80211_ATTR_USER_REG_HINT_TYPE, unix.NL80211_USER_REG_HINT_USER)
	data, _ := ae.Encode() // no nested attributes: cannot fail
	return []genetlink.Message{
		{Header: genetlink.Header{Command: unix.NL80211_CMD_RELOAD_REGDB}},
		{Header: genetlink.Header{Command: unix.NL80211_CMD_REQ_SET_REG}, Data: data},
	}
}
