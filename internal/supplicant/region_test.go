package supplicant

import (
	"encoding/hex"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRegionMessages(t *testing.T) {
	msgs := regionMessages("CH")
	if len(msgs) != 2 || msgs[0].Header.Command != unix.NL80211_CMD_RELOAD_REGDB || msgs[1].Header.Command != unix.NL80211_CMD_REQ_SET_REG {
		t.Fatalf("regionMessages() = %+v, want a reload of the database, then the region", msgs)
	}
	// NL80211_ATTR_REG_ALPHA2 "CH", NL80211_ATTR_USER_REG_HINT_TYPE user.
	const want = "07002100434800000800" + "9a0000000000"
	if got := hex.EncodeToString(msgs[1].Data); got != want {
		t.Errorf("region message: %s, want %s", got, want)
	}
}
