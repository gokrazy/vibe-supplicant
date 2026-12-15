package supplicant

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"net"
	"time"

	"github.com/gokrazy/vibe-supplicant/internal/eap"
)

// PMKSA caching (IEEE 802.11-2020, 12.6.10.3):
// after an EAP authentication, the AP and we keep the PMK,
// under a name (the PMKID).
// The next time we associate,
// we name it in the RSN element of our association request,
// and an AP that still has it skips EAP
// and starts the 4-way handshake with it right away:
// one round trip instead of a dozen to the RADIUS server,
// which with eduroam may be on another continent.
// An AP that does not have it starts EAP as if we had named none.
//
// With opportunistic key caching
// (OKC: not in the standard, but in most enterprise WiFi systems,
// and in hostapd with okc=1),
// the APs of a network share the PMKs.
// So we name ours, under the PMKID for that AP, to any AP of the network.
//
// We keep one PMK, the last one, in memory only:
// a PMK is as good as the credentials until it expires.

// pmksaLifetime is how long we use a PMK,
// like wpa_supplicant's and hostapd's default (dot11RSNAConfigPMKLifetime).
// The AP may forget it earlier, and then starts EAP.
const pmksaLifetime = 12 * time.Hour

// pmksa is a PMK from EAP,
// as the AP that we authenticated through keeps it.
type pmksa struct {
	pmk     []byte
	akm     *akm
	aa      net.HardwareAddr // the AP through which we authenticated
	expires time.Time
	// recheck is the server certificate that EAP accepted
	// while the clock was wrong (nil: it was right).
	// Once the clock is right, the PMK is good
	// only if the certificate is valid then.
	recheck *eap.Recheck
}

// usable reports whether we can name the PMK to an AP of the network.
func (p *pmksa) usable(a *akm, now time.Time) bool {
	if p == nil || p.akm != a || !now.Before(p.expires) {
		return false
	}
	if p.recheck != nil {
		if done, err := p.recheck.Check(now); done && err != nil {
			return false
		}
	}
	return true
}

// pmkid returns the name of a PMK between an AP and a station
// (IEEE 802.11-2020, 12.7.1.3).
func pmkid(a *akm, pmk []byte, aa, spa net.HardwareAddr) [pmkidLen]byte {
	h := sha1.New
	if a == akm8021XSHA256 {
		h = sha256.New
	}
	mac := hmac.New(h, pmk)
	mac.Write([]byte("PMK Name"))
	mac.Write(aa)
	mac.Write(spa)
	return [pmkidLen]byte(mac.Sum(nil))
}

// withPMKID returns our elements, the RSN element first,
// with id in the RSN element's list of PMKIDs.
func withPMKID(own []byte, id [pmkidLen]byte) []byte {
	n := 2 + int(own[1])
	ri, err := parseRSNE(own[:n])
	if err != nil {
		panic(err) // we built it
	}
	return append(marshalRSNE(ri, id), own[n:]...)
}
