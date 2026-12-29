package supplicant

import (
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// labor is the division of labor between the driver and us,
// decided once per connection attempt
// from what the driver reports and what the configuration asks for.
// It is the one place that asks which kind of driver we have:
// the rest of the package asks it who does what.
//
// Linux WiFi drivers come in two kinds.
// With mac80211 drivers ("SoftMAC"), the kernel authenticates and associates,
// and everything else is ours.
// With FullMAC drivers (brcmfmac, the Raspberry Pi's),
// the WiFi chip's firmware joins the network in one operation.
// It builds the association request,
// and protects and checks management frames itself.
// It may also do SAE and the key handshakes, or have us do SAE for it.
type labor struct {
	firmwareJoins    bool // FullMAC
	eapolOverNL80211 bool // EAPOL frames come and go as nl80211 messages, not on a packet socket
	noPTKRekey       bool // see handshake.noPTKRekey
	beaconProt       bool // see handshake.beaconProt
	saQueryErr       error
	btmErr           error
	// sae is how SAE runs with this driver. noSAE says why it does not.
	sae   saeWay
	noSAE string
	mlo   bool // we join AP MLDs over several links (see mlo.go)
}

// saeWay is how SAE runs with a driver.
type saeWay uint8

const (
	saeNone saeWay = iota
	// mac80211: we authenticate with SAE, then associate.
	saeByUs
	// FullMAC: given the password, the firmware does SAE
	// and the key handshakes (negotiation.offload).
	saeInFirmware
	// FullMAC: the firmware joins and asks us to do SAE with the AP
	// in between (negotiation.external).
	// The key handshakes are ours, as with WPA2.
	saeForFirmware
)

// hashToElement reports whether we can derive SAE's password element
// by hash to element.
// With SAE in firmware, the firmware chooses,
// and brcmfmac does not even send our RSN element
// (it only reads from it whether to protect management frames):
// we claim nothing in an RSN extension element.
//
// With SAE for the firmware, we hunt and peck:
// the Pi Zero 2 W's 43430b0 (firmware 9.88.4.77) ends the attempt
// when the AP's commit says hash to element (status 126),
// instead of passing the commit to us.
func (w saeWay) hashToElement() bool { return w == saeByUs }

func newLabor(w *wiphyInfo, nl *nl80211, cfg Config) labor {
	l := labor{
		firmwareJoins:    !w.softMAC(),
		eapolOverNL80211: w.features.has(unix.NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211),
		noPTKRekey:       cfg.NoPTKRekey || !w.features.has(unix.NL80211_EXT_FEATURE_CAN_REPLACE_PTK0),
		beaconProt:       w.checksBeacons() && !cfg.NoBeaconProtection,
		saQueryErr:       nl.saQueryErr,
		btmErr:           nl.btmErr,
	}
	switch {
	case w.canSAE():
		l.sae = saeByUs
	case w.canSAEOffload():
		l.sae = saeInFirmware
	case w.canSAEForFirmware() && nl.saeFramesErr == nil:
		l.sae = saeForFirmware
	case w.canSAEForFirmware():
		l.noSAE = fmt.Sprintf("the driver lets us do SAE for its firmware, but does not pass us the AP's SAE frames: %v", nl.saeFramesErr)
	case l.firmwareJoins:
		l.noSAE = "the driver authenticates in its firmware, which neither does SAE nor lets us do it"
	default:
		l.noSAE = "the driver does not support it"
	}
	l.mlo = w.mlo && l.sae == saeByUs
	switch cfg.EAPOLTransport {
	case "nl80211":
		l.eapolOverNL80211 = true
	case "packet":
		l.eapolOverNL80211 = false
	}
	return l
}

// mfpOptional reports whether we use management frame protection
// whenever the AP can do it, rather than only when it requires it.
// Not where the firmware joins:
// it then has to protect and check the frames,
// and we leave that to firmware only where the network insists.
func (l labor) mfpOptional() bool { return !l.firmwareJoins }

// rsnOverriding reports whether we use an AP's RSN override elements
// (see negotiateWith).
// Not where the firmware joins.
// brcmfmac would carry our RSN Selection element
// into the association request,
// but the firmware of the 43430b0, asked for SAE by us with an AP
// whose RSN element offers only PSK (and SAE in RSN Override),
// transmits nothing at all and reports status 16.
// With PSK, the RSN element is what we would use anyway.
func (l labor) rsnOverriding() bool { return !l.firmwareJoins }

// asksSAQuery reports whether we can ask the AP by SA Query (see saquery.go):
// whether its responses reach us, and whether our requests go out.
// They do not where the firmware joins:
// brcmfmac accepts them without an error and sends nothing,
// so every query of an AP that knows us would end the connection.
// That firmware does SA Query itself.
func (l labor) asksSAQuery() bool { return l.saQueryErr == nil && !l.firmwareJoins }

// roams reports whether we roam (see roam.go).
// A firmware that joins roams on its own.
func (l labor) roams() bool { return !l.firmwareJoins }

// answersBTM reports whether we answer the AP's BTM requests (see btm.go),
// and tell the AP so in the association request:
// where we roam, and the kernel passes the requests to us.
func (l labor) answersBTM() bool { return l.roams() && l.btmErr == nil }

// cachesPMKs reports whether we offer the AP a cached PMK (see pmksa.go).
// A firmware that joins builds its own association request,
// and has its own cache (NL80211_CMD_SET_PMKSA), which we leave alone.
func (l labor) cachesPMKs() bool { return !l.firmwareJoins }

// eapolOnPacketSocket reports whether the AP's EAPOL frames reach us
// on a packet socket on the interface, rather than as nl80211 messages,
// or not at all: with SAE in firmware, the firmware does the key handshakes.
func (l labor) eapolOnPacketSocket(n *negotiation) bool {
	return !l.eapolOverNL80211 && !n.offload
}

// stationCheck is how often a session asks the driver
// whether we are still associated (0: never, see session.checkStation):
// only where the firmware joins,
// and can therefore drop the association without the kernel knowing.
func (l labor) stationCheck() time.Duration {
	if l.firmwareJoins {
		return stationCheckInterval
	}
	return 0
}

// probesAP reports whether we send the AP a frame every apProbeInterval
// (see session.sendAPProbe): where the firmware joins,
// because brcmfmac does not probe an AP it has not heard from.
// mac80211 does. We probe with it only when told to exchange EAPOL frames
// as brcmfmac needs it (Config.EAPOLTransport "packet"), which is for testing.
//
// With management frame protection,
// the AP's answer to the probe is unprotected, and no event tells us of it.
// The firmware then asks the AP itself (SA Query), gets no answer,
// and drops the association without a word: stationCheck finds that.
func (l labor) probesAP() bool { return l.firmwareJoins || !l.eapolOverNL80211 }

// Driver is what the driver of an interface lets us do,
// for programs that offer only the networks we can join.
type Driver struct {
	SAE bool // WPA3-Personal
	MFP bool // management frame protection
	// RandomScanAddr: scans come from a random address
	// while not connected (see Scanner).
	RandomScanAddr bool
}

// QueryDriver asks the kernel about the driver of the interface ifname.
func QueryDriver(ifname string) (*Driver, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, err
	}
	nl, err := dialNL80211(ifi.Index)
	if err != nil {
		return nil, err
	}
	defer nl.close()
	w, err := nl.wiphy()
	if err != nil {
		return nil, err
	}
	return &Driver{
		SAE:            w.canSAE() || w.canSAEOffload() || w.canSAEForFirmware(),
		MFP:            w.canMFP(),
		RandomScanAddr: w.canRandomizeScanAddr(),
	}, nil
}
