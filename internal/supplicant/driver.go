package supplicant

import "golang.org/x/sys/unix"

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
type labor struct {
	firmwareJoins    bool // FullMAC
	eapolOverNL80211 bool // EAPOL frames come and go as nl80211 messages, not on a packet socket
	noPTKRekey       bool // see handshake.noPTKRekey
	saQueryErr       error
	// sae: we can authenticate with SAE. noSAE says why not.
	sae   bool
	noSAE string
}

func newLabor(w *wiphyInfo, nl *nl80211, cfg Config) labor {
	l := labor{
		firmwareJoins:    !w.softMAC(),
		eapolOverNL80211: w.features.has(unix.NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211),
		noPTKRekey:       cfg.NoPTKRekey || !w.features.has(unix.NL80211_EXT_FEATURE_CAN_REPLACE_PTK0),
		saQueryErr:       nl.saQueryErr,
	}
	switch {
	case w.canSAE():
		l.sae = true
	case l.firmwareJoins:
		l.noSAE = "the driver authenticates in its firmware"
	default:
		l.noSAE = "the driver does not support it"
	}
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

// asksSAQuery reports whether we can ask the AP by SA Query (see saquery.go):
// whether its responses reach us, and whether our requests go out.
// They do not where the firmware joins:
// brcmfmac accepts them without an error and sends nothing,
// so every query of an AP that knows us would end the connection.
// That firmware does SA Query itself.
func (l labor) asksSAQuery() bool { return l.saQueryErr == nil && !l.firmwareJoins }
