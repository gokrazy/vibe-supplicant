package supplicant

import "net"

// Status is the progress of a connection attempt (see Config.Status).
type Status struct {
	// State is one of the State constants.
	State string
	// BSSID is the AP, once chosen.
	BSSID net.HardwareAddr
	// AKM is the suite selector of the AKM negotiated with the AP,
	// once chosen (0: none, with an open network).
	AKM uint32
	// With StateDisconnected: why the attempt or the connection ended,
	// and whether the AP seems to have other credentials than ours
	// (a wrong passphrase or password).
	Err         error
	Credentials bool
}

// The states have the names that wpa_supplicant uses (wpa_supplicant_state_txt),
// which programs written for it expect.
const (
	StateDisconnected   = "disconnected"
	StateScanning       = "scanning"
	StateAuthenticating = "authenticating" // SAE
	StateAssociating    = "associating"
	StateAssociated     = "associated" // EAP runs in this state
	StateFourWay        = "4way_handshake"
	StateCompleted      = "completed"
)
