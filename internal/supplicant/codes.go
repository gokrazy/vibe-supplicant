package supplicant

import "fmt"

// reasonCode is the reason of a deauthentication or disassociation
// (IEEE 802.11-2020, table 9-49).
type reasonCode uint16

const (
	reasonUnspecified          = 1
	reasonDeauthLeaving        = 3
	reasonClass2FromNonauth    = 6
	reasonClass3FromNonassoc   = 7
	reason4WayHandshakeTimeout = 15
	reasonIEIn4WayDiffers      = 17
	reasonInvalidGroupCipher   = 18
	reasonInvalidPairwise      = 19
	reason8021XAuthFailed      = 23
)

var reasonNames = map[uint16]string{
	reasonUnspecified:          "unspecified",
	2:                          "previous authentication no longer valid",
	reasonDeauthLeaving:        "the sender is leaving the network",
	4:                          "inactivity",
	5:                          "the AP has too many stations",
	6:                          "frame from a station that is not authenticated",
	7:                          "frame from a station that is not associated",
	8:                          "the sender is leaving the BSS",
	14:                         "message integrity check failed",
	reason4WayHandshakeTimeout: "4-way handshake timed out",
	16:                         "group key handshake timed out",
	reasonIEIn4WayDiffers:      "element in the 4-way handshake differs from the one in the beacon",
	reasonInvalidGroupCipher:   "invalid group cipher",
	reasonInvalidPairwise:      "invalid pairwise cipher",
	reason8021XAuthFailed:      "802.1X authentication failed",
	20:                         "invalid AKM",
	34:                         "too many frames not acknowledged",
}

func (r reasonCode) String() string { return describe(uint16(r), reasonNames) }

// statusCode is the status of an authentication or association response
// (IEEE 802.11-2020, table 9-50).
type statusCode uint16

const statusSuccess = 0

var statusNames = map[uint16]string{
	1:  "unspecified failure",
	10: "cannot support all requested capabilities",
	12: "association denied",
	13: "authentication algorithm not supported",
	17: "the AP has too many stations",
	30: "refused temporarily, try again later",
	31: "management frame protection policy violation",
	// What APs that steer clients to another band answer, among others.
	37: "request declined",
	40: "invalid element",
	41: "invalid group cipher",
	42: "invalid pairwise cipher",
	43: "invalid AKM",
	72: "invalid RSN element capabilities",
}

func (c statusCode) String() string { return describe(uint16(c), statusNames) }

func describe(code uint16, names map[uint16]string) string {
	if name, ok := names[code]; ok {
		return fmt.Sprintf("%d (%s)", code, name)
	}
	return fmt.Sprintf("%d", code)
}
