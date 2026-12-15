package supplicant

// rsne is our RSN element (IEEE 802.11-2020, 9.4.2.24).
// It goes into the association request and into message 2/4,
// and says what we want to use: WPA2-PSK with CCMP, and nothing else.
var rsne = []byte{
	48, 20, // element ID, length
	1, 0, // version 1
	0x00, 0x0f, 0xac, 4, // group cipher: CCMP
	1, 0, 0x00, 0x0f, 0xac, 4, // 1 pairwise cipher: CCMP
	1, 0, 0x00, 0x0f, 0xac, 2, // 1 AKM: PSK
	0, 0, // capabilities: none
}
