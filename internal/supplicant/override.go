package supplicant

import (
	"encoding/binary"
	"fmt"
)

// RSN overriding (Wi-Fi Alliance, WPA3 specification 3.4, section 4)
// lets an AP offer other choices than those of its RSN element,
// in vendor elements that older stations ignore.
// Wi-Fi 7 APs offer WPA3 with SAE-EXT-KEY and GCMP-256 like that,
// next to an RSN element with only WPA2, or WPA3 with SAE and CCMP:
// some older stations refuse to join an AP
// whose RSN element lists something they do not know.
//
// Each of the vendor elements has, after its selector,
// the body of the element it overrides.
const (
	selectorRSNOverride  = 0x506f9a29
	selectorRSNOverride2 = 0x506f9a2a
	selectorRSNXOverride = 0x506f9a2b
	selectorRSNSelection = 0x506f9a2c
)

// What a station chose, in its RSN Selection element.
const (
	rsnSelectionRSNE      = 0
	rsnSelectionOverride  = 1
	rsnSelectionOverride2 = 2
)

// snonceCookie ends the SNonce of a station that uses RSN overriding
// (the Wi-Fi Alliance's OUI and 0x000029).
// hostapd refuses an RSN Selection element in message 2/4 without it,
// and repeats its override elements in message 3/4 only with it
// (see handshake.checkRSNEs).
var snonceCookie = []byte{0x50, 0x6f, 0x9a, 0x00, 0x00, 0x29}

// overrides are the RSN override elements of an AP,
// as it sent them (nil: none).
type overrides struct {
	rsne, rsne2, rsnxe []byte
}

// add takes e if it is an RSN override element.
func (o *overrides) add(e element) error {
	if e.id != elemVendor || len(e.body) < 4 {
		return nil
	}
	var slot *[]byte
	selector := binary.BigEndian.Uint32(e.body)
	switch selector {
	case selectorRSNOverride:
		slot = &o.rsne
	case selectorRSNOverride2:
		slot = &o.rsne2
	case selectorRSNXOverride:
		slot = &o.rsnxe
	default:
		return nil
	}
	if *slot != nil {
		return fmt.Errorf("more than one RSN override element %08x", selector)
	}
	*slot = e.raw
	return nil
}

// overrideElement turns an RSN override element
// into the element with ID id that it overrides.
func overrideElement(id byte, vendor []byte) []byte {
	body := vendor[2+4:]
	return append([]byte{id, byte(len(body))}, body...)
}

// rsnSelectionElement is how a station says which of the AP's offers it took.
// It follows our RSN element (and extension element)
// in the association request and in message 2/4.
func rsnSelectionElement(selection byte) []byte {
	b := binary.BigEndian.AppendUint32([]byte{elemVendor, 4 + 1}, selectorRSNSelection)
	return append(b, selection)
}

// variant is one of an AP's offers.
type variant struct {
	selection   byte
	rsne, rsnxe []byte
}

// variants are the offers of b, the one we prefer first:
// RSN Override 2, RSN Override, and the RSN element,
// which is wpa_supplicant's order (wpa_bss_get_rsne).
// The RSNX Override element goes with the overrides, not with the RSN element.
func (b *bss) variants() []variant {
	rsnxe := b.rsnxe
	if o := b.overrides.rsnxe; o != nil {
		rsnxe = overrideElement(elemRSNX, o)
	}
	var vs []variant
	if o := b.overrides.rsne2; o != nil {
		vs = append(vs, variant{rsnSelectionOverride2, overrideElement(elemRSN, o), rsnxe})
	}
	if o := b.overrides.rsne; o != nil {
		vs = append(vs, variant{rsnSelectionOverride, overrideElement(elemRSN, o), rsnxe})
	}
	return append(vs, variant{rsnSelectionRSNE, b.rsnes[0], b.rsnxe})
}
