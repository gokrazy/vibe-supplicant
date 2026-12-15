package supplicant

import "iter"

// element is the unit in which management frames and EAPOL key data
// carry information: an ID, a length and that many bytes.
type element struct {
	id   byte
	body []byte
	raw  []byte // with ID and length
}

const (
	elemSSID   = 0
	elemRSN    = 48
	elemVendor = 0xdd
)

// elements iterates over the elements in b. A truncated element ends the list.
func elements(b []byte) iter.Seq[element] {
	return func(yield func(element) bool) {
		for len(b) >= 2 && len(b) >= 2+int(b[1]) {
			n := 2 + int(b[1])
			if !yield(element{id: b[0], body: b[2:n], raw: b[:n]}) {
				return
			}
			b = b[n:]
		}
	}
}
