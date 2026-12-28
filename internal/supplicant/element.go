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
	elemDSSS   = 3 // DSSS Parameter Set: the channel of an AP on 2.4 GHz
	elemRSN    = 48
	elemVendor = 0xdd
)

// nextElement splits the first element off b, and reports whether there is one.
func nextElement(b []byte) (e element, rest []byte, ok bool) {
	if len(b) < 2 || len(b) < 2+int(b[1]) {
		return element{}, nil, false
	}
	n := 2 + int(b[1])
	return element{id: b[0], body: b[2:n], raw: b[:n]}, b[n:], true
}

// elements iterates over the elements in b. A truncated element ends the list.
func elements(b []byte) iter.Seq[element] {
	return func(yield func(element) bool) {
		for {
			e, rest, ok := nextElement(b)
			if !ok || !yield(e) {
				return
			}
			b = rest
		}
	}
}
