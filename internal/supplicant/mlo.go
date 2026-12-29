package supplicant

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// Multi-Link Operation (MLO, IEEE 802.11be, Wi-Fi 7):
// one connection over several links, each on a channel of its own.
//
// An AP that does it is a multi-link device (AP MLD):
// one AP per link, each with its own BSSID, beacon and group keys,
// and an address for all of them together, the MLD address.
// We authenticate with SAE on one link, associate for several,
// and do one 4-way handshake: SAE and the PTK are between the MLD addresses,
// and the kernel translates the addresses of frames,
// so that the MLD address is the AP's for all of the session.
// Per link, there are the group keys,
// and the RSN elements that message 3/4 repeats.
//
// The kernel adds the Multi-Link elements to the frames we send,
// chooses our address on each link,
// and decides which link carries a frame.

// mld says of which AP MLD an AP is part.
type mld struct {
	addr net.HardwareAddr
	link uint8 // the AP's link ID
}

const (
	elemExtension    = 255
	extMultiLink     = 107
	multiLinkType    = 7      // mask: the type in the Multi-Link Control field (0: Basic)
	multiLinkHasLink = 1 << 4 // the common info has the link ID
	maxLinkID        = 14     // 15 is reserved
)

// parseMLD parses the start of a Basic Multi-Link element
// (IEEE 802.11be, 9.4.2.321) in a beacon or probe response:
// the Multi-Link Control field, the length of the common info,
// the MLD address and the link ID.
// It returns nil if e is something else.
func parseMLD(e element) *mld {
	const minLen = 1 + 2 + 1 + 6 + 1
	if e.id != elemExtension || len(e.body) < minLen || e.body[0] != extMultiLink {
		return nil
	}
	control := binary.LittleEndian.Uint16(e.body[1:])
	m := &mld{addr: net.HardwareAddr(e.body[4:10]), link: e.body[10] & 0xf}
	if control&multiLinkType != 0 || control&multiLinkHasLink == 0 || m.link > maxLinkID {
		return nil
	}
	return m
}

// Neighbor AP Information in a Reduced Neighbor Report element
// (IEEE 802.11be, 9.4.2.168).
const (
	elemReducedNeighborReport = 201
	// Each AP's entry ends with the MLD Parameters
	// if it has one of these lengths, or is longer than the second:
	// offset (1), BSSID (6), MLD Parameters (3); or with
	// short SSID (4), BSS Parameters (1) and 20 MHz PSD (1) before those.
	rnrMLDLen, rnrFullLen = 10, 16
)

// siblingLinks returns the link IDs (as a bit mask)
// of the other links of the AP MLD
// that an AP's Reduced Neighbor Report element lists:
// those with the MLD ID 0, which is the AP's own MLD.
func siblingLinks(e element) uint16 {
	var links uint16
	for b := e.body; len(b) >= 4; {
		// TBTT Information Header: type (bits 0 and 1), count - 1 (4 to 7), length (8 to 15).
		// Then the operating class, the channel, and the entries.
		count, size, typ := int(b[0]>>4)+1, int(b[1]), b[0]&3
		b = b[4:]
		if len(b) < count*size {
			break
		}
		entries := b[:count*size]
		b = b[count*size:]
		params := size - 3
		switch {
		case typ != 0:
			continue
		case size > rnrFullLen:
			params = rnrFullLen - 3
		case size != rnrMLDLen && size != rnrFullLen:
			continue
		}
		for ; len(entries) > 0; entries = entries[size:] {
			id, link := entries[params], entries[params+1]&0xf
			if id == 0 && link <= maxLinkID {
				links |= 1 << link
			}
		}
	}
	return links
}

// missingLinks returns how many links of the AP MLD that we would join
// (0: without MLO) the scan did not find, or we cannot use.
func (c *candidate) missingLinks() int {
	if c.links == nil {
		return 0
	}
	missing := c.siblings
	for _, b := range c.links {
		missing &^= 1 << b.mld.link
	}
	return bits.OnesCount16(missing)
}

// addr is the address by which we know the AP:
// its BSSID, or if we use it as part of an AP MLD (asMLD), that one's.
func (b *bss) addr(asMLD bool) net.HardwareAddr {
	if asMLD && b.mld != nil {
		return b.mld.addr
	}
	return b.bssid
}

// addr is the address of the AP as a session with it knows it.
func (c *candidate) addr() net.HardwareAddr { return c.bss.addr(c.links != nil) }

// linksWith returns the links on which to join the AP MLD of best:
// best itself first, on which we authenticate, then those among cands.
//
// The association request has one RSN element for all links.
// So a link counts only if we would send the same one to its AP alone:
// what we use with best is then no weaker than what we would use there.
func linksWith(best *candidate, cands []*candidate) []*bss {
	links := []*bss{best.bss}
	for _, c := range cands {
		if c.mld == nil || !bytes.Equal(c.mld.addr, best.mld.addr) || !bytes.Equal(c.n.own, best.n.own) ||
			slices.ContainsFunc(links, func(b *bss) bool { return b.mld.link == c.mld.link }) {
			continue
		}
		links = append(links, c.bss)
	}
	return links
}

// linkFreqs returns the channels of the connection.
func (c *candidate) linkFreqs() []uint32 {
	if c.links == nil {
		return []uint32{c.freqMHz}
	}
	var freqs []uint32
	for _, b := range c.links {
		freqs = append(freqs, b.freqMHz)
	}
	return freqs
}

// above24 reports whether the connection has a channel on 5 or 6 GHz.
func (c *candidate) above24() bool {
	return slices.ContainsFunc(c.linkFreqs(), func(f uint32) bool { return f >= 5000 })
}

func linksString(links []*bss) string {
	var s []string
	for _, b := range links {
		s = append(s, fmt.Sprintf("%d (%v, %d MHz)", b.mld.link, b.bssid, b.freqMHz))
	}
	return strings.Join(s, ", ")
}

// apLink is what a handshake knows and keeps about one link:
// the only one without MLO.
type apLink struct {
	// config
	link  *uint8 // nil: without MLO
	bssid net.HardwareAddr
	// The AP's RSN element and extension element (nil: none),
	// from its beacon or probe response.
	apRSNE, apRSNXE []byte
	// The RSN override elements it had.
	apOverrides overrides

	// state: see handshake.installedTK
	installedGTK   *groupKey
	installedIGTK  *groupKey
	installedBIGTK *groupKey
}

// Key data encapsulations for one link (IEEE 802.11be, 12.7.2).
var (
	kdeMAC      = []byte{0x00, 0x0f, 0xac, 3}
	kdeMLOGTK   = []byte{0x00, 0x0f, 0xac, 16}
	kdeMLOIGTK  = []byte{0x00, 0x0f, 0xac, 17}
	kdeMLOBIGTK = []byte{0x00, 0x0f, 0xac, 18}
	kdeMLOLink  = []byte{0x00, 0x0f, 0xac, 19}
	// The Wi-Fi Alliance's: the link's RSN override elements.
	kdeRSNOverrideLink = []byte{0x50, 0x6f, 0x9a, 0x2d}
)

func kde(selector []byte, data ...byte) []byte {
	return slices.Concat([]byte{elemVendor, byte(len(selector) + len(data))}, selector, data)
}

// addMLO takes e if it is about one link of an MLO connection.
func (kd *keyData) addMLO(e element) error {
	if e.id != elemVendor || len(e.body) < 4 {
		return nil
	}
	selector, b := e.body[:4], e.body[4:]
	truncated := errors.New("truncated key data for a link")
	switch {
	case bytes.Equal(selector, kdeMLOGTK):
		// Key index (bits 0 and 1) and link ID (from bit 4), packet number, key.
		if len(b) < 1+6 {
			return truncated
		}
		link := b[0] >> 4
		gtk, err := newGTK(b[0]&3, b[7:])
		if err != nil {
			return err
		}
		gtk.link, gtk.rsc = &link, [6]byte(b[1:7])
		return kd.on(&link).setGTK(gtk)
	case bytes.Equal(selector, kdeMLOIGTK), bytes.Equal(selector, kdeMLOBIGTK):
		// Like without MLO, but with the link ID (from bit 4) before the key.
		if len(b) < 2+6+1 {
			return truncated
		}
		link := b[8] >> 4
		k, plain := kd.on(&link), slices.Concat(b[:8], b[9:])
		if bytes.Equal(selector, kdeMLOBIGTK) {
			return k.setBIGTK(plain)
		}
		if err := k.setIGTK(plain); err != nil {
			return err
		}
		k.igtk.link = &link
	case bytes.Equal(selector, kdeMLOLink):
		// Link ID (bits 0 to 3) and which elements follow, BSSID, elements.
		if len(b) < 1+6 {
			return truncated
		}
		link := b[0] & 0xf
		k := kd.on(&link)
		if k.bssid != nil {
			return fmt.Errorf("link %d twice in the key data", link)
		}
		k.bssid = net.HardwareAddr(b[1:7])
		for rest := b[7:]; len(rest) > 0; {
			e, next, ok := nextElement(rest)
			if !ok {
				return truncated
			}
			switch e.id {
			case elemRSN:
				k.rsnes = append(k.rsnes, e.raw)
			case elemRSNX:
				k.rsnxes = append(k.rsnxes, e.raw)
			}
			rest = next
		}
	case bytes.Equal(selector, kdeRSNOverrideLink):
		if len(b) < 1 {
			return truncated
		}
		link := b[0] & 0xf
		for rest := b[1:]; len(rest) > 0; {
			e, next, ok := nextElement(rest)
			if !ok {
				return truncated
			}
			if err := kd.on(&link).overrides.add(e); err != nil {
				return err
			}
			rest = next
		}
	}
	return nil
}

// linkResult is the AP's answer for one link that we asked for.
type linkResult struct {
	id         uint8
	bssid, own net.HardwareAddr // the AP's and our address on the link
	status     uint16
}

// linkResults parses the links (NL80211_ATTR_MLO_LINKS)
// in the kernel's report of an association.
func linkResults(a attrs) ([]linkResult, error) {
	links, err := parseAttrs(a[unix.NL80211_ATTR_MLO_LINKS])
	if err != nil {
		return nil, err
	}
	var results []linkResult
	for _, nested := range links {
		l, err := parseAttrs(nested)
		if err != nil {
			return nil, err
		}
		id := l[unix.NL80211_ATTR_MLO_LINK_ID]
		if len(id) != 1 {
			return nil, errors.New("link without a link ID")
		}
		// No status: the kernel only lists links that the AP accepted.
		status, _ := l.uint16(unix.NL80211_ATTR_STATUS_CODE)
		results = append(results, linkResult{
			id:     id[0],
			bssid:  net.HardwareAddr(l[unix.NL80211_ATTR_BSSID]),
			own:    net.HardwareAddr(l[unix.NL80211_ATTR_MAC]),
			status: status,
		})
	}
	slices.SortFunc(results, func(a, b linkResult) int { return int(a.id) - int(b.id) })
	return results, nil
}

// linksAssociated sets the handshake up for the links that the AP accepted.
func (s *session) linksAssociated(ev event) error {
	results, err := linkResults(ev.attrs)
	if err != nil {
		return leave(reasonUnspecified, local(fmt.Errorf("the links of the association: %w", err)))
	}
	var links []*apLink
	var accepted []*bss
	s.hs.ownKDEs = kde(kdeMAC, s.hs.spa...)
	s.hs.linkKDEs = nil
	for i, b := range s.join.links {
		j := slices.IndexFunc(results, func(r linkResult) bool { return r.id == b.mld.link })
		if j < 0 {
			continue
		}
		r := results[j]
		if !bytes.Equal(r.bssid, b.bssid) || len(r.own) != 6 {
			return leave(reasonUnspecified, local(fmt.Errorf("the driver reports %v on link %d, not %v", r.bssid, r.id, b.bssid)))
		}
		// Message 2/4 has our address on every link we asked for,
		// but for the one on which we associated (IEEE 802.11be, 12.7.6.3).
		if i > 0 {
			s.hs.linkKDEs = append(s.hs.linkKDEs, kde(kdeMLOLink, append([]byte{r.id}, r.own...)...)...)
		}
		if r.status != statusSuccess {
			s.logf("the AP refused link %d (%v), status: %v", r.id, b.bssid, statusCode(r.status))
			continue
		}
		accepted = append(accepted, b)
		links = append(links, &apLink{link: &b.mld.link, bssid: b.bssid, apRSNE: b.rsnes[0], apRSNXE: b.rsnxe, apOverrides: b.overrides})
	}
	if len(links) == 0 {
		return leave(reasonUnspecified, errors.New("the AP accepted the association, but none of its links"))
	}
	s.hs.links = links
	s.logf("associated on links %s", linksString(accepted))
	return nil
}

// linksRemoved reacts to the AP taking links out of the connection:
// there are no more keys to install for them.
func (s *session) linksRemoved(ev event) {
	removed, err := linkResults(ev.attrs)
	if err != nil {
		s.logf("links removed: %v", err)
		return
	}
	for _, r := range removed {
		s.logf("the AP removed link %d", r.id)
		s.hs.links = slices.DeleteFunc(s.hs.links, func(l *apLink) bool { return *l.link == r.id })
	}
}
