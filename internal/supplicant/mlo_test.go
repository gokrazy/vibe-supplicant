package supplicant

import (
	"bytes"
	"math"
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestParseMLD(t *testing.T) {
	addr := net.HardwareAddr{2, 0, 0, 0, 0, 9}
	elem := func(control uint16, link byte) element {
		body := append([]byte{extMultiLink, byte(control), byte(control >> 8), 8}, addr...)
		body = append(body, link)
		return element{id: elemExtension, body: body}
	}
	short := elem(multiLinkHasLink, 1)
	short.body = short.body[:10]
	other := elem(multiLinkHasLink, 1)
	other.body[0]++
	for _, tt := range []struct {
		name string
		e    element
		want *mld
	}{
		{"basic", elem(multiLinkHasLink, 2), &mld{addr: addr, link: 2}},
		{"reserved bits next to the link ID", elem(multiLinkHasLink, 0xf2), &mld{addr: addr, link: 2}},
		{"reserved link ID", elem(multiLinkHasLink, 15), nil},
		{"probe request", elem(multiLinkHasLink|1, 2), nil},
		{"without link ID", elem(0, 2), nil},
		{"truncated", short, nil},
		{"another element", other, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if diff := cmp.Diff(tt.want, parseMLD(tt.e), cmp.AllowUnexported(mld{})); diff != "" {
				t.Errorf("parseMLD() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestSiblingLinks(t *testing.T) {
	// entry is an AP's, of the given length.
	entry := func(size int, params ...byte) []byte {
		b := make([]byte, size)
		copy(b[min(size, rnrFullLen)-3:], params)
		return b
	}
	report := func(typ byte, entries ...[]byte) []byte {
		return slices.Concat([]byte{typ | byte(len(entries)-1)<<4, byte(len(entries[0])), 131, 37}, slices.Concat(entries...))
	}
	link1, link2 := entry(16, 0, 1, 0), entry(16, 0, 0xf2, 0)
	for _, tt := range []struct {
		name string
		body []byte
		want uint16
	}{
		{"one per channel", slices.Concat(report(0, link1), report(0, link2)), 1<<1 | 1<<2},
		{"two on one channel", report(0, link1, link2), 1<<1 | 1<<2},
		{"another MLD on the same channel", report(0, entry(16, 1, 1, 0), link2), 1 << 2},
		{"only the MLD parameters", report(0, entry(10, 0, 1, 0)), 1 << 1},
		{"longer than we know", report(0, entry(18, 0, 1, 0)), 1 << 1},
		{"without MLD parameters, then with", slices.Concat(report(0, make([]byte, 13)), report(0, link1)), 1 << 1},
		{"another type", report(1, link1), 0},
		{"reserved link ID", report(0, entry(16, 0, 15, 0)), 0},
		{"truncated", report(0, link1, link2)[:4+31], 0},
		{"empty entries", []byte{0xf0, 0, 131, 37}, 0},
		{"empty", nil, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := siblingLinks(element{id: elemReducedNeighborReport, body: tt.body}); got != tt.want {
				t.Errorf("siblingLinks() = %#b, want %#b", got, tt.want)
			}
		})
	}
}

// The key data of a message 3/4 of hostapd 2.12
// to a station that associated on link 0 of two.
func TestParseKeyDataHostapdMLO(t *testing.T) {
	kd, err := parseKeyData(unhex(t, "dd0a000fac03020000000000dd2e000fac1330020000c43b69301e0100000fac090100000fac090200000fac08000fac18cc000000000fac0cf40120dd2e000fac133102000037c164301e0100000fac090100000fac090200000fac08000fac18cc000000000fac0cf40120dd2b000fac1002000000000000e4ad0492b96d3236c5a878bfddbb3e1a9ec50616cf53d7d866f80ea271f59c55dd2d000fac11050000000000000000d4ba9c42f28849c2e9a2a038a276a824f0757476daf8bcaca536b112b5fc4fd9dd2d000fac120700000000000000000543005aafdc10246eef4de684faf600b09c83211fb39a8bbddf48f2678aea97dd"))
	if err != nil {
		t.Fatal(err)
	}
	if kd.gtk != nil || kd.igtk != nil || len(kd.rsnes) != 0 || len(kd.links) != 2 {
		t.Fatalf("keys or RSN elements without a link, or %d links, want 2", len(kd.links))
	}
	for link, bssid := range []net.HardwareAddr{{0x02, 0, 0, 0xc4, 0x3b, 0x69}, {0x02, 0, 0, 0x37, 0xc1, 0x64}} {
		k := kd.links[uint8(link)]
		if !bytes.Equal(k.bssid, bssid) || len(k.rsnes) != 1 || !slices.EqualFunc(k.rsnxes, [][]byte{ownRSNXE}, bytes.Equal) {
			t.Errorf("link %d: %v, %d RSN elements, RSN extension elements %x", link, k.bssid, len(k.rsnes), k.rsnxes)
		}
	}
	k := kd.links[0]
	if k.gtk.index != 2 || len(k.gtk.key) != 32 || k.igtk.index != 5 || len(k.igtk.key) != 32 || len(k.bigtkKDE) != 2+6+32 {
		t.Errorf("link 0: %v, %v, BIGTK KDE of %d bytes", k.gtk, k.igtk, len(k.bigtkKDE))
	}
	if kd.links[1].gtk != nil {
		t.Error("group key for link 1, which the station did not ask for")
	}
}

var mldLinks = []net.HardwareAddr{{2, 0, 0, 0, 0, 0x10}, {2, 0, 0, 0, 0, 0x11}}

func linkKDE(link byte, bssid net.HardwareAddr, elems ...[]byte) []byte {
	return kde(kdeMLOLink, slices.Concat([]byte{link | 0x30}, bssid, bytes.Join(elems, nil))...)
}

func linkGTK(link, index, fill byte) []byte {
	return kde(kdeMLOGTK, slices.Concat([]byte{link<<4 | index, fill, 0, 0, 0, 0, 0}, bytes.Repeat([]byte{fill}, tkLen))...)
}

func linkIGTK(link, fill byte) []byte {
	return kde(kdeMLOIGTK, slices.Concat([]byte{4, 0, fill, 0, 0, 0, 0, 0, link << 4}, bytes.Repeat([]byte{fill}, tkLen))...)
}

func linkBIGTK(link, fill byte) []byte {
	return kde(kdeMLOBIGTK, slices.Concat([]byte{6, 0, fill, 0, 0, 0, 0, 0, link << 4}, bytes.Repeat([]byte{fill}, tkLen))...)
}

func newMLOPair(t *testing.T) (*testAP, *handshake) {
	ap, sta := newTestPair(t)
	sta.apLink = apLink{}
	sta.mfp, sta.beaconProt = true, true
	for i, bssid := range mldLinks {
		sta.links = append(sta.links, &apLink{link: new(uint8(i)), bssid: bssid, apRSNE: apRSNE})
	}
	return ap, sta
}

func TestMLOHandshake(t *testing.T) {
	ap, sta := newMLOPair(t)
	sta.ownKDEs, sta.linkKDEs = kde(kdeMAC, sta.spa...), kde(kdeMLOLink, 1, 2, 0, 0, 0, 1, 1)
	reply := mustHandle(t, sta, ap.message1()).reply
	m2, err := parseKeyFrame(reply)
	if err != nil {
		t.Fatal(err)
	}
	if want := slices.Concat(ownRSNE, sta.ownKDEs, sta.linkKDEs); !bytes.Equal(m2.data, want) {
		t.Errorf("message 2/4: key data %x, want %x", m2.data, want)
	}
	ap.ptk = derivePTK(ap.akm, ap.pmk, ap.addr, ap.sta, ap.anonce, m2.Nonce, ap.tkLen)

	m3 := func() []byte {
		return ap.message3With(
			linkKDE(0, mldLinks[0], apRSNE), linkKDE(1, mldLinks[1], apRSNE),
			linkKDE(2, otherAP, apRSNE), // one we did not ask for
			linkGTK(0, 1, 0xa0), linkGTK(1, 2, 0xa1), linkIGTK(0, 0xb0), linkIGTK(1, 0xb1), linkBIGTK(0, 0xc0), linkBIGTK(1, 0xc1))
	}
	resp := mustHandle(t, sta, m3())
	key := func(link, index, fill byte) *groupKey {
		return &groupKey{link: &link, index: index, key: bytes.Repeat([]byte{fill}, tkLen), rsc: [6]byte{fill}}
	}
	want := []*groupKey{key(0, 1, 0xa0), key(0, 4, 0xb0), key(0, 6, 0xc0), key(1, 2, 0xa1), key(1, 4, 0xb1), key(1, 6, 0xc1)}
	if diff := cmp.Diff(want, resp.groupKeys, cmpResponse); diff != "" {
		t.Errorf("group keys mismatch (-want +got):\n%s", diff)
	}
	if m4, err := parseKeyFrame(resp.reply); err != nil || !bytes.Equal(m4.data, sta.ownKDEs) {
		t.Errorf("message 4/4: key data %x (%v), want %x", m4.data, err, sta.ownKDEs)
	}

	// Nothing is installed twice.
	if resp := mustHandle(t, sta, m3()); resp.pairwiseKey != nil || len(resp.groupKeys) != 0 {
		t.Errorf("a retransmitted message 3/4 installs keys: %v", resp.groupKeys)
	}
	// The links' keys are renewed one by one; the first link's counts.
	for link, renewed := range []bool{true, false} {
		resp := mustHandle(t, sta, ap.groupMessage1With(linkGTK(byte(link), 3, 0xd0)))
		if diff := cmp.Diff([]*groupKey{key(byte(link), 3, 0xd0)}, resp.groupKeys, cmpResponse); diff != "" || resp.renewed != renewed {
			t.Errorf("link %d: renewed = %v, group keys mismatch (-want +got):\n%s", link, resp.renewed, diff)
		}
	}
	wantFatal(t, sta, ap.groupMessage1With(linkGTK(2, 1, 0xd0)), "no group key")
}

// Nothing in the beacon of a link is authentic until message 3/4.
func TestMLOMessage3Refused(t *testing.T) {
	links := [][]byte{linkKDE(0, mldLinks[0], apRSNE), linkKDE(1, mldLinks[1], apRSNE)}
	keys := [][]byte{linkGTK(0, 1, 1), linkGTK(1, 1, 2), linkIGTK(0, 3), linkIGTK(1, 4)}
	other := bytes.Clone(apRSNE)
	other[len(other)-1] ^= 1
	for _, tt := range []struct {
		name  string
		elems [][]byte
		want  string
	}{
		{"another BSSID", slices.Concat([][]byte{links[0], linkKDE(1, otherAP, apRSNE)}, keys), "link 1: the AP has BSSID"},
		{"another RSN element", slices.Concat([][]byte{links[0], linkKDE(1, mldLinks[1], other)}, keys), "link 1: RSN element"},
		{"an extension element that the beacon lacked", slices.Concat([][]byte{links[0], linkKDE(1, mldLinks[1], apRSNE, ownRSNXE)}, keys), "link 1: RSN extension element"},
		{"a link missing", slices.Concat(links[:1], keys), "link 1: the AP has BSSID"},
		{"a link twice", slices.Concat(links, links[:1], keys), "link 0 twice"},
		{"no GTK for a link", slices.Concat(links, keys[:1], keys[2:]), "link 1: no group key"},
		{"no IGTK for a link", slices.Concat(links, keys[:3]), "link 1: no IGTK"},
		{"two GTKs for a link", slices.Concat(links, keys, keys[:1]), "more than one GTK"},
		{"only keys without a link", slices.Concat(links, [][]byte{gtkKDE(1, bytes.Repeat([]byte{1}, tkLen))}), "link 0: no group key"},
		{"GTK of all zeros", slices.Concat(links, keys[1:], [][]byte{linkGTK(0, 1, 0)}), "all zeros"},
		{"truncated GTK", slices.Concat(links, [][]byte{kde(kdeMLOGTK, 1)}), "truncated"},
		{"truncated IGTK", slices.Concat(links, [][]byte{kde(kdeMLOIGTK, 1)}), "truncated"},
		{"truncated link", [][]byte{kde(kdeMLOLink, 1)}, "truncated"},
		{"truncated element of a link", [][]byte{linkKDE(0, mldLinks[0], apRSNE[:4])}, "truncated"},
		{"truncated overrides", [][]byte{kde(kdeRSNOverrideLink)}, "truncated"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ap, sta := newMLOPair(t)
			ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
			wantFatal(t, sta, ap.message3With(tt.elems...), tt.want)
		})
	}
}

// The RSN override elements of a link come in a KDE of their own.
func TestMLOOverrides(t *testing.T) {
	for _, stripped := range []bool{false, true} {
		ap, sta := newMLOPair(t)
		sta.links, sta.mfp, sta.rsnOverriding = sta.links[:1], false, true
		if !stripped {
			sta.links[0].apOverrides = wifi7
		}
		ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
		m3 := ap.message3With(linkKDE(0, mldLinks[0], apRSNE), linkGTK(0, 1, 1),
			kde(kdeRSNOverrideLink, slices.Concat([]byte{0}, wifi7.rsne, wifi7.rsne2, wifi7.rsnxe)...))
		if stripped {
			wantFatal(t, sta, m3, "RSN Override element")
		} else {
			mustHandle(t, sta, m3)
		}
	}
}

func TestChooseLinks(t *testing.T) {
	wpa3 := unhex(t, "30140100000fac040100000fac040100000fac08cc00")
	mldAddr := net.HardwareAddr{2, 0, 0, 0, 0, 9}
	ap := func(last byte, freq uint32, m *mld) *bss {
		return &bss{bssid: net.HardwareAddr{2, 0, 0, 0, 0, last}, freqMHz: freq, signal: -4000 - int32(last), ssid: []byte("vibe"), rsnes: [][]byte{wpa3}, mld: m}
	}
	on24, on5, on6 := ap(3, 2412, &mld{mldAddr, 0}), ap(1, 5180, &mld{mldAddr, 1}), ap(2, 6135, &mld{mldAddr, 2})
	psk := ap(4, 2437, &mld{mldAddr, 3})
	psk.rsnes = [][]byte{apRSNE}
	bsses := []*bss{on24, on6, on5, psk, ap(5, 5200, &mld{otherAP, 0}), ap(6, 5220, nil), ap(7, 5240, &mld{mldAddr, 2})}
	for _, tt := range []struct {
		name  string
		mlo   bool
		avoid net.HardwareAddr
		want  []*bss
	}{
		{name: "all links of the best AP, its own first", mlo: true, want: []*bss{on5, on24, on6}},
		{name: "a driver without MLO"},
		{name: "after the AP MLD failed", mlo: true, avoid: mldAddr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &conn{avoids: map[string]time.Time{string(tt.avoid): time.Now().Add(time.Minute)}, logf: t.Logf}
			got, err := c.chooseAP(&network{ssid: []byte("vibe")}, bsses, time.Second, capabilities{psk: true, sae: saeByUs, ciphers: withBIP, mlo: tt.mlo})
			if err != nil {
				t.Fatal(err)
			}
			if got.bss != on5 || !slices.Equal(got.links, tt.want) {
				t.Errorf("chose %v with links %s, want %v with %s", got.bssid, linksString(got.links), on5.bssid, linksString(tt.want))
			}
			wantAddr := on5.bssid
			if tt.want != nil {
				wantAddr = mldAddr
			}
			if !bytes.Equal(got.addr(), wantAddr) {
				t.Errorf("addr() = %v, want %v", got.addr(), wantAddr)
			}
		})
	}
}

// associatedOn is the kernel's report of an association with an AP MLD,
// with the AP's status for each link.
func associatedOn(t *testing.T, mldAddr net.HardwareAddr, status ...uint16) event {
	ae := netlink.NewAttributeEncoder()
	for i, st := range status {
		ae.Nested(uint16(i+1), func(ae *netlink.AttributeEncoder) error {
			ae.Uint8(unix.NL80211_ATTR_MLO_LINK_ID, uint8(i))
			ae.Bytes(unix.NL80211_ATTR_BSSID, mldLinks[i])
			ae.Bytes(unix.NL80211_ATTR_MAC, net.HardwareAddr{2, 0, 0, 0, 1, byte(i)})
			ae.Uint16(unix.NL80211_ATTR_STATUS_CODE, st)
			return nil
		})
	}
	links, err := ae.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return event{cmd: unix.NL80211_CMD_CONNECT, attrs: attrs{
		unix.NL80211_ATTR_STATUS_CODE: u16(0),
		unix.NL80211_ATTR_MAC:         mldAddr,
		unix.NL80211_ATTR_MLO_LINKS:   links,
	}}
}

func TestMLOSession(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status [2]uint16
		links  []byte // accepted
		remove bool   // the AP removes the last link
	}{
		{name: "both links", links: []byte{0, 1}},
		{name: "one refused", status: [2]uint16{0, 1}, links: []byte{0}},
		{name: "one removed", links: []byte{0, 1}, remove: true},
		{name: "both refused", status: [2]uint16{1, 1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				st := newSessionTest(t)
				cand := st.s.join.candidate
				for i, bssid := range mldLinks {
					cand.links = append(cand.links, &bss{bssid: bssid, freqMHz: 2412, signal: math.MinInt32, rsnes: [][]byte{apRSNE}, mld: &mld{st.ap.addr, uint8(i)}})
				}
				cand.bss = cand.links[0]
				st.start(t.Context())
				st.events <- associatedOn(t, st.ap.addr, tt.status[:]...)
				if tt.links == nil {
					st.wantExit("none of its links", causeAP)
					return
				}
				st.frame(st.ap.message1())
				m2, err := parseKeyFrame(st.lastSent())
				if err != nil {
					t.Fatal(err)
				}
				// Our addresses, also on a link that the AP refused.
				if want := slices.Concat(ownRSNE, kde(kdeMAC, st.ap.sta...), kde(kdeMLOLink, 1, 2, 0, 0, 0, 1, 1)); !bytes.Equal(m2.data, want) {
					t.Fatalf("message 2/4: key data %x, want %x", m2.data, want)
				}
				st.ap.ptk = derivePTK(st.ap.akm, st.ap.pmk, st.ap.addr, st.ap.sta, st.ap.anonce, m2.Nonce, st.ap.tkLen)
				var elems [][]byte
				want := []string{"send in clear", "send in clear", "pairwise key"}
				for _, l := range tt.links {
					elems = append(elems, linkKDE(l, mldLinks[l], apRSNE), linkGTK(l, 1, 0xa0+l))
					want = append(want, "group key 1")
				}
				st.frame(st.ap.message3With(elems...))
				st.wantCalls(append(want, "authorize")...)
				st.enc = frameEncrypted
				if tt.remove {
					ev := associatedOn(t, st.ap.addr, 0, 0)
					links, err := parseAttrs(ev.attrs[unix.NL80211_ATTR_MLO_LINKS])
					if err != nil {
						t.Fatal(err)
					}
					ae := netlink.NewAttributeEncoder()
					ae.Bytes(1, links[2])
					b, _ := ae.Encode()
					st.events <- event{cmd: unix.NL80211_CMD_LINKS_REMOVED, attrs: attrs{unix.NL80211_ATTR_MLO_LINKS: b}}
					st.frame(st.ap.groupMessage1With(linkGTK(0, 2, 0xb0), linkGTK(1, 2, 0xb1)))
					st.wantCalls("send", "group key 2")
				}
				// The AP answers the first question whether it still knows us,
				// but not the second.
				time.Sleep(apProbeInterval)
				st.answer(st.ap.addr, st.lastQuery())
				st.wantCalls("frame")
				asked := time.Now()
				st.wantExit("did not answer our SA query", causeAP)
				if got := time.Since(asked); got > apProbeInterval+apProbeTimeout+2*time.Second {
					t.Errorf("noticed after %v that the AP forgot us", got)
				}
			})
		})
	}
}

// The other links of the AP MLD we are connected to are no APs to roam to.
func TestRoamNotToSiblingLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, rd := startRoaming(t, func(r *roaming) { r.asMLD = true })
		sibling := func(b *bss, link uint8) *bss {
			b.mld = &mld{st.ap.addr, link}
			return b
		}
		// The connection is as good as its strongest link: -50 dBm.
		rd.results = []*bss{sibling(testBSS(mldLinks[0], -74), 0), sibling(testBSS(mldLinks[1], -50), 1), testBSS(otherAP, -60)}
		st.events <- signalLow(-74)
		st.wantCalls(`scan [""]`)
		st.events <- scanDone
		st.wantCalls("scan ended")
		st.leave()
	})
}

// We joined the AP MLD on 2.4 GHz only,
// because the scan had not found its other links yet.
func TestRoamToMoreLinks(t *testing.T) {
	for _, tt := range []struct {
		name string
		dBm  int32 // of the link on 5 GHz
		want bool
	}{
		{"with a good signal", -65, true},
		{"with a weak signal", -80, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				st := newSessionTest(t)
				c := &conn{network: &network{ssid: []byte("vibe")}, avoids: make(map[string]time.Time), logf: t.Logf}
				c.nets = []*network{c.network}
				can := capabilities{sae: saeByUs, ciphers: withBIP, mlo: true}
				wpa3 := unhex(t, "30140100000fac040100000fac040100000fac08cc00")
				link := func(id uint8, freq uint32, dBm int32) *bss {
					return &bss{bssid: mldLinks[id], freqMHz: freq, signal: dBm * 100, ssid: []byte("vibe"), rsnes: [][]byte{wpa3}, mld: &mld{st.ap.addr, id}}
				}
				on24, on5 := link(0, 2412, -30), link(1, 5180, tt.dBm)
				cur, err := c.chooseAP(c.network, []*bss{on24}, time.Second, can)
				if err != nil {
					t.Fatal(err)
				}
				r := c.newRoaming(nil, cur, func() capabilities { return can })
				got := r.better([]*bss{on24, on5}, time.Second)
				if (got != nil) != tt.want {
					t.Fatalf("better() = %v, want a candidate: %v", got, tt.want)
				}
				if want := []*bss{on5, on24}; tt.want && !slices.Equal(got.links, want) {
					t.Errorf("roaming to links %s, want %s", linksString(got.links), linksString(want))
				}
			})
		})
	}
}
