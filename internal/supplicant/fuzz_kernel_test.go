package supplicant

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"slices"
	"testing"
	"testing/synctest"

	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// What comes from the kernel is often what an AP sent, or anyone in range:
// scan results have the elements of beacons,
// notifications have management frames.

func FuzzParseEAPOL(f *testing.F) {
	f.Add([]byte{2, 3, 0, 2, 0xaa, 0xbb, 0, 0})
	f.Add([]byte{2, 3, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, body, err := parseEAPOL(b)
		if err != nil {
			return
		}
		if want := int(binary.BigEndian.Uint16(b[2:])); len(body) != want || !bytes.HasPrefix(b[eapolHeaderLen:], body) {
			t.Errorf("parseEAPOL(%x): body %x, want the %d bytes after the header", b, body, want)
		}
	})
}

// Whatever RSN element an AP announces,
// what we tell the AP we chose is an RSN element
// with one authentication method that the AP offers,
// management frame protection only if the AP can do it,
// and no SAE without.
func FuzzParseRSNE(f *testing.F) {
	f.Add(apRSNE)
	f.Add(ownRSNE)
	f.Add(wifi7.rsne)
	f.Add(wifi7.rsne2)
	f.Add(marshalRSNE(&rsnInfo{group: cipherCCMP, pairwise: []uint32{cipherCCMP}, akms: []uint32{akmPSK.suite, akmSAE.suite}, capabilities: rsnCapMFPCapable}))
	f.Fuzz(func(t *testing.T, b []byte) {
		ri, err := parseRSNE(b)
		if err != nil {
			return
		}
		n, err := negotiate(ri, nil, capabilities{ciphers: withBIP, mfpOptional: true, psk: true, sae: saeByUs})
		if err != nil {
			return
		}
		if len(n.own) < 2 || len(n.own) < 2+int(n.own[1]) {
			t.Fatalf("our elements %x for the AP's %x", n.own, b)
		}
		own, err := parseRSNE(n.own[:2+int(n.own[1])])
		if err != nil {
			t.Fatalf("our RSN element in %x for the AP's %x: %v", n.own, b, err)
		}
		if len(own.akms) != 1 || own.akms[0] != n.akm.suite || !slices.Contains(ri.akms, n.akm.suite) {
			t.Errorf("we chose the methods %x, the AP offers %x", own.akms, ri.akms)
		}
		mfp := own.capabilities&rsnCapMFPCapable != 0
		if mfp != n.mfp || mfp && ri.capabilities&rsnCapMFPCapable == 0 {
			t.Errorf("management frame protection: we say %v, negotiated %v, the AP's capabilities are %#x", mfp, n.mfp, ri.capabilities)
		}
		if n.akm.sae && !n.mfp {
			t.Error("SAE without management frame protection")
		}
	})
}

func FuzzReceived(f *testing.F) {
	own := net.HardwareAddr{2, 0, 0, 0, 1, 0}
	f.Add(slices.Concat([]byte(own), []byte{2, 0, 0, 0, 0, 0, 0x88, 0x8e, 1, 3, 0, 0}))
	f.Add([]byte{2, 0, 0, 0, 1})
	f.Fuzz(func(t *testing.T, frame []byte) {
		from, payload, ok := received(frame, own)
		if !ok {
			return
		}
		if len(frame) < ethernetHeaderLen || !bytes.HasPrefix(frame, own) ||
			!bytes.Equal(from, frame[6:12]) || !bytes.Equal(payload, frame[ethernetHeaderLen:]) {
			t.Errorf("received(%x) = %v, %x", frame, from, payload)
		}
	})
}

func FuzzWiphy(f *testing.F) {
	f.Add(encodeAttrs(f, func(ae *netlink.AttributeEncoder) {
		ae.Uint32(unix.NL80211_ATTR_FEATURE_FLAGS, unix.NL80211_FEATURE_SAE)
		ae.Bytes(unix.NL80211_ATTR_EXT_FEATURES, []byte{0xff, 1})
		ae.Bytes(unix.NL80211_ATTR_CIPHER_SUITES, []byte{4, 0xac, 0x0f, 0, 6, 0xac})
		ae.Uint8(unix.NL80211_ATTR_MAX_NUM_SCAN_SSIDS, 4)
		ae.Nested(unix.NL80211_ATTR_SUPPORTED_COMMANDS, func(nae *netlink.AttributeEncoder) error {
			nae.Uint32(1, unix.NL80211_CMD_AUTHENTICATE)
			return nil
		})
	}))
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := parseAttrs(b)
		if err != nil {
			return
		}
		var w wiphyInfo
		if w.add(a) != nil {
			return
		}
		// What decides how we connect.
		w.canSAE()
		w.canSAEForFirmware()
		w.canSAEOffload()
		w.canMFP()
	})
}

// eventFromMessage takes only the notifications for our interface,
// and an EAPOL frame keeps the frame and the sender that the message has.
func FuzzEventFromMessage(f *testing.F) {
	const ifindex = 3
	with := func(fn func(ae *netlink.AttributeEncoder)) []byte {
		return encodeAttrs(f, func(ae *netlink.AttributeEncoder) {
			ae.Uint32(unix.NL80211_ATTR_IFINDEX, ifindex)
			fn(ae)
		})
	}
	f.Add(uint8(unix.NL80211_CMD_CONTROL_PORT_FRAME), with(func(ae *netlink.AttributeEncoder) {
		ae.Uint16(unix.NL80211_ATTR_CONTROL_PORT_ETHERTYPE, etherTypeEAPOL)
		ae.Bytes(unix.NL80211_ATTR_FRAME, []byte{2, 3, 0, 0})
		ae.Bytes(unix.NL80211_ATTR_MAC, []byte{2, 0, 0, 0, 0, 0})
		ae.Flag(unix.NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT, true)
	}))
	f.Add(uint8(unix.NL80211_CMD_DISCONNECT), with(func(ae *netlink.AttributeEncoder) {
		ae.Uint16(unix.NL80211_ATTR_REASON_CODE, 3)
	}))
	f.Add(uint8(unix.NL80211_CMD_FRAME), with(func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.NL80211_ATTR_FRAME, make([]byte, mgmtHeaderLen+4))
	}))
	f.Fuzz(func(t *testing.T, cmd uint8, data []byte) {
		ev, ok := eventFromMessage(genetlink.Message{Header: genetlink.Header{Command: cmd}, Data: data}, ifindex)
		if !ok {
			return
		}
		a, err := parseAttrs(data)
		if err != nil {
			t.Fatalf("an event from a message whose attributes do not parse: %v", err)
		}
		if i, ok := a.uint32(unix.NL80211_ATTR_IFINDEX); !ok || i != ifindex {
			t.Errorf("an event from a message for interface %d (%v), want %d", i, ok, ifindex)
		}
		if ev.frame != nil && (!bytes.Equal(ev.frame, a[unix.NL80211_ATTR_FRAME]) || !bytes.Equal(ev.from, a[unix.NL80211_ATTR_MAC])) {
			t.Errorf("EAPOL frame %x from %x, the message has %x from %x", ev.frame, ev.from, a[unix.NL80211_ATTR_FRAME], a[unix.NL80211_ATTR_MAC])
		}
	})
}

func FuzzStationAssociated(f *testing.F) {
	f.Add(encodeAttrs(f, func(ae *netlink.AttributeEncoder) {
		ae.Nested(unix.NL80211_ATTR_STA_INFO, func(nae *netlink.AttributeEncoder) error {
			// struct nl80211_sta_flag_update: mask, set.
			flags := binary.NativeEndian.AppendUint32(nil, 1<<unix.NL80211_STA_FLAG_ASSOCIATED)
			nae.Bytes(unix.NL80211_STA_INFO_STA_FLAGS, binary.NativeEndian.AppendUint32(flags, 0))
			return nil
		})
	}))
	f.Fuzz(func(t *testing.T, reply []byte) {
		stationAssociated(reply)
	})
}

// Only an SA Query response from the AP
// with the transaction ID of one of our requests is an answer.
func FuzzAnsweredBy(f *testing.F) {
	ap := net.HardwareAddr{2, 0, 0, 0, 0, 0}
	own := net.HardwareAddr{2, 0, 0, 0, 1, 0}
	var q saQuery
	req := q.request(ap, own)
	id := req[len(req)-2:]
	resp := bytes.Clone(req)
	copy(resp[sourceAddrOffset:], ap)
	resp[mgmtHeaderLen+1] = saQueryActionResponse
	if !q.answeredBy(resp, ap) {
		f.Fatalf("answeredBy(%x) = false for the AP's response", resp)
	}
	f.Add(resp)
	f.Add(req)
	f.Add(resp[:mgmtHeaderLen+3])
	f.Fuzz(func(t *testing.T, frame []byte) {
		if !q.answeredBy(frame, ap) {
			return
		}
		if len(frame) < mgmtHeaderLen+4 ||
			!bytes.Equal(frame[sourceAddrOffset:sourceAddrOffset+6], ap) ||
			!bytes.Equal(frame[mgmtHeaderLen:mgmtHeaderLen+4], []byte{categorySAQuery, saQueryActionResponse, id[0], id[1]}) {
			t.Errorf("answeredBy(%x) = true", frame)
		}
	})
}

// Without management frame protection, anyone can send a BTM request
// in the AP's name. Whatever it has, parsing it must not panic,
// and what we take from it must be in the frame.
func FuzzParseBTMRequest(f *testing.F) {
	f.Add(xyguestBTMRequest)
	f.Add(xyguestBTMRequest[:len(xyguestBTMRequest)-3])
	f.Add([]byte{categoryWNM, wnmActionBTMRequest, 1, btmModeTermination | btmModeESSDisassoc, 0, 0, 0, 4, 10})
	f.Fuzz(func(t *testing.T, body []byte) {
		req, err := parseBTMRequest(body)
		if err != nil {
			return
		}
		for _, c := range req.candidates {
			if c.preference < 1 || c.preference > 255 || len(c.bssid) != 6 || !bytes.Contains(body, c.bssid) {
				t.Errorf("parseBTMRequest(%x): candidate %+v", body, c)
			}
		}
	})
}

// A scan result is a beacon or probe response of anyone.
// Whatever it has, looking at it as an AP of our network must not panic.
func FuzzParseBSS(f *testing.F) {
	ies := slices.Concat(ssidElement("test"), apRSNE)
	f.Add(encodeAttrs(f, func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.NL80211_BSS_BSSID, []byte{2, 0, 0, 0, 0, 0})
		ae.Uint32(unix.NL80211_BSS_FREQUENCY, 2437)
		ae.Uint16(unix.NL80211_BSS_CAPABILITY, capabilityPrivacy)
		ae.Uint32(unix.NL80211_BSS_SIGNAL_MBM, uint32(0xffffffff-4200))
		ae.Uint32(unix.NL80211_BSS_SEEN_MS_AGO, 100)
		ae.Bytes(unix.NL80211_BSS_INFORMATION_ELEMENTS, ies)
	}))
	f.Add(encodeAttrs(f, func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.NL80211_BSS_BSSID, []byte{2, 0, 0, 0, 0, 0})
		ae.Bytes(unix.NL80211_BSS_BEACON_IES, slices.Concat(ssidElement("test"), wifi7.rsne, wifi7.rsne2, wifi7.rsnxe))
	}))
	f.Add(encodeAttrs(f, func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.NL80211_BSS_BSSID, []byte{2, 0, 0, 0, 0, 0})
		rnr := append([]byte{elemReducedNeighborReport, 4 + rnrFullLen, 0, rnrFullLen, 131, 37}, make([]byte, rnrFullLen)...)
		ae.Bytes(unix.NL80211_BSS_INFORMATION_ELEMENTS, slices.Concat(ssidElement("test"), apRSNE, rnr))
	}))
	f.Fuzz(func(t *testing.T, nested []byte) {
		b, err := parseBSS(nested)
		if err != nil {
			return
		}
		if len(b.bssid) != 6 {
			t.Fatalf("parseBSS(%x): BSSID %x", nested, []byte(b.bssid))
		}
		for _, can := range []capabilities{
			{ciphers: withBIP, mfpOptional: true, psk: true, sae: saeByUs, rsnOverriding: true},
			{ciphers: withBIP, mfpOptional: true, eap: true},
			{open: true},
		} {
			n, err := negotiateWith(b, can)
			if err == nil && can.open != (n.akm == akmOpen) {
				t.Errorf("parseBSS(%x): %v for capabilities %+v", nested, n, can)
			}
		}
		scanResultsFrom([]*bss{b})
	})
}

// The frames in the kernel's notifications
// (authentication, deauthentication and action frames,
// which anyone in range can send) and its other attributes
// must not make a session panic, install a key or authorize the connection:
// neither before the AP's answer, nor after it,
// nor when connected (where the keys are installed already).
func FuzzSessionEvent(f *testing.F) {
	const (
		associated = 1 + iota
		authorized
	)
	deauth := slices.Concat([]byte{0xc0, 0, 0, 0}, []byte{2, 0, 0, 0, 1, 0}, []byte{2, 0, 0, 0, 0, 0}, []byte{2, 0, 0, 0, 0, 0}, []byte{0, 0, 7, 0})
	const none = 0 // no second event
	f.Add(byte(0), uint8(unix.NL80211_CMD_CONNECT), uint8(none), []byte{}, uint16(0))
	f.Add(byte(0), uint8(unix.NL80211_CMD_CONNECT), uint8(unix.NL80211_CMD_CONNECT), []byte{2, 0, 0, 0, 0, 0}, uint16(0))
	f.Add(byte(0), uint8(unix.NL80211_CMD_DEAUTHENTICATE), uint8(none), deauth, uint16(0))
	f.Add(byte(associated), uint8(unix.NL80211_CMD_DISCONNECT), uint8(none), []byte{}, uint16(15))
	f.Add(byte(associated), uint8(unix.NL80211_CMD_ROAM), uint8(none), []byte{}, uint16(0))
	f.Add(byte(associated), uint8(unix.NL80211_CMD_PORT_AUTHORIZED), uint8(none), []byte{2, 0, 0, 0, 0, 0}, uint16(0))
	f.Add(byte(authorized), uint8(unix.NL80211_CMD_UNPROT_DEAUTHENTICATE), uint8(unix.NL80211_CMD_FRAME), deauth, uint16(0))
	f.Add(byte(authorized), uint8(unix.NL80211_CMD_FRAME), uint8(none), deauth[:mgmtHeaderLen], uint16(0))
	f.Add(byte(authorized), uint8(unix.NL80211_CMD_NOTIFY_CQM), uint8(unix.NL80211_CMD_NEW_SCAN_RESULTS), []byte{}, uint16(0))
	f.Fuzz(func(t *testing.T, state byte, cmd, cmd2 uint8, frame []byte, code uint16) {
		synctest.Test(t, func(t *testing.T) {
			st := newSessionTest(t)
			st.s.logf = func(string, ...any) {}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			st.start(ctx)
			switch state % 3 {
			case associated:
				st.connected()
			case authorized:
				st.handshake()
			}
			synctest.Wait()
			st.drv.mu.Lock()
			st.drv.calls = nil
			st.drv.mu.Unlock()

			a := attrs{
				unix.NL80211_ATTR_FRAME:       frame,
				unix.NL80211_ATTR_MAC:         frame,
				unix.NL80211_ATTR_STATUS_CODE: u16(code),
				unix.NL80211_ATTR_REASON_CODE: u16(code),
				unix.NL80211_ATTR_CQM:         frame, // nested attributes
			}
			if code&1 != 0 {
				a[unix.NL80211_ATTR_TIMED_OUT] = nil
			}
			ended := false
			for _, c := range []uint8{cmd, cmd2} {
				if c == none || ended {
					continue
				}
				select {
				case st.events <- event{cmd: c, attrs: a}:
				case <-st.errc:
					ended = true
				}
			}
			synctest.Wait()
			cancel()
			if !ended {
				<-st.errc
			}
			st.drv.mu.Lock()
			defer st.drv.mu.Unlock()
			for _, call := range st.drv.calls {
				if call == "authorize" || call == "pairwise key" || len(call) > 9 && call[:9] == "group key" {
					t.Errorf("%q after an event without a handshake (calls %q)", call, st.drv.calls)
				}
			}
		})
	})
}
