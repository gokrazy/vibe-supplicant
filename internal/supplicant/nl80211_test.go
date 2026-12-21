package supplicant

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/genetlink/genltest"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// The kernel says which frames of the control port came unencrypted,
// which is what the checks of handshake.inClear,
// message 1/4 and EAP packets after the pairwise key go by.
func TestEventFromMessageEncryption(t *testing.T) {
	const ifindex = 3
	for _, tt := range []struct {
		name      string
		noEncrypt bool
		want      frameEncryption
	}{
		{"encrypted", false, frameEncrypted},
		{"unencrypted", true, frameUnencrypted},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := encodeAttrs(t, func(ae *netlink.AttributeEncoder) {
				ae.Uint32(unix.NL80211_ATTR_IFINDEX, ifindex)
				ae.Uint16(unix.NL80211_ATTR_CONTROL_PORT_ETHERTYPE, etherTypeEAPOL)
				ae.Bytes(unix.NL80211_ATTR_FRAME, []byte{2, 3, 0, 0})
				ae.Bytes(unix.NL80211_ATTR_MAC, []byte{2, 0, 0, 0, 0, 1})
				ae.Flag(unix.NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT, tt.noEncrypt)
			})
			ev, ok := eventFromMessage(genetlink.Message{Header: genetlink.Header{Command: unix.NL80211_CMD_CONTROL_PORT_FRAME}, Data: data}, ifindex)
			if !ok || ev.frame == nil {
				t.Fatalf("eventFromMessage() = %+v, %v, want a frame", ev, ok)
			}
			if ev.enc != tt.want {
				t.Errorf("enc = %v, want %v", ev.enc, tt.want)
			}
		})
	}
}

// commandOf returns the attributes of the one command
// that do sends to the kernel.
func commandOf(t *testing.T, cmd uint8, do func(nl *nl80211) error) attrs {
	t.Helper()
	var data []byte
	conn := genltest.Dial(func(greq genetlink.Message, _ netlink.Message) ([]genetlink.Message, error) {
		if data != nil || greq.Header.Command != cmd {
			t.Errorf("command %d, want one command %d", greq.Header.Command, cmd)
		}
		data = greq.Data
		return nil, io.EOF // no error: the kernel took it
	})
	defer conn.Close()
	if err := do(&nl80211{ifindex: 3, commands: conn, events: conn}); err != nil {
		t.Fatal(err)
	}
	if data == nil {
		// Sent without waiting for an answer (see ownerCommand).
		conn.Receive()
	}
	a, err := parseAttrs(data)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// What CONNECT carries besides the network.
// The events socket owns the connection:
// the kernel ends it when we exit, however that happens.
// The control port holds back everything but EAPOL frames
// until we authorize the connection.
// Without USE_MFP, the kernel protects no management frames,
// whatever our RSN element says.
func TestConnect(t *testing.T) {
	ap := &bss{ssid: []byte("test"), bssid: net.HardwareAddr{2, 0, 0, 0, 0, 1}, freqMHz: 2437}
	flag := []byte{}
	required := binary.NativeEndian.AppendUint32(nil, unix.NL80211_MFP_REQUIRED)
	for _, tt := range []struct {
		name        string
		overNL80211 bool
		mfp         bool
		want        attrs
	}{
		{name: "EAPOL via nl80211", overNL80211: true, want: attrs{
			unix.NL80211_ATTR_SOCKET_OWNER:              flag,
			unix.NL80211_ATTR_CONTROL_PORT:              flag,
			unix.NL80211_ATTR_CONTROL_PORT_OVER_NL80211: flag,
		}},
		{name: "EAPOL via a packet socket", want: attrs{
			unix.NL80211_ATTR_SOCKET_OWNER: flag,
			unix.NL80211_ATTR_CONTROL_PORT: flag,
		}},
		{name: "management frame protection", overNL80211: true, mfp: true, want: attrs{
			unix.NL80211_ATTR_SOCKET_OWNER:              flag,
			unix.NL80211_ATTR_USE_MFP:                   required,
			unix.NL80211_ATTR_CONTROL_PORT:              flag,
			unix.NL80211_ATTR_CONTROL_PORT_OVER_NL80211: flag,
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := commandOf(t, unix.NL80211_CMD_CONNECT, func(nl *nl80211) error {
				return nl.connect(&joining{candidate: &candidate{bss: ap, n: &negotiation{akm: akmPSK, mfp: tt.mfp}}, overNL80211: tt.overNL80211})
			})
			got := attrs{}
			for _, typ := range []uint16{
				unix.NL80211_ATTR_SOCKET_OWNER,
				unix.NL80211_ATTR_CONTROL_PORT,
				unix.NL80211_ATTR_CONTROL_PORT_OVER_NL80211,
				unix.NL80211_ATTR_USE_MFP,
			} {
				if b, ok := a[typ]; ok {
					got[typ] = append([]byte{}, b...)
				}
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("attributes of CONNECT mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// Our Extended Capabilities element goes after our RSN element,
// also to an open network, which has none.
func TestConnectExtCapa(t *testing.T) {
	ap := &bss{ssid: []byte("test"), bssid: net.HardwareAddr{2, 0, 0, 0, 0, 1}, freqMHz: 2437}
	extCapa := extCapaElement(nil)
	for _, tt := range []struct {
		name string
		n    *negotiation
		want []byte
	}{
		{"PSK", &negotiation{akm: akmPSK, own: ownRSNE}, append(bytes.Clone(ownRSNE), extCapa...)},
		{"open", &negotiation{akm: akmOpen}, extCapa},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := commandOf(t, unix.NL80211_CMD_CONNECT, func(nl *nl80211) error {
				return nl.connect(&joining{candidate: &candidate{bss: ap, n: tt.n}, extCapa: extCapa})
			})
			if got := a[unix.NL80211_ATTR_IE]; !bytes.Equal(got, tt.want) {
				t.Errorf("NL80211_ATTR_IE = %x, want %x", got, tt.want)
			}
		})
	}
}

// Messages 2/4 and 4/4 of the first handshake, and EAP before it,
// go out unencrypted; once the AP uses the pairwise key, nothing does
// (see handshake.inClear).
func TestSendEAPOLInClear(t *testing.T) {
	ap := []byte{2, 0, 0, 0, 0, 1}
	frame := []byte{2, 3, 0, 0}
	for _, inClear := range []bool{true, false} {
		a := commandOf(t, unix.NL80211_CMD_CONTROL_PORT_FRAME, func(nl *nl80211) error {
			return nl.sendEAPOL(ap, frame, inClear)
		})
		if _, got := a[unix.NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT]; got != inClear {
			t.Errorf("sendEAPOL(inClear: %v): NO_ENCRYPT = %v", inClear, got)
		}
		if !bytes.Equal(a[unix.NL80211_ATTR_FRAME], frame) || !bytes.Equal(a[unix.NL80211_ATTR_MAC], ap) {
			t.Errorf("sendEAPOL(inClear: %v): frame % x to % x, want % x to % x", inClear, a[unix.NL80211_ATTR_FRAME], a[unix.NL80211_ATTR_MAC], frame, ap)
		}
	}
}

// A group key goes to the kernel under the index the AP gave it
// (the AP alternates, and says in each frame which key it used),
// and with the AP's packet number:
// without it, the kernel would accept the frames
// that the AP sent before we joined, again.
func TestInstallGroupKey(t *testing.T) {
	g := &groupKey{index: 2, key: bytes.Repeat([]byte{0x47}, tkLen), rsc: [6]byte{1, 2, 3, 4, 5, 6}}
	a := commandOf(t, unix.NL80211_CMD_NEW_KEY, func(nl *nl80211) error {
		return nl.installGroupKey(cipherCCMP, g)
	})
	key, err := parseAttrs(a[unix.NL80211_ATTR_KEY])
	if err != nil {
		t.Fatal(err)
	}
	cipher, _ := key.uint32(unix.NL80211_KEY_CIPHER)
	typ, _ := key.uint32(unix.NL80211_KEY_TYPE)
	if cipher != cipherCCMP || typ != unix.NL80211_KEYTYPE_GROUP {
		t.Errorf("cipher %08x, type %d, want CCMP, group", cipher, typ)
	}
	want := attrs{
		unix.NL80211_KEY_IDX:  {2},
		unix.NL80211_KEY_DATA: g.key,
		unix.NL80211_KEY_SEQ:  g.rsc[:],
	}
	delete(key, unix.NL80211_KEY_CIPHER)
	delete(key, unix.NL80211_KEY_TYPE)
	if diff := cmp.Diff(want, key); diff != "" {
		t.Errorf("key attributes mismatch (-want +got):\n%s", diff)
	}
}

// The events socket hears the events of all interfaces,
// and the frames of all protocols on the control port.
func TestEventFromMessage(t *testing.T) {
	const ifindex = 3
	ap := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	frame := []byte{2, 3, 0, 0}
	controlPort := func(ifindex uint32, ethertype uint16) []byte {
		return encodeAttrs(t, func(ae *netlink.AttributeEncoder) {
			ae.Uint32(unix.NL80211_ATTR_IFINDEX, ifindex)
			ae.Uint16(unix.NL80211_ATTR_CONTROL_PORT_ETHERTYPE, ethertype)
			ae.Bytes(unix.NL80211_ATTR_FRAME, frame)
			ae.Bytes(unix.NL80211_ATTR_MAC, ap)
		})
	}
	disconnected := func(encode func(ae *netlink.AttributeEncoder)) []byte {
		return encodeAttrs(t, func(ae *netlink.AttributeEncoder) {
			encode(ae)
			ae.Uint16(unix.NL80211_ATTR_REASON_CODE, reasonDeauthLeaving)
		})
	}
	const preauthentication = 0x88c7
	for _, tt := range []struct {
		name      string
		cmd       uint8
		data      []byte
		want      bool // an event
		wantFrame bool // an EAPOL frame
	}{
		{name: "an EAPOL frame", cmd: unix.NL80211_CMD_CONTROL_PORT_FRAME, data: controlPort(ifindex, etherTypeEAPOL), want: true, wantFrame: true},
		{name: "an EAPOL frame of another interface", cmd: unix.NL80211_CMD_CONTROL_PORT_FRAME, data: controlPort(ifindex+1, etherTypeEAPOL)},
		// Not for the key handshake.
		{name: "a frame of another protocol", cmd: unix.NL80211_CMD_CONTROL_PORT_FRAME, data: controlPort(ifindex, preauthentication), want: true},
		{name: "a notification", cmd: unix.NL80211_CMD_DISCONNECT, data: disconnected(func(ae *netlink.AttributeEncoder) { ae.Uint32(unix.NL80211_ATTR_IFINDEX, ifindex) }), want: true},
		// It would end our connection.
		{name: "a notification of another interface", cmd: unix.NL80211_CMD_DISCONNECT, data: disconnected(func(ae *netlink.AttributeEncoder) { ae.Uint32(unix.NL80211_ATTR_IFINDEX, ifindex+1) })},
		{name: "a notification of no interface", cmd: unix.NL80211_CMD_DISCONNECT, data: disconnected(func(*netlink.AttributeEncoder) {})},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ev, ok := eventFromMessage(genetlink.Message{Header: genetlink.Header{Command: tt.cmd}, Data: tt.data}, ifindex)
			if ok != tt.want {
				t.Fatalf("eventFromMessage() = %+v, %v, want an event: %v", ev, ok, tt.want)
			}
			switch {
			case !tt.wantFrame && ev.frame != nil:
				t.Errorf("frame %x, want none: the handshake would take it for an EAPOL frame", ev.frame)
			case tt.wantFrame && (!bytes.Equal(ev.frame, frame) || !bytes.Equal(ev.from, ap) || ev.enc != frameEncrypted):
				t.Errorf("frame %x from %v (encryption %d), want %x from %v, encrypted", ev.frame, ev.from, ev.enc, frame, ap)
			case tt.want && !tt.wantFrame && ev.cmd != tt.cmd:
				t.Errorf("command %d, want %d", ev.cmd, tt.cmd)
			}
		})
	}
}

// The kernel marks a dump of something that changed while it dumped:
// entries can be missing.
func TestCompleteDump(t *testing.T) {
	whole := []netlink.Message{{}, {}}
	interrupted := []netlink.Message{{}, {Header: netlink.Header{Flags: netlink.DumpInterrupted}}}
	refused := errors.New("operation not permitted")
	for _, tt := range []struct {
		name    string
		replies [][]netlink.Message // of one try after the other
		err     error
		want    int // the try whose result counts
	}{
		{name: "whole", replies: [][]netlink.Message{whole}, want: 1},
		{name: "interrupted once", replies: [][]netlink.Message{interrupted, whole}, want: 2},
		// An inconsistent result beats none.
		{name: "interrupted every time", replies: [][]netlink.Message{interrupted, interrupted, interrupted}, want: 3},
		{name: "refused", replies: [][]netlink.Message{nil}, err: refused},
	} {
		t.Run(tt.name, func(t *testing.T) {
			try := 0
			msgs, err := completeDump(func() ([]genetlink.Message, []netlink.Message, error) {
				try++
				if try > len(tt.replies) {
					t.Fatalf("try %d, want %d at most", try, len(tt.replies))
				}
				// The result says which try it is from.
				return make([]genetlink.Message, try), tt.replies[try-1], tt.err
			})
			if err != tt.err {
				t.Fatalf("completeDump() = %v, want %v", err, tt.err)
			}
			if len(msgs) != tt.want {
				t.Errorf("the result is from try %d, want %d", len(msgs), tt.want)
			}
		})
	}
}
