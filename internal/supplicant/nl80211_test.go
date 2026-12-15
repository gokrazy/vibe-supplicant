package supplicant

import (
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

// The tests of what goes to the kernel and comes from it
// run against a genltest connection in place of the kernel's.

func encodeAttrs(t testing.TB, fn func(ae *netlink.AttributeEncoder)) []byte {
	ae := netlink.NewAttributeEncoder()
	fn(ae)
	b, err := ae.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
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
	a, err := parseAttrs(data)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// What CONNECT carries besides the network:
// the control port holds back everything but EAPOL frames
// until we authorize the connection.
func TestConnect(t *testing.T) {
	a := commandOf(t, unix.NL80211_CMD_CONNECT, func(nl *nl80211) error {
		ap := &bss{ssid: []byte("test"), bssid: net.HardwareAddr{2, 0, 0, 0, 0, 1}, freqMHz: 2437}
		return nl.connect(ap, nil)
	})
	if diff := cmp.Diff([]byte{}, a[unix.NL80211_ATTR_CONTROL_PORT]); diff != "" {
		t.Errorf("NL80211_ATTR_CONTROL_PORT mismatch (-want +got):\n%s", diff)
	}
}

// The events socket hears the events of all interfaces.
func TestEventFromMessage(t *testing.T) {
	const ifindex = 3
	disconnected := func(encode func(ae *netlink.AttributeEncoder)) []byte {
		return encodeAttrs(t, func(ae *netlink.AttributeEncoder) {
			encode(ae)
			ae.Uint16(unix.NL80211_ATTR_REASON_CODE, reasonDeauthLeaving)
		})
	}
	for _, tt := range []struct {
		name string
		cmd  uint8
		data []byte
		want bool // an event
	}{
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
			if tt.want && ev.cmd != tt.cmd {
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
