package supplicant

import (
	"net"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestReceived(t *testing.T) {
	own := net.HardwareAddr{2, 0, 0, 0, 1, 0}
	ap := net.HardwareAddr{2, 0, 0, 0, 0, 0}
	frame := func(dst, src net.HardwareAddr, payload string) []byte {
		b := append(append(append([]byte(nil), dst...), src...), 0x88, 0x8e)
		return append(b, payload...)
	}
	for _, tt := range []struct {
		name  string
		frame []byte
		want  string // the payload; empty: not for us
	}{
		{"to us", frame(own, ap, "eapol"), "eapol"},
		// A packet socket also receives what we send.
		{"our own frame", frame(ap, own, "eapol"), ""},
		{"broadcast", frame(net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, ap, "eapol"), ""},
		{"truncated", frame(own, ap, "")[:13], ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			from, payload, ok := received(tt.frame, own)
			if ok != (tt.want != "") {
				t.Fatalf("received() ok = %v, want %v", ok, tt.want != "")
			}
			if !ok {
				return
			}
			if diff := cmp.Diff(ap, from); diff != "" {
				t.Errorf("source mismatch (-want +got):\n%s", diff)
			}
			if string(payload) != tt.want {
				t.Errorf("payload %q, want %q", payload, tt.want)
			}
		})
	}
}

func TestProbeFrame(t *testing.T) {
	own := net.HardwareAddr{2, 0, 0, 0, 1, 0}
	ap := net.HardwareAddr{2, 0, 0, 0, 0, 0}
	want := append([]byte{2, 0, 0, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0x88, 0xb5}, "vibe-supplicant: still there?"...)
	if diff := cmp.Diff(want, probeFrame(ap, own)); diff != "" {
		t.Errorf("probeFrame() mismatch (-want +got):\n%s", diff)
	}
}
