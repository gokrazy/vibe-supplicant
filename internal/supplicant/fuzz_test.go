package supplicant

import (
	"bytes"
	"testing"
)

func seedFrames(f *testing.F) {
	for _, s := range []string{recording.msg1, recording.msg2, recording.msg3, recording.msg4} {
		f.Add(unhex(f, s))
	}
}

func FuzzParseKeyFrame(f *testing.F) {
	seedFrames(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		k, err := parseKeyFrame(b)
		if err != nil {
			return
		}
		if got := k.marshal(); !bytes.Equal(got, k.raw) {
			t.Errorf("marshal(parse(%x)) = %x", b, got)
		}
	})
}

// Whatever the key data is, parseKeyData must not panic,
// and a group key it returns must be usable as one.
func FuzzParseKeyData(f *testing.F) {
	f.Add(append(bytes.Clone(apRSNE), gtkKDE(1, bytes.Repeat([]byte{0x47}, tkLen))...))
	f.Add([]byte{elemVendor, 0, 0, 0})
	f.Add(igtkKDE(4, [6]byte{1}, bytes.Repeat([]byte{0x49}, tkLen)))
	f.Fuzz(func(t *testing.T, b []byte) {
		kd, err := parseKeyData(b)
		if err != nil || kd.gtk == nil {
			return
		}
		if g := kd.gtk; g.index < 1 || g.index > 3 || len(g.key) != tkLen || isZero(g.key) {
			t.Errorf("parseKeyData(%x): group key %d of %d bytes", b, g.index, len(g.key))
		}
		if g := kd.igtk; g != nil && (!g.isIGTK() || g.index > 5 || len(g.key) != tkLen || isZero(g.key)) {
			t.Errorf("parseKeyData(%x): IGTK %d of %d bytes", b, g.index, len(g.key))
		}
	})
}

// FuzzHandle feeds a frame to a handshake in one of three states:
// new, after message 1/4, and after a completed 4-way handshake.
// Whatever the frame is, handle must not panic,
// and must not hand out keys for a frame the AP did not sign.
func FuzzHandle(f *testing.F) {
	seedFrames(f)
	ap, sta := newTestPair(f)
	m1 := ap.message1()
	f.Add(m1)
	ap.receiveMessage2(mustHandle(f, sta, m1).reply)
	f.Add(ap.message3())
	f.Add(ap.groupMessage1())
	f.Fuzz(func(t *testing.T, frame []byte) {
		for state := range 3 {
			ap, sta := newTestPair(t)
			if state >= 1 {
				ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
			}
			if state >= 2 {
				mustHandle(t, sta, ap.message3())
			}
			resp, err := sta.handle(frame, frameEncryption(state))
			if err != nil {
				continue
			}
			if len(resp.reply) < keyHeaderLen {
				t.Errorf("state %d: response without a reply", state)
			}
			if resp.pairwiseKey == nil && resp.groupKeys == nil {
				continue
			}
			if m, err := parseKeyFrame(frame); err != nil || ap.ptk == nil || !ap.ptk.verifies(m) {
				t.Errorf("state %d: keys from a frame without a valid MIC", state)
			}
		}
	})
}
