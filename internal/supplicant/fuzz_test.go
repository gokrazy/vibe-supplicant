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
		// marshal sets the length field, which parseKeyFrame does not check.
		consistent := int(k.Length) == len(k.raw)-4
		if got := k.marshal(); consistent && !bytes.Equal(got, k.raw) {
			t.Errorf("marshal(parse(%x)) = %x", b, got)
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
			resp, err := sta.handle(frame)
			if err != nil {
				continue
			}
			if len(resp.reply) < keyHeaderLen {
				t.Errorf("state %d: response without a reply", state)
			}
			if resp.pairwiseKey == nil && resp.groupKey == nil {
				continue
			}
			if m, err := parseKeyFrame(frame); err != nil || ap.ptk == nil || !ap.ptk.verifies(m) {
				t.Errorf("state %d: keys from a frame without a valid MIC", state)
			}
		}
	})
}
