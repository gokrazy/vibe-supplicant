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
