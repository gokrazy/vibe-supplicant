package supplicant

import (
	"bytes"
	"errors"
	"slices"
	"testing"
)

func seedFrames(f *testing.F) {
	for _, r := range recordings {
		for _, s := range []string{r.msg1, r.msg2, r.msg3, r.msg4} {
			f.Add(unhex(f, s))
		}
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
// (The handshake checks its length against the cipher.)
func FuzzParseKeyData(f *testing.F) {
	f.Add(append(bytes.Clone(apRSNE), gtkKDE(1, bytes.Repeat([]byte{0x47}, tkLen))...))
	f.Add([]byte{elemVendor, 0, 0, 0})
	f.Add(igtkKDE(4, [6]byte{1}, bytes.Repeat([]byte{0x49}, tkLen)))
	f.Add(slices.Concat(apRSNE, wifi7.rsne, wifi7.rsne2, wifi7.rsnxe))
	f.Fuzz(func(t *testing.T, b []byte) {
		kd, err := parseKeyData(b)
		if err != nil || kd.gtk == nil {
			return
		}
		if g := kd.gtk; g.index < 1 || g.index > 3 || len(g.key) == 0 || isZero(g.key) {
			t.Errorf("parseKeyData(%x): group key %d of %d bytes", b, g.index, len(g.key))
		}
		if g := kd.igtk; g != nil && (g.isGTK() || g.index > 5 || len(g.key) == 0 || isZero(g.key)) {
			t.Errorf("parseKeyData(%x): IGTK %d of %d bytes", b, g.index, len(g.key))
		}
	})
}

// FuzzHandle feeds a frame to a handshake of each AKM,
// those of WPA2/WPA3-Enterprise included,
// in one of three states:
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
	all := slices.Concat(akms, akmsEAP)
	f.Fuzz(func(t *testing.T, frame []byte) {
		for i := range 3 * len(all) {
			state, akm := i%3, all[i/3]
			ap, sta := newTestPairWith(t, akm)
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
				t.Errorf("%s, state %d: response without a reply", akm.name, state)
			}
			if resp.pairwiseKey == nil && resp.groupKeys == nil {
				continue
			}
			if m, err := parseKeyFrame(frame); err != nil || ap.ptk == nil || !ap.ptk.verifies(m) {
				t.Errorf("%s, state %d: keys from a frame without a valid MIC", akm.name, state)
			}
		}
	})
}

// FuzzAuthenticatedKeyData sends message 3/4,
// or group message 1/2 after a completed handshake,
// with any key data, encrypted and signed as someone
// who knows the passphrase can: every station of a WPA2 network.
// An error must end the connection, and keys must be usable.
func FuzzAuthenticatedKeyData(f *testing.F) {
	const (
		connected = 1 << iota // the 4-way handshake completed
		mfp                   // PSK-SHA256 with management and beacon protection
	)
	gtk := gtkKDE(1, bytes.Repeat([]byte{0x47}, tkLen))
	igtk := igtkKDE(4, [6]byte{1}, bytes.Repeat([]byte{0x49}, tkLen))
	f.Add(byte(0), slices.Concat(apRSNE, gtk))
	f.Add(byte(connected), gtkKDE(2, bytes.Repeat([]byte{0x48}, tkLen)))
	f.Add(byte(mfp), slices.Concat(apRSNE, gtk, igtk))
	f.Add(byte(connected|mfp), slices.Concat(gtk, igtkKDE(5, [6]byte{2}, bytes.Repeat([]byte{0x4a}, tkLen))))
	f.Add(byte(mfp), slices.Concat(apRSNE, gtk, igtk, bigtkKDE(6, [6]byte{3}, bytes.Repeat([]byte{0x42}, tkLen))))
	f.Fuzz(func(t *testing.T, state byte, kd []byte) {
		ap, sta := newTestPair(t)
		if state&mfp != 0 {
			ap, sta = newTestPairWith(t, akmPSKSHA256)
			sta.mfp, sta.beaconProt = true, true
		}
		var frame []byte
		if state&connected != 0 {
			if state&mfp != 0 {
				ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
				mustHandle(t, sta, ap.message3With(apRSNE, ap.gtkKDE(), igtk))
			} else {
				ap.complete(sta)
			}
			frame = ap.groupMessage1With(kd)
		} else {
			ap.receiveMessage2(mustHandle(t, sta, ap.message1()).reply)
			frame = ap.message3With(kd)
		}
		resp, err := sta.handle(frame, frameEncrypted)
		if err != nil {
			if fe := (*fatalError)(nil); !errors.As(err, &fe) {
				t.Errorf("authentic frame ignored, not fatal: %v", err)
			}
			return
		}
		for _, g := range resp.groupKeys {
			switch {
			case len(g.key) == 0 || isZero(g.key):
				t.Errorf("group key %d: %x", g.index, g.key)
			case g.index < 1 || g.index > 7:
				t.Errorf("group key %d", g.index)
			case !g.isGTK() && !sta.mfp:
				t.Errorf("integrity key %d without management frame protection", g.index)
			}
		}
		if k := resp.pairwiseKey; k != nil && isZero(k) {
			t.Error("all-zero pairwise key")
		}
	})
}
