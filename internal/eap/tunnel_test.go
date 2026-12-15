package eap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestFraming(t *testing.T) {
	msg := bytes.Repeat([]byte("0123456789"), 300) // 3000 bytes: 3 fragments
	var a, b framing
	data := a.send(msg)
	var got []byte
	for i := 0; ; i++ {
		m, complete, resp, err := b.receive(data)
		if err != nil {
			t.Fatal(err)
		}
		if complete {
			got = m
			break
		}
		if !bytes.Equal(resp, []byte{0}) {
			t.Fatalf("fragment %d: response %x, want an ACK", i, resp)
		}
		// The ACK goes back to a, which sends the next fragment.
		if _, _, data, err = a.receive(resp); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(got, msg) {
		t.Errorf("reassembled %d bytes, want %d", len(got), len(msg))
	}
}

// What a server can make us buffer is bounded,
// and the lengths it announces must be right.
func TestFramingLengths(t *testing.T) {
	var f framing
	for _, data := range [][]byte{
		{flagLength, 0, 0x10, 0, 1},    // 1 MiB
		{flagLength, 0x80, 0, 0, 0, 1}, // 2 GiB: negative as a 32-bit int
		{flagLength, 0, 0},             // a truncated length
		{},                             // no flags
	} {
		var p *packetError
		if _, _, _, err := f.receive(data); !errors.As(err, &p) {
			t.Errorf("receive(%x) = %v, want a packetError", data, err)
		}
	}
	fragment := append([]byte{flagMore}, make([]byte, maxMessage/4)...)
	for i := range 5 {
		_, _, _, err := f.receive(fragment)
		if (err != nil) != (i == 4) {
			t.Errorf("fragment %d of %d bytes: %v", i, len(fragment)-1, err)
		}
	}

	// A length on the server's ACK of our fragment is about nothing:
	// it must not count for the server's next message.
	f = framing{}
	f.send(make([]byte, 3*fragmentSize))
	if _, _, _, err := f.receive([]byte{flagLength, 0, 0, 0x01, 0xf4}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := f.receive([]byte{0, 1}); err == nil {
		t.Error("data from the server while we send fragments: no error")
	}
	for f.out != nil {
		f.receive([]byte{0})
	}
	if m, complete, _, err := f.receive([]byte{0, 1, 2, 3}); err != nil || !complete || len(m) != 3 {
		t.Errorf("message after an ACK with a length: %x, %v, %v; want 3 bytes", m, complete, err)
	}

	// The first fragment's length counts, even 0.
	f = framing{}
	if _, _, _, err := f.receive([]byte{flagLength | flagMore, 0, 0, 0, 0, 1}); err != nil {
		t.Fatal(err)
	}
	if _, complete, _, err := f.receive([]byte{0, 2}); err == nil || complete {
		t.Errorf("2 bytes after announcing 0: %v, %v; want an error", complete, err)
	}
}

// FuzzFraming feeds a sequence of fragments
// (each with a 2-byte length in front) to the reassembly,
// which sends a message of its own first if the first byte is odd,
// so that the server's ACKs of our fragments are exercised too.
// A *packetError must leave the framing as it was.
func FuzzFraming(f *testing.F) {
	var a framing
	first := a.send(bytes.Repeat([]byte{1}, 2000))
	seed := func(sending byte, fragments ...[]byte) []byte {
		b := []byte{sending}
		for _, frag := range fragments {
			b = binary.BigEndian.AppendUint16(b, uint16(len(frag)))
			b = append(b, frag...)
		}
		return b
	}
	f.Add(seed(0, first, a.nextFragment()))
	f.Add(seed(0, []byte{flagLength | flagMore, 0, 0, 0, 10, 1, 2}, []byte{0, 3}))
	f.Add(seed(1, []byte{0}, []byte{flagLength, 0, 0, 1, 0}, []byte{0, 1, 2, 3}))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) < 1 {
			return
		}
		var r framing
		if b[0]&1 != 0 {
			r.send(bytes.Repeat([]byte{2}, 3*fragmentSize))
		}
		b = b[1:]
		for len(b) >= 2 {
			n := min(int(binary.BigEndian.Uint16(b)), len(b)-2)
			data := b[2 : 2+n]
			b = b[2+n:]
			sending := r.out != nil
			before := r
			before.in = bytes.Clone(r.in)
			msg, complete, resp, err := r.receive(data)
			if pe := (*packetError)(nil); errors.As(err, &pe) {
				if !bytes.Equal(r.in, before.in) || r.inTotal != before.inTotal || r.haveTotal != before.haveTotal || len(r.out) != len(before.out) {
					t.Fatalf("receive(%x) = %v changed the framing: %+v, was %+v", data, err, r, before)
				}
				continue
			}
			if err != nil {
				return
			}
			switch {
			case complete && len(msg) > maxMessage:
				t.Fatalf("message of %d bytes", len(msg))
			case sending && (complete || len(resp) < 1 || len(resp) > 1+4+fragmentSize):
				t.Fatalf("while sending: complete %v, response of %d bytes; want our next fragment", complete, len(resp))
			case !sending && !complete && !bytes.Equal(resp, []byte{0}):
				t.Fatalf("incomplete, response %x, want an ACK", resp)
			}
		}
	})
}
