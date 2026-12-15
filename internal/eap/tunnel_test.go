package eap

import (
	"bytes"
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
