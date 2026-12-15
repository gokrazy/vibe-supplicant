package eap

import (
	"bytes"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestAVP(t *testing.T) {
	type avp struct {
		Code, Vendor uint32
		Mandatory    bool
		Data         []byte
	}
	want := []avp{
		{Code: avpUserName, Mandatory: true, Data: []byte("alice")},
		{Code: avpMSCHAPChallenge, Vendor: vendorMicrosoft, Mandatory: true, Data: bytes.Repeat([]byte{1}, 16)},
	}
	var b []byte
	for _, a := range want {
		b = appendAVP(b, a.Code, a.Vendor, a.Data)
	}
	if len(b) != 16+28 {
		t.Fatalf("%d bytes, want %d", len(b), 16+28)
	}
	var got []avp
	for len(b) > 0 {
		code, vendor, mandatory, data, rest, err := nextAVP(b)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, avp{code, vendor, mandatory, data})
		b = rest
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("AVPs (-want +got):\n%s", diff)
	}
}
