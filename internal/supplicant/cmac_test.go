package supplicant

import "testing"

// RFC 4493, 4.
func TestAESCMAC(t *testing.T) {
	key := unhex(t, "2b7e151628aed2a6abf7158809cf4f3c")
	msg := unhex(t, "6bc1bee22e409f96e93d7e117393172a"+
		"ae2d8a571e03ac9c9eb76fac45af8e51"+
		"30c81c46a35ce411e5fbc1191a0a52ef"+
		"f69f2445df4f9b17ad2b417be66c3710")
	for _, tt := range []struct {
		len  int
		want string
	}{
		{0, "bb1d6929e95937287fa37d129b756746"},
		{16, "070a16b46b4d4144f79bdd9dd04a287c"},
		{40, "dfa66747de9ae63030ca32611497c827"},
		{64, "51f0bebf7e3b9d92fc49741779363cfe"},
	} {
		if got := aesCMAC(key, msg[:tt.len]); got != [16]byte(unhex(t, tt.want)) {
			t.Errorf("AES-CMAC of %d bytes = %x, want %s", tt.len, got, tt.want)
		}
	}
}

// The tag must match for valid vectors,
// and must not match the modified tags of invalid ones.
func TestAESCMACWycheproof(t *testing.T) {
	for _, tt := range wycheproofTests(t, "aes_cmac_test.json") {
		got := aesCMAC(unhex(t, tt.Key), unhex(t, tt.Msg))
		if match := got == [16]byte(unhex(t, tt.Tag)); match != (tt.Result == "valid") {
			t.Errorf("test %d (%s, %s): AES-CMAC = %x, tag %s", tt.ID, tt.Result, tt.Comment, got, tt.Tag)
		}
	}
}
