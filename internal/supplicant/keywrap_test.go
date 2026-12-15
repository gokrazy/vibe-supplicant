package supplicant

import (
	"bytes"
	"crypto/aes"
	"encoding/binary"
	"encoding/json"
	"os"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// aesKeyWrap is RFC 3394, 2.2.1. Only the test AP wraps.
func aesKeyWrap(kek, plaintext []byte) []byte {
	block, err := aes.NewCipher(kek)
	if err != nil {
		panic(err)
	}
	n := len(plaintext) / 8
	a := binary.BigEndian.Uint64(keyWrapIV[:])
	r := bytes.Clone(plaintext)
	var buf [aes.BlockSize]byte
	for j := range 6 {
		for i := 1; i <= n; i++ {
			binary.BigEndian.PutUint64(buf[:], a)
			copy(buf[8:], r[(i-1)*8:i*8])
			block.Encrypt(buf[:], buf[:])
			a = binary.BigEndian.Uint64(buf[:]) ^ uint64(n*j+i)
			copy(r[(i-1)*8:], buf[8:])
		}
	}
	return append(binary.BigEndian.AppendUint64(nil, a), r...)
}

// RFC 3394, 4.1.
func TestKeyWrap(t *testing.T) {
	kek := unhex(t, "000102030405060708090A0B0C0D0E0F")
	plain := unhex(t, "00112233445566778899AABBCCDDEEFF")
	wrapped := unhex(t, "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5")

	if diff := cmp.Diff(wrapped, aesKeyWrap(kek, plain)); diff != "" {
		t.Errorf("aesKeyWrap mismatch (-want +got):\n%s", diff)
	}
	got, err := aesKeyUnwrap(kek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(plain, got); diff != "" {
		t.Errorf("aesKeyUnwrap mismatch (-want +got):\n%s", diff)
	}

	long := bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 7)
	if got, err := aesKeyUnwrap(kek, aesKeyWrap(kek, long)); err != nil || !bytes.Equal(got, long) {
		t.Errorf("round trip of %d bytes = %x, %v", len(long), got, err)
	}
}

func TestKeyUnwrapRejects(t *testing.T) {
	kek := unhex(t, "000102030405060708090A0B0C0D0E0F")
	wrapped := unhex(t, "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5")

	for i := range wrapped {
		tampered := bytes.Clone(wrapped)
		tampered[i] ^= 1
		if _, err := aesKeyUnwrap(kek, tampered); err != errKeyUnwrap {
			t.Errorf("byte %d flipped: err = %v, want %v", i, err, errKeyUnwrap)
		}
	}
	other := bytes.Clone(kek)
	other[0] ^= 1
	if _, err := aesKeyUnwrap(other, wrapped); err != errKeyUnwrap {
		t.Errorf("wrong KEK: err = %v, want %v", err, errKeyUnwrap)
	}
	for _, n := range []int{0, 8, 16, 23, 25} {
		if _, err := aesKeyUnwrap(kek, make([]byte, n)); err == nil || err == errKeyUnwrap {
			t.Errorf("%d-byte ciphertext: err = %v, want a length error", n, err)
		}
	}
}

// wycheproofTest is a test case of Project Wycheproof
// (see testdata/wycheproof/README.md), with its byte strings in hexadecimal.
type wycheproofTest struct {
	ID      int    `json:"tcId"`
	Comment string `json:"comment"`
	Key     string `json:"key"`
	Msg     string `json:"msg"`
	CT      string `json:"ct"`
	Tag     string `json:"tag"`
	Result  string `json:"result"` // valid, invalid, or acceptable
}

func wycheproofTests(t *testing.T, name string) []wycheproofTest {
	t.Helper()
	b, err := os.ReadFile("testdata/wycheproof/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		TestGroups []struct {
			Tests []wycheproofTest `json:"tests"`
		} `json:"testGroups"`
	}
	if err := json.Unmarshal(b, &file); err != nil {
		t.Fatal(err)
	}
	var tests []wycheproofTest
	for _, g := range file.TestGroups {
		tests = append(tests, g.Tests...)
	}
	if len(tests) == 0 {
		t.Fatalf("%s: no tests", name)
	}
	return tests
}

// Only valid vectors may unwrap.
// "Acceptable" ones wrap an 8-byte key,
// which RFC 3394 allows as a special case and IEEE 802.11 never uses.
func TestKeyUnwrapWycheproof(t *testing.T) {
	for _, tt := range wycheproofTests(t, "aes_wrap_test.json") {
		got, err := aesKeyUnwrap(unhex(t, tt.Key), unhex(t, tt.CT))
		if valid := tt.Result == "valid"; valid != (err == nil) || valid && !bytes.Equal(got, unhex(t, tt.Msg)) {
			t.Errorf("test %d (%s, %s): aesKeyUnwrap = %x, %v", tt.ID, tt.Result, tt.Comment, got, err)
		}
	}
}
