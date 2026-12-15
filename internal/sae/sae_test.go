package sae

import (
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"testing"

	"filippo.io/bigmod"
	"filippo.io/nistec"
	"github.com/google/go-cmp/cmp"
)

// The test vectors of IEEE 802.11-2020, Annex J.10,
// as in hostap's src/common/common_module_tests.c (sae_tests).
var (
	j10Addr1    = net.HardwareAddr{0x4d, 0x3f, 0x2f, 0xff, 0xe3, 0x87}
	j10Addr2    = net.HardwareAddr{0xa5, 0xd8, 0xaa, 0x95, 0x8e, 0x3c}
	j10Password = []byte("mekmitasdigoat")
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func scalarHex(t testing.TB, s string) *bigmod.Nat {
	t.Helper()
	n, err := bigmod.NewNat().SetBytes(unhex(t, s), modQ)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func j10PWE(t testing.TB) *nistec.P256Point {
	t.Helper()
	pwe, err := huntAndPeck(j10Password, j10Addr1, j10Addr2)
	if err != nil {
		t.Fatal(err)
	}
	return pwe
}

// keysHex returns what a side derived, for comparison with a vector.
func keysHex(s *side) map[string]string {
	return map[string]string{
		"KCK":   hex.EncodeToString(s.kck[:]),
		"PMK":   hex.EncodeToString(s.pmk[:]),
		"PMKID": hex.EncodeToString(s.pmkid[:]),
	}
}

func TestHuntingAndPecking(t *testing.T) {
	s := newSideWith(j10PWE(t),
		scalarHex(t, "992465fd3daa3c60aa6565b7f62a2a7f2e12dd12f198faf4fbed89d7ff1ace94"),
		scalarHex(t, "9507a90f777a044d6a0830b91ea3d5dd70bece44e1acffb86983b5e1bf9fb322"))
	want := "2e2c0f0db52440ad146d967114ce005ce1eab0aa2c2e5c2871b774f6c2575c65" +
		"d5ad9e00829707aa36ba8b859738fc961d08243505f47c035376d7ac4bc8d7b9" +
		"5083bf43827d0fc31ed778dd3671fd21a46d1091d64b6f9a1e1272621325dbe1"
	if diff := cmp.Diff(want, hex.EncodeToString(s.own.bytes())); diff != "" {
		t.Fatalf("commit mismatch (-want +got):\n%s", diff)
	}
	peer, err := parseCommit(unhex(t, "591b96f3397fb945100848e7b550543b6720d88337ee93fc49fd6df7e08b5223"+
		"e71b9bb048d3873f20556953a96c91536fd8ee6ca9b4a68a148b056a909be03e"+
		"83ae208f60f8ef5537858074db06687032399862999b511e0a1552a5fea317c2"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.process(peer); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(map[string]string{
		"KCK":   "1e733f6d9bd53256287304338831b09a39406d121017073a5c30db36f36cb81a",
		"PMK":   "4e4dfab1a2dd8ac1a91790f953faaa452ae5c6873ab75b63605ba663f8a7fe59",
		"PMKID": "8747a600eea3f9f22475df58ca1e5498",
	}, keysHex(s)); diff != "" {
		t.Errorf("keys mismatch (-want +got):\n%s", diff)
	}
}

func TestHashToElement(t *testing.T) {
	pt, err := passwordPoint([]byte("byteme"), j10Password, []byte("psk4internet"))
	if err != nil {
		t.Fatal(err)
	}
	pwe, err := pweFromPT(pt,
		net.HardwareAddr{0x00, 0x09, 0x5b, 0x66, 0xec, 0x1e},
		net.HardwareAddr{0x00, 0x0b, 0x6b, 0xd9, 0x02, 0x46})
	if err != nil {
		t.Fatal(err)
	}
	want := "c93049b9e64000f848201649e999f2b5c22dea69b5632c9df4d633b8aa1f6c1e" +
		"73634e94b53d82e7383a8d258199d9dc1a5ee8269d060382ccbf33e614ff59a0"
	if diff := cmp.Diff(want, hex.EncodeToString(pwe.Bytes()[1:])); diff != "" {
		t.Errorf("PWE mismatch (-want +got):\n%s", diff)
	}
}

// TestSSWU uses the vectors of RFC 9380, J.1.1
// (P256_XMD:SHA-256_SSWU_RO_ and _NU_),
// whose map_to_curve is the same as IEEE 802.11's.
// They take both branches (x1 and x2),
// which the vector of TestHashToElement does not.
// The point for u = 0, the exceptional case, was computed with Python.
func TestSSWU(t *testing.T) {
	for _, tt := range []struct {
		name string
		u    string
		want string // x and y
	}{
		{`RO msg="" u0`, "ad5342c66a6dd0ff080df1da0ea1c04b96e0330dd89406465eeba11582515009",
			"ab640a12220d3ff283510ff3f4b1953d09fad35795140b1c5d64f313967934d5dccb558863804a881d4fff3455716c836cef230e5209594ddd33d85c565b19b1"},
		{`RO msg="" u1`, "8c0f1d43204bd6f6ea70ae8013070a1518b43873bcd850aafa0a9e220e2eea5a",
			"51cce63c50d972a6e51c61334f0f4875c9ac1cd2d3238412f84e31da7d980ef5b45d1a36d00ad90e5ec7840a60a4de411917fbe7c82c3949a6e699e5a1b66aac"},
		{`RO msg="abc" u0`, "afe47f2ea2b10465cc26ac403194dfb68b7f5ee865cda61e9f3e07a537220af1",
			"5219ad0ddef3cc49b714145e91b2f7de6ce0a7a7dc7406c7726c7e373c58cb487950144e52d30acbec7b624c203b1996c99617d0b61c2442354301b191d93ecf"},
		{`RO msg="abc" u1`, "379a27833b0bfe6f7bdca08e1e83c760bf9a338ab335542704edcd69ce9e46e0",
			"019b7cb4efcfeaf39f738fe638e31d375ad6837f58a852d032ff60c69ee3875f589a62d2b22357fed5449bc38065b760095ebe6aeac84b01156ee4252715446e"},
		{`RO msg="abcdef0123456789" u0`, "0fad9d125a9477d55cf9357105b0eb3a5c4259809bf87180aa01d651f53d312c",
			"a17bdf2965eb88074bc01157e644ed409dac97cfcf0c61c998ed0fa45e79e4a24f1bc80c70d411a3cc1d67aeae6e726f0f311639fee560c7f5a664554e3c9c2e"},
		{`RO msg="abcdef0123456789" u1`, "b68597377392cd3419d8fcc7d7660948c8403b19ea78bbca4b133c9d2196c0fb",
			"7da48bb67225c1a17d452c983798113f47e438e4202219dd0715f8419b274d66b765696b2913e36db3016c47edb99e24b1da30e761a8a3215dc0ec4d8f96e6f9"},
		{`RO msg="q128_qqqqqqqqqqq…" u0`, "3bbc30446f39a7befad080f4d5f32ed116b9534626993d2cc5033f6f8d805919",
			"c76aaa823aeadeb3f356909cb08f97eee46ecb157c1f56699b5efebddf0e6398776a6f45f528a0e8d289a4be12c4fab80762386ec644abf2bffb9b627e4352b1"},
		{`RO msg="q128_qqqqqqqqqqq…" u1`, "76bb02db019ca9d3c1e02f0c17f8baf617bbdae5c393a81d9ce11e3be1bf1d33",
			"418ac3d85a5ccc4ea8dec14f750a3a9ec8b85176c95a7022f391826794eb5a75fd6604f69e9d9d2b74b072d14ea13050db72c932815523305cb9e807cc900aff"},
		{`RO msg="a512_aaaaaaaaaaa…" u0`, "4ebc95a6e839b1ae3c63b847798e85cb3c12d3817ec6ebc10af6ee51adb29fec",
			"d88b989ee9d1295df413d4456c5c850b8b2fb0f5402cc5c4c7e815412e926db8bb4a1edeff506cf16def96afff41b16fc74f6dbd55c2210e5b8f011ba32f4f40"},
		{`RO msg="a512_aaaaaaaaaaa…" u1`, "4e21af88e22ea80156aff790750121035b3eefaa96b425a8716e0d20b4e269ee",
			"a281e34e628f3a4d2a53fa87ff973537d68ad4fbc28d3be5e8d9f6a2571c5a4bf6ed88a7aab56a488100e6f1174fa9810b47db13e86be999644922961206e184"},
		{`NU msg="" u0`, "b22d487045f80e9edcb0ecc8d4bf77833e2bf1f3a54004d7df1d57f4802d311f",
			"f871caad25ea3b59c16cf87c1894902f7e7b2c822c3d3f73596c5ace8ddd14d187b9ae23335bee057b99bac1e68588b18b5691af476234b8971bc4f011ddc99b"},
		{`NU msg="abc" u0`, "c7f96eadac763e176629b09ed0c11992225b3a5ae99479760601cbd69c221e58",
			"fc3f5d734e8dce41ddac49f47dd2b8a57257522a865c124ed02b92b5237befa4fe4d197ecf5a62645b9690599e1d80e82c500b22ac705a0b421fac7b47157866"},
		{`NU msg="abcdef0123456789" u0`, "314e8585fa92068b3ea2c3bab452d4257b38be1c097d58a21890456c2929614d",
			"f164c6674a02207e414c257ce759d35eddc7f55be6d7f415e2cc177e5d8faa843aa274881d30db70485368c0467e97da0e73c18c1d00f34775d012b6fcee7f97"},
		{`NU msg="q128_qqqqqqqqqqq…" u0`, "752d8eaa38cd785a799a31d63d99c2ae4261823b4a367b133b2c6627f48858ab",
			"324532006312be4f162614076460315f7a54a6f85544da773dc659aca03118538d8197374bcd52de2acfefc8a54fe2c8d8bebd2a39f16be9b710e4b1af6ef883"},
		{`NU msg="a512_aaaaaaaaaaa…" u0`, "0e1527840b9df2dfbef966678ff167140f2b27c4dccd884c25014dce0e41dfa3",
			"5c4bad52f81f39c8e8de1260e9a06d72b8b00a0829a8ea004a610b0691bea5d9c801e7c0782af1f74f24fc385a8555da0582032a3ce038de637ccdcb16f7ef7b"},
		{"u=0", "0000000000000000000000000000000000000000000000000000000000000000",
			"a528bd8696bdaf996c65b982d94959d3146fe6a020693090bdba13132375f224" +
				"0e5fb73d16791ce358fb5adb2d33668a3b24099fd8d401f6685e0e994fb4d756"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			u, err := bigmod.NewNat().SetBytes(unhex(t, tt.u), modP)
			if err != nil {
				t.Fatal(err)
			}
			p, err := sswu(u)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, hex.EncodeToString(p.Bytes()[1:])); diff != "" {
				t.Errorf("point mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// TestTwoSides runs SAE between two sides:
// they agree on keys and confirm each other,
// unless their passwords differ.
func TestTwoSides(t *testing.T) {
	for _, tt := range []struct {
		name     string
		password string
		agree    bool
	}{
		{"SamePassword", "mekmitasdigoat", true},
		{"WrongPassword", "mekmitasdigoaT", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pwe, err := huntAndPeck([]byte(tt.password), j10Addr2, j10Addr1)
			if err != nil {
				t.Fatal(err)
			}
			a, b := newSide(j10PWE(t)), newSide(pwe)
			for _, x := range []struct{ s, peer *side }{{a, b}, {b, a}} {
				peer, err := parseCommit(x.peer.own.bytes())
				if err != nil {
					t.Fatal(err)
				}
				if err := x.s.process(peer); err != nil {
					t.Fatal(err)
				}
			}
			if agree := a.pmk == b.pmk && b.verifies(1, a.ownConfirm(1)); agree != tt.agree {
				t.Errorf("sides agree: %v, want %v", agree, tt.agree)
			}
			// The PMKID only depends on the scalars.
			if a.pmkid != b.pmkid {
				t.Errorf("PMKIDs differ: %x, %x", a.pmkid, b.pmkid)
			}
			if string(a.ownConfirm(1)) == string(a.ownConfirm(2)) {
				t.Error("confirm does not depend on the send-confirm counter")
			}
		})
	}
}

// TestRecording checks key derivation and confirms against an exchange
// between hostapd and wpa_supplicant 2.12 on mac80211_hwsim
// (WPA3-Personal, hunting and pecking):
// hostapd -d -K logs k and the keys,
// the commits and confirms are from a capture of the authentication frames.
func TestRecording(t *testing.T) {
	sta, err := parseCommit(unhex(t, "a1693bf28b82ebb4afdbd1d0fce1465ac5de1fe0e869322ed6a0234f1d74150d"+
		"4b2684b91ed30e86115631d9b03b26a3aa4d452c08d4f9984a2255938887caef"+
		"7a192ca9465bd562495f067c0cdf7e4985b4a007d709ae28aa3dfec4a7ebc94b"))
	if err != nil {
		t.Fatal(err)
	}
	ap, err := parseCommit(unhex(t, "1f311274495eb3c16de0e6328317cddf12045562c0815139db02fe905efa8d08"+
		"87de485e856220ecc31fcd1ac07615ed6e9db89c0c8c6615cea699e58f0899dd"+
		"612ee9ab1fdb77e53711e8d56ce20c9cb2aa1bf5bed8388ed2d2db3dd1ec7230"))
	if err != nil {
		t.Fatal(err)
	}
	s := &side{own: sta, peer: ap}
	s.deriveKeys(unhex(t, "62d4711f72521d411acaec7f5cad0b6a8cc59b61f82d49755b767c09ec2feca4"))
	if diff := cmp.Diff(map[string]string{
		"KCK":   "f6b4375bf8bef10ca7965993c3670f856ac5d7231d42cfd3458d9165ef812a9b",
		"PMK":   "83510df7dcf2de5493c9ed2cfffeab341a0f673441bcf4eb683a7e16ca9513de",
		"PMKID": "c09a4e66d4e19f761dbcb8037ff91439",
	}, keysHex(s)); diff != "" {
		t.Errorf("keys mismatch (-want +got):\n%s", diff)
	}
	want := "5ab99dfa09113808b1471db33e719b5491fe7a4c5dacc6d2ba0f1a63e0e40060"
	if diff := cmp.Diff(want, hex.EncodeToString(s.ownConfirm(1))); diff != "" {
		t.Errorf("the station's confirm mismatch (-want +got):\n%s", diff)
	}
	if !s.verifies(1, unhex(t, "7ab316b0975b53bdd478f91f07e959e4c7c2a52e1462b0f1dc644d676cc94302")) {
		t.Error("the AP's confirm does not verify")
	}
}

func TestParseCommit(t *testing.T) {
	valid := newSide(j10PWE(t)).own.bytes()
	with := func(f func(b []byte)) []byte {
		b := append([]byte(nil), valid...)
		f(b)
		return b
	}
	for _, tt := range []struct {
		name string
		b    []byte
		want string
	}{
		{"Short", valid[1:], "length"},
		{"ScalarZero", with(func(b []byte) { clear(b[:feLen]) }), "scalar"},
		{"ScalarOne", with(func(b []byte) { clear(b[:feLen]); b[feLen-1] = 1 }), "scalar"},
		{"ScalarQ", with(func(b []byte) { copy(b, modQ.Nat().Bytes(modQ)) }), "scalar"},
		{"NotOnCurve", with(func(b []byte) { b[len(b)-1] ^= 1 }), "curve"},
		{"XIsP", with(func(b []byte) { copy(b[feLen:], modP.Nat().Bytes(modP)) }), "curve"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := parseCommit(tt.b); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("parseCommit() = %v, want error containing %q", err, tt.want)
			}
		})
	}
}

// TestOwnScalar checks that random numbers
// which add up to a scalar of 0 or 1 are drawn again (12.4.5.3).
func TestOwnScalar(t *testing.T) {
	pwe := j10PWE(t)
	n := func(v uint) *bigmod.Nat { return bigmod.NewNat().SetUint(v).ExpandFor(modQ) }
	minus := func(v uint) *bigmod.Nat { return n(0).Sub(n(v), modQ) }
	for _, tt := range []struct {
		name          string
		private, mask *bigmod.Nat
		valid         bool
	}{
		{"Zero", n(5), minus(5), false},
		{"One", n(5), minus(4), false},
		{"Two", n(5), minus(3), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if valid := newSideWith(pwe, tt.private, tt.mask) != nil; valid != tt.valid {
				t.Errorf("commit made: %v, want %v", valid, tt.valid)
			}
		})
	}
}

// TestInfinity checks that a commit which makes K the point at infinity
// is rejected (12.4.5.4):
// its element is the negated scalar multiple of the PWE.
// An attacker cannot know the PWE,
// but a check that is never tested might as well not exist.
func TestInfinity(t *testing.T) {
	pwe := j10PWE(t)
	s := newSide(pwe)
	scalar := scalarHex(t, "591b96f3397fb945100848e7b550543b6720d88337ee93fc49fd6df7e08b5223")
	element, err := nistec.NewP256Point().ScalarMult(pwe, scalar.Bytes(modQ))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := parseCommit((&commit{scalar: scalar, element: element.Negate(element)}).bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.process(peer); err == nil || !strings.Contains(err.Error(), "infinity") {
		t.Errorf("process() = %v, want an error about the point at infinity", err)
	}
	if s.peer != nil || s.pmk != [32]byte{} {
		t.Errorf("process() derived keys: PMK %x", s.pmk)
	}
}

// TestReflection checks that our own commit, sent back to us, is refused:
// our own confirm, sent back as well, would verify.
func TestReflection(t *testing.T) {
	s := newSide(j10PWE(t))
	reflected, err := parseCommit(s.own.bytes())
	if err != nil {
		t.Fatal(err)
	}
	err = s.process(reflected)
	if !errors.Is(err, errReflected) {
		t.Errorf("process(our own commit) = %v, want %v", err, errReflected)
	}
	if err == nil && s.verifies(1, s.ownConfirm(1)) {
		t.Error("our own confirm verifies as the peer's")
	}
}

// TestHuntRounds checks that hunting and pecking goes on
// after the first counter that hits (here, the second one).
// That every round does the same work, no test shows.
func TestHuntRounds(t *testing.T) {
	_, _, rounds, err := hunt(j10Password, j10Addr1, j10Addr2)
	if err != nil {
		t.Fatal(err)
	}
	if rounds != minRounds {
		t.Errorf("hunt() tried %d counters, want %d", rounds, minRounds)
	}
}
