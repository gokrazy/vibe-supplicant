package supplicant

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// The RSN element of a hostapd AP with wpa=2, WPA-PSK and CCMP.
// ownRSNE is what we send to an AP without management frame protection.
var ownRSNE = []byte{
	elemRSN, 20,
	1, 0, // version 1
	0x00, 0x0f, 0xac, 4, // group cipher: CCMP
	1, 0, 0x00, 0x0f, 0xac, 4, // 1 pairwise cipher: CCMP
	1, 0, 0x00, 0x0f, 0xac, 2, // 1 AKM: PSK
	0, 0, // capabilities: none
}

var apRSNE = []byte{
	elemRSN, 20,
	1, 0,
	0x00, 0x0f, 0xac, 4,
	1, 0, 0x00, 0x0f, 0xac, 4,
	1, 0, 0x00, 0x0f, 0xac, 2,
	0x0c, 0x00, // capabilities: 16 replay counters for each key
}

func TestParseRSNE(t *testing.T) {
	for _, tt := range []struct {
		name    string
		raw     []byte
		want    *rsnInfo
		wantErr string
	}{
		{name: "hostapd", raw: apRSNE, want: &rsnInfo{
			group:        cipherCCMP,
			pairwise:     []uint32{cipherCCMP},
			akms:         []uint32{akmPSK.suite},
			capabilities: 0x000c,
		}},
		{name: "ours", raw: ownRSNE, want: &rsnInfo{
			group:    cipherCCMP,
			pairwise: []uint32{cipherCCMP},
			akms:     []uint32{akmPSK.suite},
		}},
		{name: "transition mode", raw: unhex(t, "30180100000fac040100000fac040200000fac02000fac088c00"), want: &rsnInfo{
			group:        cipherCCMP,
			pairwise:     []uint32{cipherCCMP},
			akms:         []uint32{akmPSK.suite, 0x000fac08},
			capabilities: 0x008c,
		}},
		{name: "with PMKIDs and a group management cipher", raw: unhex(t, "303a0100000fac040100000fac040100000fac06c0000200"+
			"000102030405060708090a0b0c0d0e0f"+"101112131415161718191a1b1c1d1e1f"+"000fac06"), want: &rsnInfo{
			group:        cipherCCMP,
			pairwise:     []uint32{cipherCCMP},
			akms:         []uint32{0x000fac06},
			capabilities: 0x00c0,
			mgmt:         cipherBIPCMAC,
		}},
		{name: "PMKIDs past the end", raw: unhex(t, "30160100000fac040100000fac040100000fac06c0000200"), wantErr: "truncated"},
		{name: "no capabilities", raw: apRSNE[:20:20], wantErr: "header"},
		{name: "other element", raw: append([]byte{221}, apRSNE[1:]...), wantErr: "header"},
		{name: "trailing data", raw: append(apRSNE[:len(apRSNE):len(apRSNE)], 0), wantErr: "header"},
		{name: "version 2", raw: unhex(t, "30140200000fac040100000fac040100000fac020c00"), wantErr: "version 2"},
		{name: "count past the end", raw: unhex(t, "30140100000fac040900000fac040100000fac020c00"), wantErr: "truncated"},
		{name: "empty", raw: unhex(t, "3000"), wantErr: "truncated"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseRSNE(tt.raw)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parseRSNE() = %v, %v, want an error containing %q", got, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, got, cmp.AllowUnexported(rsnInfo{})); diff != "" {
				t.Errorf("parseRSNE() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestNegotiate(t *testing.T) {
	const (
		tkip = 0x000fac02
		gcmp = 0x000fac08
		sae  = 0x000fac08
		gmac = 0x000fac0b
	)
	ap := func(change func(*rsnInfo)) *rsnInfo {
		ri := &rsnInfo{group: cipherCCMP, pairwise: []uint32{cipherCCMP}, akms: []uint32{akmPSK.suite}}
		change(ri)
		return ri
	}
	plain := &negotiation{akm: akmPSK, own: ownRSNE}
	mfp := func(capabilities byte) *negotiation {
		return &negotiation{akm: akmPSK, mfp: true, own: unhex(t, fmt.Sprintf("301a0100000fac040100000fac040100000fac02%02x000000000fac06", capabilities))}
	}
	driver := capabilities{mfp: true, mfpOptional: true}
	// A driver whose firmware joins.
	fullMAC := capabilities{mfp: true}
	for _, tt := range []struct {
		name    string
		ri      *rsnInfo
		can     capabilities
		want    *negotiation
		wantErr string
	}{
		{name: "WPA2-PSK", ri: ap(func(*rsnInfo) {}), can: driver, want: plain},
		{name: "with TKIP for WPA1 stations", ri: ap(func(ri *rsnInfo) { ri.group, ri.pairwise = tkip, []uint32{tkip, cipherCCMP} }), can: driver, wantErr: "group cipher"},
		{name: "GCMP only", ri: ap(func(ri *rsnInfo) { ri.pairwise = []uint32{gcmp} }), can: driver, wantErr: "no CCMP"},
		{name: "WPA3 only", ri: ap(func(ri *rsnInfo) { ri.akms = []uint32{sae} }), can: driver, wantErr: "none we can use"},

		{name: "PSK and PSK-SHA256", ri: ap(func(ri *rsnInfo) { ri.akms = []uint32{akmPSK.suite, akmPSKSHA256.suite} }), can: driver, want: &negotiation{
			akm: akmPSKSHA256,
			own: unhex(t, "30140100000fac040100000fac040100000fac060000"),
		}},
		{name: "PSK-SHA256 with MFP required", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSKSHA256.suite}, 0x00c0 }), can: driver, want: &negotiation{
			akm: akmPSKSHA256,
			mfp: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac06c0000000000fac06"),
		}},

		{name: "MFP offered", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0080 }), can: driver, want: mfp(0x80)},
		{name: "MFP offered, BIP-CMAC-128 named", ri: ap(func(ri *rsnInfo) { ri.capabilities, ri.mgmt = 0x0080, cipherBIPCMAC }), can: driver, want: mfp(0x80)},
		{name: "MFP required", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x00c0 }), can: driver, want: mfp(0xc0)},
		{name: "MFP offered, the driver cannot", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0080 }), want: plain},
		{name: "MFP required, the driver cannot", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x00c0 }), wantErr: "the driver does not support"},
		{name: "MFP offered with BIP-GMAC-256", ri: ap(func(ri *rsnInfo) { ri.capabilities, ri.mgmt = 0x0080, gmac }), can: driver, want: plain},
		{name: "MFP required with BIP-GMAC-256", ri: ap(func(ri *rsnInfo) { ri.capabilities, ri.mgmt = 0x00c0, gmac }), can: driver, wantErr: "want BIP-CMAC-128"},
		{name: "MFP required, but not capable", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0040 }), can: driver, wantErr: "invalid RSN capabilities"},

		{name: "MFP offered, the firmware joins", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0080 }), can: fullMAC, want: plain},
		{name: "MFP required, the firmware joins", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x00c0 }), can: fullMAC, want: mfp(0xc0)},
		{name: "we require MFP, the firmware joins", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0080 }), can: capabilities{mfp: true, requireMFP: true}, want: mfp(0xc0)},

		{name: "we require MFP, the AP offers it", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0080 }), can: capabilities{mfp: true, mfpOptional: true, requireMFP: true}, want: mfp(0xc0)},
		{name: "we require MFP, the AP does not offer it", ri: ap(func(*rsnInfo) {}), can: capabilities{mfp: true, requireMFP: true}, wantErr: "does not offer management frame protection"},
		{name: "we require MFP, the driver cannot", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0080 }), can: capabilities{requireMFP: true}, wantErr: "the configuration requires it"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := negotiate(tt.ri, tt.can)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("negotiate() = %+v, %v, want an error containing %q", got, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, got, cmp.AllowUnexported(negotiation{}), cmp.Comparer(func(a, b *akm) bool { return a == b })); diff != "" {
				t.Errorf("negotiate() mismatch (-want +got):\n%s", diff)
			}
			// What we send must parse.
			if _, err := parseRSNE(got.own); err != nil {
				t.Errorf("parseRSNE(own) = %v", err)
			}
		})
	}
}

func TestMarshalRSNE(t *testing.T) {
	for _, raw := range [][]byte{
		ownRSNE,
		apRSNE,
		unhex(t, "301a0100000fac040100000fac040100000fac06c0000000000fac06"), // hostapd, PSK-SHA256 with MFP required
	} {
		ri, err := parseRSNE(raw)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(raw, marshalRSNE(ri)); diff != "" {
			t.Errorf("marshalRSNE(parseRSNE(%x)) mismatch (-want +got):\n%s", raw, diff)
		}
	}
}
