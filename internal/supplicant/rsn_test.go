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
		ft   = 0x000fac04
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
	driver := capabilities{mfp: true, mfpOptional: true, psk: true}
	// A driver whose firmware joins.
	fullMAC := capabilities{mfp: true, psk: true}
	noMFP := capabilities{psk: true}
	wpa3 := capabilities{mfp: true, mfpOptional: true, psk: true, sae: saeByUs}
	for _, tt := range []struct {
		name    string
		ri      *rsnInfo
		rsnxe   string // the AP's RSN extension element, hexadecimal (empty: none)
		can     capabilities
		want    *negotiation
		wantErr string
	}{
		{name: "WPA2-PSK", ri: ap(func(*rsnInfo) {}), can: driver, want: plain},
		{name: "with TKIP for WPA1 stations", ri: ap(func(ri *rsnInfo) { ri.group, ri.pairwise = tkip, []uint32{tkip, cipherCCMP} }), can: driver, wantErr: "group cipher"},
		{name: "GCMP only", ri: ap(func(ri *rsnInfo) { ri.pairwise = []uint32{gcmp} }), can: driver, wantErr: "no CCMP"},
		{name: "fast transition only", ri: ap(func(ri *rsnInfo) { ri.akms = []uint32{ft} }), can: wpa3, wantErr: "authentication methods [000fac04]: none we can use"},

		{name: "WPA3", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmSAE.suite}, 0x00c0 }), can: wpa3, want: &negotiation{
			akm: akmSAE,
			mfp: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac08c0000000000fac06"),
		}},
		{name: "WPA3 with hash to element", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmSAE.suite}, 0x00c0 }), rsnxe: "f40120", can: wpa3, want: &negotiation{
			akm: akmSAE,
			mfp: true,
			h2e: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac08c0000000000fac06"+"f40120"),
		}},
		{name: "an extension element without hash to element", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmSAE.suite}, 0x00c0 }), rsnxe: "f4021000", can: wpa3, want: &negotiation{
			akm: akmSAE,
			mfp: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac08c0000000000fac06"),
		}},
		{name: "transition mode", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: wpa3, want: &negotiation{
			akm: akmSAE,
			mfp: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac0880000000000fac06"),
		}},
		// A firmware that joins does not use optional MFP,
		// but SAE needs it.
		{name: "transition mode, the firmware joins", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: capabilities{mfp: true, psk: true, sae: saeByUs}, want: &negotiation{
			akm: akmSAE,
			mfp: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac0880000000000fac06"),
		}},
		{name: "transition mode, the driver cannot do SAE", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: driver, want: mfp(0x80)},
		{name: "transition mode, the driver cannot do MFP", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: capabilities{psk: true, sae: saeByUs}, want: plain},
		{name: "transition mode, a password too short for PSK", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: capabilities{mfp: true, mfpOptional: true, sae: saeByUs}, want: &negotiation{
			akm: akmSAE,
			mfp: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac0880000000000fac06"),
		}},
		{name: "transition mode, SAE keeps failing", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: capabilities{mfp: true, mfpOptional: true, psk: true, sae: saeByUs, pskFirst: true}, want: mfp(0x80)},
		{name: "WPA3 only, SAE keeps failing", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmSAE.suite}, 0x00c0 }), can: capabilities{mfp: true, mfpOptional: true, psk: true, sae: saeByUs, pskFirst: true}, want: &negotiation{
			akm: akmSAE,
			mfp: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac08c0000000000fac06"),
		}},
		// brcmfmac does not send our elements: we claim no hash to element.
		{name: "WPA3 in firmware", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmSAE.suite}, 0x00c0 }), rsnxe: "f40120", can: capabilities{mfp: true, psk: true, sae: saeInFirmware}, want: &negotiation{
			akm:     akmSAE,
			mfp:     true,
			offload: true,
			own:     unhex(t, "301a0100000fac040100000fac040100000fac08c0000000000fac06"),
		}},
		// The 43430b0 does not pass us a commit with hash to element.
		// The RSNXE is the one brcmfmac gives the firmware.
		{name: "WPA3, SAE by us for the firmware", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmSAE.suite}, 0x00c0 }), rsnxe: "f40120", can: capabilities{mfp: true, psk: true, sae: saeForFirmware}, want: &negotiation{
			akm:      akmSAE,
			mfp:      true,
			external: true,
			own:      unhex(t, "301a0100000fac040100000fac040100000fac08c0000000000fac06"+"f40100"),
		}},
		{name: "transition mode, SAE in firmware", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: capabilities{mfp: true, psk: true, sae: saeInFirmware}, want: &negotiation{
			akm:     akmSAE,
			mfp:     true,
			offload: true,
			own:     unhex(t, "301a0100000fac040100000fac040100000fac0880000000000fac06"),
		}},
		{name: "transition mode, SAE in firmware keeps failing", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: capabilities{mfp: true, psk: true, sae: saeInFirmware, pskFirst: true}, want: plain},
		{name: "SAE without MFP", ri: ap(func(ri *rsnInfo) { ri.akms = []uint32{akmSAE.suite} }), can: wpa3, wantErr: "SAE: needs management frame protection"},
		{name: "WPA3, the driver cannot do SAE", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmSAE.suite}, 0x00c0 }), can: capabilities{mfp: true, psk: true, noSAE: "the driver does not support it"}, wantErr: "authentication methods [SAE]: none we can use; SAE: the driver does not support it"},
		{name: "WPA2, a password too short for PSK", ri: ap(func(*rsnInfo) {}), can: capabilities{mfp: true, sae: saeByUs, noPSK: "needs a passphrase of 8 to 63 characters, or the PSK"}, wantErr: "PSK: needs a passphrase of 8 to 63 characters"},
		// Config.RequireSAE: as without the PSK.
		{name: "WPA2, we require SAE", ri: ap(func(*rsnInfo) {}), can: capabilities{mfp: true, sae: saeByUs, noPSK: "the configuration requires SAE"}, wantErr: "authentication methods [PSK]: none we can use; PSK: the configuration requires SAE"},
		{name: "transition mode, we require SAE, which keeps failing", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: capabilities{mfp: true, mfpOptional: true, sae: saeByUs, pskFirst: true}, want: &negotiation{
			akm: akmSAE,
			mfp: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac0880000000000fac06"),
		}},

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
		{name: "MFP offered, the driver cannot", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0080 }), can: noMFP, want: plain},
		{name: "MFP required, the driver cannot", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x00c0 }), can: noMFP, wantErr: "the driver does not support"},
		{name: "MFP offered with BIP-GMAC-256", ri: ap(func(ri *rsnInfo) { ri.capabilities, ri.mgmt = 0x0080, gmac }), can: driver, want: plain},
		{name: "MFP required with BIP-GMAC-256", ri: ap(func(ri *rsnInfo) { ri.capabilities, ri.mgmt = 0x00c0, gmac }), can: driver, wantErr: "want BIP-CMAC-128"},
		{name: "MFP required, but not capable", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0040 }), can: driver, wantErr: "invalid RSN capabilities"},

		{name: "MFP offered, the firmware joins", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0080 }), can: fullMAC, want: plain},
		{name: "MFP required, the firmware joins", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x00c0 }), can: fullMAC, want: mfp(0xc0)},
		{name: "we require MFP, the firmware joins", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0080 }), can: capabilities{mfp: true, requireMFP: true, psk: true}, want: mfp(0xc0)},

		{name: "we require MFP, the AP offers it", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0080 }), can: capabilities{mfp: true, mfpOptional: true, requireMFP: true, psk: true}, want: mfp(0xc0)},
		{name: "we require MFP, the AP does not offer it", ri: ap(func(*rsnInfo) {}), can: capabilities{mfp: true, requireMFP: true, psk: true}, wantErr: "does not offer management frame protection"},
		{name: "we require MFP, the driver cannot", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0080 }), can: capabilities{requireMFP: true, psk: true}, wantErr: "the configuration requires it"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var rsnxe []byte
			if tt.rsnxe != "" {
				rsnxe = unhex(t, tt.rsnxe)
			}
			got, err := negotiate(tt.ri, rsnxe, tt.can)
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
			own, _, _ := nextElement(got.own)
			if _, err := parseRSNE(own.raw); err != nil {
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
