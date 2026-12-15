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
		ft   = 0x000fac04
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
	driver := capabilities{ciphers: withBIP, mfpOptional: true, psk: true}
	// A driver whose firmware joins.
	fullMAC := capabilities{ciphers: withBIP, psk: true}
	noMFP := capabilities{psk: true}
	wpa3 := capabilities{ciphers: withBIP, mfpOptional: true, psk: true, sae: saeByUs}
	enterprise := capabilities{ciphers: withBIP, mfpOptional: true, eap: true}
	// A driver with all the ciphers we implement, like mac80211's.
	wifi6 := capabilities{mfpOptional: true, psk: true, ciphers: []uint32{
		cipherCCMP, cipherGCMP, cipherGCMP256, cipherCCMP256, cipherBIPCMAC, cipherBIPGMAC, cipherBIPGMAC256, cipherBIPCMAC256,
	}}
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
		// Also with a driver that can do TKIP: we do not handle its keys.
		{name: "with TKIP, and a driver that has it", ri: ap(func(ri *rsnInfo) { ri.group, ri.pairwise = tkip, []uint32{tkip, cipherCCMP} }), can: capabilities{ciphers: append([]uint32{tkip}, withBIP...), mfpOptional: true, psk: true}, wantErr: "group cipher 000fac02, which is not implemented"},
		{name: "GCMP only, which the driver cannot do", ri: ap(func(ri *rsnInfo) { ri.pairwise = []uint32{cipherGCMP} }), can: driver, wantErr: "pairwise ciphers [GCMP]: none we and the driver support"},
		{name: "GCMP only", ri: ap(func(ri *rsnInfo) { ri.pairwise = []uint32{cipherGCMP} }), can: wifi6, want: &negotiation{
			akm:     akmPSK,
			ciphers: cipherSuites{pairwise: cipherGCMP, group: cipherCCMP},
			own:     unhex(t, "30140100000fac040100000fac080100000fac020000"),
		}},
		// Our order of preference, not the AP's.
		{name: "all pairwise ciphers", ri: ap(func(ri *rsnInfo) { ri.pairwise = []uint32{cipherCCMP, cipherGCMP, cipherCCMP256, cipherGCMP256} }), can: wifi6, want: &negotiation{
			akm:     akmPSK,
			ciphers: cipherSuites{pairwise: cipherGCMP256, group: cipherCCMP},
			own:     unhex(t, "30140100000fac040100000fac090100000fac020000"),
		}},
		{name: "all pairwise ciphers, a driver with CCMP only", ri: ap(func(ri *rsnInfo) { ri.pairwise = []uint32{cipherGCMP256, cipherCCMP} }), can: driver, want: plain},
		{name: "GCMP-256 and BIP-GMAC-256", ri: ap(func(ri *rsnInfo) {
			ri.group, ri.pairwise, ri.capabilities, ri.mgmt = cipherGCMP256, []uint32{cipherGCMP256}, 0x00c0, cipherBIPGMAC256
		}), can: wifi6, want: &negotiation{
			akm:     akmPSK,
			mfp:     true,
			ciphers: cipherSuites{pairwise: cipherGCMP256, group: cipherGCMP256, mgmt: cipherBIPGMAC256},
			own:     unhex(t, "301a0100000fac090100000fac090100000fac02c0000000000fac0c"),
		}},
		{name: "a group cipher the driver cannot do", ri: ap(func(ri *rsnInfo) { ri.group = cipherGCMP256 }), can: driver, wantErr: "group cipher GCMP-256, which the driver does not support"},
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
		{name: "WPA3 with SAE-EXT-KEY", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmSAE.suite, akmSAEExtKey.suite}, 0x00c0 }), rsnxe: "f40120", can: wpa3, want: &negotiation{
			akm: akmSAEExtKey,
			mfp: true,
			h2e: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac18c0000000000fac06"+"f40120"),
		}},
		// SAE-EXT-KEY is defined only with hash to element.
		{name: "SAE-EXT-KEY, the AP hunts and pecks", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmSAE.suite, akmSAEExtKey.suite}, 0x00c0 }), can: wpa3, want: &negotiation{
			akm: akmSAE,
			mfp: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac08c0000000000fac06"),
		}},
		{name: "SAE-EXT-KEY, SAE in firmware", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmSAE.suite, akmSAEExtKey.suite}, 0x00c0 }), rsnxe: "f40120", can: capabilities{ciphers: withBIP, sae: saeInFirmware}, want: &negotiation{
			akm:     akmSAE,
			mfp:     true,
			offload: true,
			own:     unhex(t, "301a0100000fac040100000fac040100000fac08c0000000000fac06"),
		}},
		{name: "SAE-EXT-KEY only, the AP hunts and pecks", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmSAEExtKey.suite}, 0x00c0 }), can: wpa3, wantErr: "authentication methods [SAE-EXT-KEY]: none we can use; SAE-EXT-KEY: needs hash to element, which the AP does not offer"},
		{name: "SAE-EXT-KEY only, SAE in firmware", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmSAEExtKey.suite}, 0x00c0 }), rsnxe: "f40120", can: capabilities{ciphers: withBIP, sae: saeInFirmware}, wantErr: "SAE-EXT-KEY: needs hash to element, which the firmware does not do"},
		{name: "SAE-EXT-KEY, SAE keeps failing", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAEExtKey.suite}, 0x0080 }), rsnxe: "f40120", can: capabilities{ciphers: withBIP, mfpOptional: true, psk: true, sae: saeByUs, pskFirst: true}, want: mfp(0x80)},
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
		{name: "transition mode, the firmware joins", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: capabilities{ciphers: withBIP, psk: true, sae: saeByUs}, want: &negotiation{
			akm: akmSAE,
			mfp: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac0880000000000fac06"),
		}},
		{name: "transition mode, the driver cannot do SAE", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: driver, want: mfp(0x80)},
		{name: "transition mode, the driver cannot do MFP", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: capabilities{psk: true, sae: saeByUs}, want: plain},
		{name: "transition mode, a password too short for PSK", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: capabilities{ciphers: withBIP, mfpOptional: true, sae: saeByUs}, want: &negotiation{
			akm: akmSAE,
			mfp: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac0880000000000fac06"),
		}},
		{name: "transition mode, SAE keeps failing", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: capabilities{ciphers: withBIP, mfpOptional: true, psk: true, sae: saeByUs, pskFirst: true}, want: mfp(0x80)},
		{name: "WPA3 only, SAE keeps failing", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmSAE.suite}, 0x00c0 }), can: capabilities{ciphers: withBIP, mfpOptional: true, psk: true, sae: saeByUs, pskFirst: true}, want: &negotiation{
			akm: akmSAE,
			mfp: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac08c0000000000fac06"),
		}},
		// brcmfmac does not send our elements: we claim no hash to element.
		{name: "WPA3 in firmware", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmSAE.suite}, 0x00c0 }), rsnxe: "f40120", can: capabilities{ciphers: withBIP, psk: true, sae: saeInFirmware}, want: &negotiation{
			akm:     akmSAE,
			mfp:     true,
			offload: true,
			own:     unhex(t, "301a0100000fac040100000fac040100000fac08c0000000000fac06"),
		}},
		// The 43430b0 does not pass us a commit with hash to element.
		// The RSNXE is the one brcmfmac gives the firmware.
		{name: "WPA3, SAE by us for the firmware", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmSAE.suite}, 0x00c0 }), rsnxe: "f40120", can: capabilities{ciphers: withBIP, psk: true, sae: saeForFirmware}, want: &negotiation{
			akm:      akmSAE,
			mfp:      true,
			external: true,
			own:      unhex(t, "301a0100000fac040100000fac040100000fac08c0000000000fac06"+"f40100"),
		}},
		{name: "transition mode, SAE in firmware", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: capabilities{ciphers: withBIP, psk: true, sae: saeInFirmware}, want: &negotiation{
			akm:     akmSAE,
			mfp:     true,
			offload: true,
			own:     unhex(t, "301a0100000fac040100000fac040100000fac0880000000000fac06"),
		}},
		{name: "transition mode, SAE in firmware keeps failing", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: capabilities{ciphers: withBIP, psk: true, sae: saeInFirmware, pskFirst: true}, want: plain},
		{name: "SAE without MFP", ri: ap(func(ri *rsnInfo) { ri.akms = []uint32{akmSAE.suite} }), can: wpa3, wantErr: "SAE: needs management frame protection"},
		{name: "WPA3, the driver cannot do SAE", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmSAE.suite}, 0x00c0 }), can: capabilities{ciphers: withBIP, psk: true, noSAE: "the driver does not support it"}, wantErr: "authentication methods [SAE]: none we can use; SAE: the driver does not support it"},
		{name: "WPA2, a password too short for PSK", ri: ap(func(*rsnInfo) {}), can: capabilities{ciphers: withBIP, sae: saeByUs, noPSK: "needs a passphrase of 8 to 63 characters, or the PSK"}, wantErr: "PSK: needs a passphrase of 8 to 63 characters"},
		// Config.RequireSAE: as without the PSK.
		{name: "WPA2, we require SAE", ri: ap(func(*rsnInfo) {}), can: capabilities{ciphers: withBIP, sae: saeByUs, noPSK: "the configuration requires SAE"}, wantErr: "authentication methods [PSK]: none we can use; PSK: the configuration requires SAE"},
		{name: "transition mode, we require SAE, which keeps failing", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akmPSK.suite, akmSAE.suite}, 0x0080 }), can: capabilities{ciphers: withBIP, mfpOptional: true, sae: saeByUs, pskFirst: true}, want: &negotiation{
			akm: akmSAE,
			mfp: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac0880000000000fac06"),
		}},

		{name: "PSK and PSK-SHA256", ri: ap(func(ri *rsnInfo) { ri.akms = []uint32{akmPSK.suite, akmPSKSHA256.suite} }), can: driver, want: &negotiation{
			akm: akmPSKSHA256,
			own: unhex(t, "30140100000fac040100000fac040100000fac060000"),
		}},
		{name: "WPA2-Enterprise", ri: ap(func(ri *rsnInfo) { ri.akms = []uint32{akm8021X.suite} }), can: enterprise, want: &negotiation{
			akm: akm8021X,
			own: unhex(t, "30140100000fac040100000fac040100000fac010000"),
		}},
		{name: "WPA2-Enterprise with both AKMs", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akm8021X.suite, akm8021XSHA256.suite}, 0x0080 }), can: enterprise, want: &negotiation{
			akm: akm8021XSHA256,
			mfp: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac0580000000000fac06"),
		}},
		{name: "WPA3-Enterprise only mode", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akm8021XSHA256.suite}, 0x00c0 }), can: enterprise, want: &negotiation{
			akm: akm8021XSHA256,
			mfp: true,
			own: unhex(t, "301a0100000fac040100000fac040100000fac05c0000000000fac06"),
		}},
		{name: "WPA3-Enterprise 192-bit mode", ri: ap(func(ri *rsnInfo) { ri.akms, ri.capabilities = []uint32{akm8021XSuiteB192}, 0x00c0 }), can: enterprise, wantErr: "authentication methods [000fac0c]: none we can use (WPA3-Enterprise 192-bit mode is not implemented)"},
		{name: "an EAP configuration, a network with a passphrase", ri: ap(func(*rsnInfo) {}), can: enterprise, wantErr: "authentication methods [PSK]: none we can use (the configuration is for WPA2/WPA3-Enterprise, which the network does not offer)"},
		{name: "a passphrase, an Enterprise network", ri: ap(func(ri *rsnInfo) { ri.akms = []uint32{akm8021X.suite} }), can: driver, wantErr: "authentication methods [802.1X]: none we can use; 802.1X: WPA2/WPA3-Enterprise needs an EAP configuration"},
		// An AP that offers both to one configuration: no such network, but an attacker's.
		{name: "an EAP configuration, PSK and 802.1X", ri: ap(func(ri *rsnInfo) { ri.akms = []uint32{akmPSK.suite, akm8021X.suite} }), can: enterprise, want: &negotiation{
			akm: akm8021X,
			own: unhex(t, "30140100000fac040100000fac040100000fac010000"),
		}},
		{name: "a passphrase, PSK and 802.1X", ri: ap(func(ri *rsnInfo) { ri.akms = []uint32{akmPSK.suite, akm8021X.suite} }), can: driver, want: plain},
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
		{name: "MFP offered with BIP-GMAC-128", ri: ap(func(ri *rsnInfo) { ri.capabilities, ri.mgmt = 0x0080, cipherBIPGMAC }), can: driver, want: plain},
		{name: "MFP required with BIP-GMAC-128", ri: ap(func(ri *rsnInfo) { ri.capabilities, ri.mgmt = 0x00c0, cipherBIPGMAC }), can: driver, wantErr: "requires management frame protection with BIP-GMAC-128, which the driver does not support"},
		{name: "MFP required with a cipher we do not know", ri: ap(func(ri *rsnInfo) { ri.capabilities, ri.mgmt = 0x00c0, 0x000fac77 }), can: wifi6, wantErr: "requires management frame protection with 000fac77, which is not implemented"},
		{name: "MFP required, but not capable", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0040 }), can: driver, wantErr: "invalid RSN capabilities"},

		{name: "MFP offered, the firmware joins", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0080 }), can: fullMAC, want: plain},
		{name: "MFP required, the firmware joins", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x00c0 }), can: fullMAC, want: mfp(0xc0)},
		{name: "we require MFP, the firmware joins", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0080 }), can: capabilities{ciphers: withBIP, requireMFP: true, psk: true}, want: mfp(0xc0)},

		{name: "we require MFP, the AP offers it", ri: ap(func(ri *rsnInfo) { ri.capabilities = 0x0080 }), can: capabilities{ciphers: withBIP, mfpOptional: true, requireMFP: true, psk: true}, want: mfp(0xc0)},
		{name: "we require MFP, the AP does not offer it", ri: ap(func(*rsnInfo) {}), can: capabilities{ciphers: withBIP, requireMFP: true, psk: true}, wantErr: "does not offer management frame protection"},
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
			// Rows that say nothing of ciphers mean CCMP and BIP-CMAC-128.
			want := *tt.want
			if want.ciphers == (cipherSuites{}) {
				want.ciphers = cipherSuites{pairwise: cipherCCMP, group: cipherCCMP}
				if want.mfp {
					want.ciphers.mgmt = cipherBIPCMAC
				}
			}
			if diff := cmp.Diff(&want, got, cmp.AllowUnexported(negotiation{}, cipherSuites{}), cmp.Comparer(func(a, b *akm) bool { return a == b })); diff != "" {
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
