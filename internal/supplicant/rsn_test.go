package supplicant

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// The RSN element of a hostapd AP with wpa=2, WPA-PSK and CCMP.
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
			akms:         []uint32{akmPSK},
			capabilities: 0x000c,
		}},
		{name: "ours", raw: ownRSNE, want: &rsnInfo{
			group:    cipherCCMP,
			pairwise: []uint32{cipherCCMP},
			akms:     []uint32{akmPSK},
		}},
		{name: "transition mode", raw: unhex(t, "30180100000fac040100000fac040200000fac02000fac088c00"), want: &rsnInfo{
			group:        cipherCCMP,
			pairwise:     []uint32{cipherCCMP},
			akms:         []uint32{akmPSK, 0x000fac08},
			capabilities: 0x008c,
		}},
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
	for _, tt := range []struct {
		name    string
		ri      rsnInfo
		wantErr string
	}{
		{name: "WPA2-PSK", ri: rsnInfo{group: cipherCCMP, pairwise: []uint32{cipherCCMP}, akms: []uint32{akmPSK}}},
		{name: "with TKIP for WPA1 stations", ri: rsnInfo{group: 0x000fac02, pairwise: []uint32{0x000fac02, cipherCCMP}, akms: []uint32{akmPSK}}, wantErr: "group cipher"},
		{name: "GCMP only", ri: rsnInfo{group: cipherCCMP, pairwise: []uint32{0x000fac08}, akms: []uint32{akmPSK}}, wantErr: "no CCMP"},
		{name: "WPA3 only", ri: rsnInfo{group: cipherCCMP, pairwise: []uint32{cipherCCMP}, akms: []uint32{0x000fac08}}, wantErr: "no PSK"},
		{name: "MFP required", ri: rsnInfo{group: cipherCCMP, pairwise: []uint32{cipherCCMP}, akms: []uint32{akmPSK}, capabilities: 0x00c0}, wantErr: "management frame protection"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := negotiate(&tt.ri)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("negotiate() = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}
