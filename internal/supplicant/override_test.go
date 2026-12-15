package supplicant

import (
	"testing"

	"github.com/google/go-cmp/cmp"
)

// The RSNX Override element belongs to the overrides.
// With the AP's RSN element goes its RSN extension element:
// what a station without RSN overriding sees.
func TestVariants(t *testing.T) {
	rsnxe := mustHex("f40100") // no hash to element
	ap := &bss{rsnes: [][]byte{apRSNE}, rsnxe: rsnxe, overrides: wifi7}
	overridden := mustHex("f40120")
	want := []variant{
		{rsnSelectionOverride2, mustHex("30140100000fac040100000fac090100000fac18cc00"), overridden},
		{rsnSelectionOverride, mustHex("30140100000fac040100000fac040100000fac08cc00"), overridden},
		{rsnSelectionRSNE, apRSNE, rsnxe},
	}
	if diff := cmp.Diff(want, ap.variants(), cmp.AllowUnexported(variant{})); diff != "" {
		t.Errorf("variants() mismatch (-want +got):\n%s", diff)
	}

	// Without an RSNX Override element, the overrides get it, too.
	ap.overrides.rsnxe = nil
	for _, v := range ap.variants() {
		if diff := cmp.Diff(rsnxe, v.rsnxe); diff != "" {
			t.Errorf("selection %d: RSN extension element mismatch (-want +got):\n%s", v.selection, diff)
		}
	}
}
