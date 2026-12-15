package supplicant

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/sys/unix"
)

func TestOperstateMessage(t *testing.T) {
	m := operstateMessage(7, linkModeDormant, operUp)
	if m.Header.Type != unix.RTM_SETLINK {
		t.Errorf("type %d, want RTM_SETLINK", m.Header.Type)
	}
	want := []byte{
		unix.AF_UNSPEC, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // ifinfomsg, little endian
		5, 0, unix.IFLA_LINKMODE, 0, linkModeDormant, 0, 0, 0,
		5, 0, unix.IFLA_OPERSTATE, 0, operUp, 0, 0, 0,
	}
	if diff := cmp.Diff(want, m.Data); diff != "" {
		t.Errorf("data mismatch (-want +got):\n%s", diff)
	}
}
