package supplicant

import (
	"errors"
	"fmt"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/sys/unix"
)

func TestFailedOnOurSide(t *testing.T) {
	lost := local(fmt.Errorf("lost events from the kernel: %w", unix.ENOBUFS))
	for _, tt := range []struct {
		name string
		res  result
		err  error
		want bool
	}{
		{"the kernel refuses", result{cause: causeLocal}, local(unix.EINVAL), true},
		{"after a connection that lasted", result{cause: causeLocal, lasted: true}, local(unix.EINVAL), false},
		{"the AP's doing", result{cause: causeAP}, errors.New("deauthenticated"), false},
		{"lost events", result{cause: causeLocal}, lost, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := failedOnOurSide(tt.res, tt.err); got != tt.want {
				t.Errorf("failedOnOurSide(%+v, %v) = %v, want %v", tt.res, tt.err, got, tt.want)
			}
		})
	}
}

func TestBackoff(t *testing.T) {
	const s = time.Second
	failed := func(c cause) result { return result{cause: c} }
	for _, tt := range []struct {
		name    string
		results []result
		want    []time.Duration
	}{
		{
			name:    "the AP refuses us",
			results: []result{failed(causeAP), failed(causeAP), failed(causeAP), failed(causeAP), failed(causeAP)},
			want:    []time.Duration{5 * s, 10 * s, 20 * s, 30 * s, 30 * s},
		},
		{
			name: "wrong passphrase",
			results: []result{
				failed(causeCredentials), failed(causeCredentials), failed(causeCredentials), failed(causeCredentials),
				failed(causeCredentials), failed(causeCredentials), failed(causeCredentials), failed(causeCredentials),
			},
			want: []time.Duration{5 * s, 10 * s, 20 * s, 40 * s, 80 * s, 160 * s, 300 * s, 300 * s},
		},
		{
			name:    "a connection that lasted starts over",
			results: []result{failed(causeAP), failed(causeAP), {lasted: true}, failed(causeAP)},
			want:    []time.Duration{5 * s, 10 * s, 1 * s, 5 * s},
		},
		{
			name:    "the AP is gone, comes back and is gone again",
			results: []result{failed(causeNoAP), failed(causeNoAP), failed(causeAP), failed(causeNoAP)},
			want:    []time.Duration{5 * s, 10 * s, 5 * s, 5 * s},
		},
		{
			name:    "our side",
			results: []result{failed(causeLocal), failed(causeLocal)},
			want:    []time.Duration{5 * s, 10 * s},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := newBackoff()
			var got []time.Duration
			for _, res := range tt.results {
				got = append(got, b.after(res))
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("delays mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCause(t *testing.T) {
	err := errors.New("boom")
	if got := causeOf(err); got != causeAP {
		t.Errorf("causeOf(unmarked) = %d, want causeAP", got)
	}
	marked := fmt.Errorf("wrapped: %w", local(err))
	if got := causeOf(marked); got != causeLocal {
		t.Errorf("causeOf(local) = %d, want causeLocal", got)
	}
	// The first mark stays.
	if got := causeOf(withCause(causeCredentials, marked)); got != causeLocal {
		t.Errorf("causeOf(marked twice) = %d, want causeLocal", got)
	}
	if local(nil) != nil {
		t.Error("local(nil) is not nil")
	}
	if !errors.Is(marked, err) {
		t.Error("a marked error does not unwrap")
	}
}

func TestSAEFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ap := net.HardwareAddr{2, 0, 0, 0, 0, 1}
		var (
			saeFailed = result{ap: ap, sae: true}
			saeLocal  = result{ap: ap, sae: true, cause: causeLocal}
			saeLasted = result{ap: ap, sae: true, authorized: true, lasted: true}
			saeShort  = result{ap: ap, sae: true, authorized: true} // authorized, but over early
			pskFailed = result{ap: ap}
			pskLasted = result{ap: ap, authorized: true, lasted: true}
		)
		c := &conn{avoids: make(map[string]time.Time), pmk: testPMK(), logf: t.Logf}
		step := func(res result, want bool) {
			t.Helper()
			c.finished(res)
			if got := c.pskFirst(); got != want {
				t.Errorf("after %+v: PSK first: %v, want %v", res, got, want)
			}
		}
		// Failures on our side do not count,
		// and a connection with SAE that lasts starts the count again.
		step(saeFailed, false)
		step(saeFailed, false)
		step(saeLocal, false)
		// Neither does an end after the connection was authorized: SAE worked.
		step(saeShort, false)
		step(saeLasted, false)
		step(saeFailed, false)
		step(saeFailed, false)
		step(saeFailed, true)
		// A connection with PSK changes nothing:
		// the next attempts use PSK right away.
		step(pskLasted, true)
		// After a while, we try SAE again.
		time.Sleep(retrySAEAfter)
		if c.pskFirst() {
			t.Errorf("PSK first after %v, want SAE first again", retrySAEAfter)
		}
		// If PSK fails as well, we are back to SAE.
		step(saeFailed, false)
		step(saeFailed, false)
		step(saeFailed, true)
		step(pskFailed, false)
	})
}

func TestAvoids(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &conn{avoids: make(map[string]time.Time)}
		ap1, ap2, ap3 := net.HardwareAddr{1}, net.HardwareAddr{2}, net.HardwareAddr{3}
		c.finished(result{ap: ap1, cause: causeAP})
		c.finished(result{ap: ap2, cause: causeLocal}) // not the AP's fault
		c.finished(result{ap: ap3, lasted: true})
		c.finished(result{cause: causeNoAP})
		if _, ok := c.avoids[string(ap1)]; !ok || len(c.avoids) != 1 {
			t.Errorf("avoids = %v, want only AP 1", c.avoids)
		}
		time.Sleep(avoidFailedAP + time.Second)
		c.finished(result{cause: causeNoAP})
		if len(c.avoids) != 0 {
			t.Errorf("avoids = %v after %v, want none", c.avoids, avoidFailedAP)
		}
	})
}
