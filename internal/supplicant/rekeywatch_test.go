package supplicant

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestRekeyWatch(t *testing.T) {
	for _, tt := range []struct {
		name  string
		after []time.Duration // between renewals, the first one since the start
		want  time.Duration   // the interval it learned (0: none)
		logs  int             // at most this many log messages
	}{
		{"too few", []time.Duration{17 * time.Second, time.Minute}, 0, 0},
		{"regular", []time.Duration{17 * time.Second, time.Minute, time.Minute}, time.Minute, 1},
		// Real intervals differ a little: that is no news for the log.
		{"regular for hours", []time.Duration{17 * time.Second, time.Minute, time.Minute + 3*time.Millisecond, time.Minute - 2*time.Millisecond, time.Minute + time.Second, time.Minute}, time.Minute + time.Second, 1},
		{"jitter", []time.Duration{17 * time.Second, 60 * time.Second, 55 * time.Second}, time.Minute, 1},
		{"irregular", []time.Duration{17 * time.Second, time.Minute, 2 * time.Minute}, 0, 0},
		{"too often", []time.Duration{time.Second, time.Second, time.Second}, 0, 0},
		// A renewal sooner than expected (a station left) keeps the interval.
		{"early", []time.Duration{0, time.Minute, time.Minute, 10 * time.Second}, time.Minute, 1},
		// Twice early, at the same interval
		// (the AP renewed when a station left, and did not restart its timer):
		// no shorter interval, or the deadline would come with the AP's timer.
		{"early twice", []time.Duration{0, time.Minute, time.Minute, 30 * time.Second, 30 * time.Second}, time.Minute, 1},
		// A later one: the AP's interval changed, and is learned again.
		{"slower", []time.Duration{0, time.Minute, time.Minute, 10 * time.Minute}, 0, 1},
		{"slower, learned", []time.Duration{0, time.Minute, time.Minute, 10 * time.Minute, 10 * time.Minute}, 10 * time.Minute, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var w rekeyWatch
			now := time.Unix(0, 0)
			var logged []string
			for _, d := range tt.after {
				now = now.Add(d)
				if msg := w.renewed(now); msg != "" {
					logged = append(logged, msg)
				}
			}
			if len(logged) > tt.logs {
				t.Errorf("logged %q, want at most %d messages", logged, tt.logs)
			}
			if w.interval != tt.want {
				t.Errorf("interval = %v, want %v", w.interval, tt.want)
			}
			if !w.deadline.IsZero() != (tt.want != 0) {
				t.Errorf("deadline set: %v, want %v", !w.deadline.IsZero(), tt.want != 0)
			}
		})
	}
}

// renew has the AP renew the group key.
func (st *sessionTest) renew(index uint8, fill byte) {
	st.t.Helper()
	st.ap.gtk.index, st.ap.gtk.key = index, bytes.Repeat([]byte{fill}, tkLen)
	st.frame(st.ap.groupMessage1())
}

func TestSessionRekeysStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := startSession(t, t.Context())
		st.handshake()

		time.Sleep(17 * time.Second)
		st.renew(2, 0x51)
		st.wantCalls("send", "group key 2")
		// A retransmission (our reply got lost) is no renewal.
		st.frame(st.ap.groupMessage1())
		st.wantCalls("send")
		time.Sleep(time.Minute)
		st.renew(1, 0x52)
		st.wantCalls("send", "group key 1")
		time.Sleep(time.Minute)
		st.renew(2, 0x53)
		st.wantCalls("send", "group key 2")

		// Learned: the next renewal is due in a minute. One may be missing.
		time.Sleep(2*time.Minute - time.Second)
		synctest.Wait()
		if len(st.errc) != 0 {
			t.Fatal("the session ended before the deadline")
		}
		start := time.Now()
		st.wantExit("no group key renewal for 2m0s, though the AP renewed it every 1m0s", causeAP)
		if got := time.Since(start); got != time.Second+disconnectWait {
			t.Errorf("the session ended %v later, want %v", got, time.Second+disconnectWait)
		}
		st.wantCalls(fmt.Sprintf("disconnect %d", reasonDeauthLeaving))
	})
}

func TestSessionRekeysGoOn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := startSession(t, t.Context())
		st.handshake()
		for i := range 10 {
			time.Sleep(time.Minute + time.Duration(i%3)*time.Second)
			index := uint8(2 - i%2)
			st.renew(index, byte(0x50+i))
			st.wantCalls("send", fmt.Sprintf("group key %d", index))
		}
		st.leave()
	})
}

// startCarried runs a session up to its authorization,
// with the memory of a connection in which the AP renewed the group key
// every minute, and had some time ago the group key it has now, or another.
func startCarried(t *testing.T, sameKey bool, ago time.Duration) *sessionTest {
	st := newSessionTest(t)
	gtk := []byte("another key")
	if sameKey {
		gtk = st.ap.gtk.key
	}
	st.s.rekeys.carried = &rekeyMemory{ap: st.ap.addr, interval: time.Minute, gtk: sha256.Sum256(gtk), gtkAt: time.Now().Add(-ago)}
	st.start(t.Context())
	st.handshake()
	return st
}

func TestSessionRekeysCarriedOver(t *testing.T) {
	// The AP renewed the group key since: it dropped us.
	// We watch from the start.
	t.Run("renewed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st := startCarried(t, false, 3*time.Minute)
			time.Sleep(2*time.Minute - time.Second)
			synctest.Wait()
			if len(st.errc) != 0 {
				t.Fatal("the session ended before the deadline")
			}
			st.wantExit("no group key renewal for 2m0s, though the AP renewed it every 1m0s", causeAP)
			if m := st.s.rekeys.memory(st.ap.addr); m.interval != time.Minute || m.gtk != sha256.Sum256(st.ap.gtk.key) {
				t.Errorf("memory after giving up: %v %x, want 1m and the AP's group key", m.interval, m.gtk)
			}
		})
	})

	// The same group key as 3 minutes ago: the AP stopped renewing it.
	// We learn the interval again instead of reconnecting every 2 minutes.
	t.Run("stopped", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st := startCarried(t, true, 3*time.Minute)
			time.Sleep(10 * time.Minute)
			synctest.Wait()
			if len(st.errc) != 0 {
				t.Fatalf("the session ended: %v", <-st.errc)
			}
			st.leave()
			if m := st.s.rekeys.memory(st.ap.addr); m.interval != 0 {
				t.Errorf("interval %v carried over, want 0", m.interval)
			}
		})
	})

	// The same group key as 30 s ago: the AP's next renewal is not due yet.
	t.Run("soon", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st := startCarried(t, true, 30*time.Second)
			time.Sleep(2*time.Minute - time.Second)
			synctest.Wait()
			if len(st.errc) != 0 {
				t.Fatal("the session ended before the deadline")
			}
			st.wantExit("no group key renewal for 2m0s", causeAP)
			// The key's age counts from when the last connection got it,
			// or a series of short connections would hide
			// that the AP stopped renewing it.
			if got, want := st.s.rekeys.memory(st.ap.addr).gtkAt, st.s.rekeys.carried.gtkAt; !got.Equal(want) {
				t.Errorf("memory: group key from %v, want %v (from the last connection)", got, want)
			}
		})
	})
}

// Only a connection that got a group key has learned something.
func TestConnRekeyMemory(t *testing.T) {
	a := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	b := net.HardwareAddr{2, 0, 0, 0, 0, 2}
	m := rekeyMemory{ap: a, interval: time.Minute, gtkAt: time.Now()}
	c := &conn{network: &network{}, avoids: map[string]time.Time{}, logf: t.Logf}
	c.finished(result{ap: a, cause: causeAP, authorized: true, lasted: true, rekeys: m})
	for _, tt := range []struct {
		name string
		res  result
	}{
		{"a connection", result{}},
		{"a scan without an AP (it restarts)", result{cause: causeLocal}},
		{"another AP that failed before the group key", result{ap: b, cause: causeAP, rekeys: rekeyMemory{ap: b}}},
		{"the same AP, failed before the group key", result{ap: a, cause: causeAP, rekeys: rekeyMemory{ap: a}}},
	} {
		c.finished(tt.res)
		if got := c.rekeys.of(a); got == nil || got.interval != time.Minute {
			t.Errorf("after %s: %+v, want %+v", tt.name, c.rekeys, m)
		}
	}
	// Another AP of the network starts without.
	if got := c.rekeys.of(b); got != nil {
		t.Errorf("memory of another AP: %+v, want none", got)
	}
}
