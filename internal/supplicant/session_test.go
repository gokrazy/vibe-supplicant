package supplicant

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/sys/unix"
)

// fakeDriver records what the session asks of the kernel.
type fakeDriver struct {
	// The fake clock of synctest does not order the test's accesses
	// before a timer's in the session for the race detector.
	mu    sync.Mutex
	calls []string
	fail  map[string]error // by call
}

func (d *fakeDriver) call(name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, name)
	return d.fail[name]
}

func (d *fakeDriver) installPairwiseKey(net.HardwareAddr, []byte) error {
	return d.call("pairwise key")
}
func (d *fakeDriver) installGroupKey(g *groupKey) error {
	return d.call(fmt.Sprintf("group key %d", g.index))
}
func (d *fakeDriver) authorize(net.HardwareAddr) error { return d.call("authorize") }
func (d *fakeDriver) disconnect(reason uint16) error {
	return d.call(fmt.Sprintf("disconnect %d", reason))
}

type sessionTest struct {
	t      *testing.T
	ap     *testAP
	drv    *fakeDriver
	sent   [][]byte
	enc    frameEncryption // of the AP's frames: unencrypted until the handshake helper ran
	events chan event
	errc   chan error
	s      *session // read it only after run returned
}

// startSession runs a session with a fake driver in a goroutine.
// It must be called within a synctest bubble.
func startSession(t *testing.T, ctx context.Context) *sessionTest {
	st := newSessionTest(t)
	go func() { st.errc <- st.s.run(ctx, st.events) }()
	return st
}

func newSessionTest(t *testing.T) *sessionTest {
	ap, hs := newTestPair(t)
	st := &sessionTest{
		t:      t,
		ap:     ap,
		drv:    &fakeDriver{fail: make(map[string]error)},
		enc:    frameUnencrypted,
		events: make(chan event),
		errc:   make(chan error, 1),
	}
	st.s = &session{
		drv: st.drv,
		ap:  ap.addr,
		hs:  hs,
		send: func(frame []byte, inClear bool) error {
			st.sent = append(st.sent, frame)
			if inClear {
				return st.drv.call("send in clear")
			}
			return st.drv.call("send")
		},
		logf: t.Logf,
	}
	return st
}

func u16(v uint16) []byte { return binary.NativeEndian.AppendUint16(nil, v) }

func (st *sessionTest) connected() {
	st.events <- event{cmd: unix.NL80211_CMD_CONNECT, attrs: attrs{unix.NL80211_ATTR_STATUS_CODE: u16(0)}}
}

// frame delivers b the way the AP sends it (see sessionTest.enc).
func (st *sessionTest) frame(b []byte) {
	st.events <- event{frame: b, from: st.ap.addr, enc: st.enc}
}

// lastSent returns the frame the session sent last,
// once the session has processed what it received.
func (st *sessionTest) lastSent() []byte {
	synctest.Wait()
	if len(st.sent) == 0 {
		st.t.Fatal("no frame sent")
	}
	return st.sent[len(st.sent)-1]
}

func (st *sessionTest) wantCalls(want ...string) {
	st.t.Helper()
	synctest.Wait()
	st.drv.mu.Lock()
	defer st.drv.mu.Unlock()
	if diff := cmp.Diff(want, st.drv.calls); diff != "" {
		st.t.Fatalf("calls mismatch (-want +got):\n%s", diff)
	}
	st.drv.calls = nil
}

// wantExit checks why the session ended.
func (st *sessionTest) wantExit(substr string, want cause) {
	st.t.Helper()
	select {
	case err := <-st.errc:
		if err == nil || !strings.Contains(err.Error(), substr) {
			st.t.Fatalf("run() = %v, want an error containing %q", err, substr)
		}
		if got := causeOf(err); got != want {
			st.t.Errorf("run() = %v: cause %d, want %d", err, got, want)
		}
	case <-time.After(time.Minute):
		st.t.Fatal("run() did not return")
	}
}

// handshake gets the session authorized.
func (st *sessionTest) handshake() {
	st.connected()
	st.frame(st.ap.message1())
	st.ap.receiveMessage2(st.lastSent())
	st.frame(st.ap.message3())
	st.wantCalls("send in clear", "send in clear", "pairwise key", "group key 1", "authorize")
	st.enc = frameEncrypted
}

func disconnect(reason uint16, byAP bool) event {
	a := attrs{unix.NL80211_ATTR_REASON_CODE: u16(reason)}
	if byAP {
		a[unix.NL80211_ATTR_DISCONNECTED_BY_AP] = nil
	}
	return event{cmd: unix.NL80211_CMD_DISCONNECT, attrs: a}
}

func TestSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := startSession(t, t.Context())

		// Message 1/4 before the kernel reports the association:
		// kept until then.
		st.frame(st.ap.message1())
		st.wantCalls()
		st.connected()
		st.ap.receiveMessage2(st.lastSent())
		st.wantCalls("send in clear")

		st.events <- event{frame: st.ap.message3(), from: net.HardwareAddr{2, 0, 0, 0, 9, 9}}
		st.wantCalls()

		// The reply goes out before the keys are installed, unencrypted.
		st.frame(st.ap.message3())
		st.wantCalls("send in clear", "pairwise key", "group key 1", "authorize")
		st.enc = frameEncrypted

		st.ap.gtk.index = 2
		st.frame(st.ap.groupMessage1())
		st.wantCalls("send", "group key 2")

		// A forged frame does not end the connection.
		st.frame([]byte("not EAPOL"))
		st.wantCalls()

		st.events <- disconnect(reasonDeauthLeaving, true)
		st.wantExit("disconnected by the AP, reason: 3 (the sender is leaving the network)", causeAP)
		st.wantCalls()
	})
}

func TestSessionWrongPassphrase(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := startSession(t, t.Context())
		st.connected()
		st.frame(st.ap.message1())
		// hostapd cannot verify our MIC, retransmits message 1/4, and gives up.
		st.events <- disconnect(reason4WayHandshakeTimeout, true)
		st.wantExit("wrong passphrase?", causeCredentials)
		st.wantCalls("send in clear")
	})
}

// Anyone can send a message 1/4 with another ANonce after the AP's.
// The handshake must complete all the same.
// Otherwise the AP retransmits message 3/4, then gives up with reason 15,
// which we take for a wrong passphrase, and back off.
func TestSessionForgedMessage1(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := startSession(t, t.Context())
		st.connected()
		st.frame(st.ap.message1())
		st.ap.receiveMessage2(st.lastSent())
		forged := st.ap.message(infoPairwise)
		st.ap.counter-- // not the AP's
		forged.ReplayCounter = 1 << 40
		forged.Nonce = [nonceLen]byte{0xba, 0xd}
		st.frame(forged.marshal())
		st.frame(st.ap.message3())
		st.wantCalls("send in clear", "send in clear", "send in clear", "pairwise key", "group key 1", "authorize")
		st.events <- disconnect(reasonDeauthLeaving, true)
		st.wantExit("disconnected by the AP", causeAP)
	})
}

// After the first handshake, reason 15 says nothing about the passphrase.
func TestSessionDisconnectedLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := startSession(t, t.Context())
		st.handshake()
		st.events <- disconnect(reason4WayHandshakeTimeout, true)
		st.wantExit("disconnected by the AP, reason: 15", causeAP)
	})
}

func TestSessionTimeouts(t *testing.T) {
	for _, tt := range []struct {
		name   string
		events func(st *sessionTest)
		want   string
		calls  []string
	}{
		{"no association", func(*sessionTest) {}, "association did not complete in time", []string{"disconnect 1"}},
		{"no handshake", func(st *sessionTest) { st.connected() }, "4-way handshake did not complete in time", []string{"disconnect 15"}},
		{"no message 3/4", func(st *sessionTest) {
			st.connected()
			st.frame(st.ap.message1())
		}, "4-way handshake did not complete in time", []string{"send in clear", "disconnect 15"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				st := startSession(t, t.Context())
				start := time.Now()
				tt.events(st)
				st.wantExit(tt.want, causeAP)
				// The kernel does not confirm our disconnect: we do not wait long.
				if got, want := time.Since(start), handshakeTimeout+disconnectWait; got != want {
					t.Errorf("run() returned after %v, want %v", got, want)
				}
				st.wantCalls(tt.calls...)
			})
		})
	}
}

func TestSessionRejected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := startSession(t, t.Context())
		st.events <- event{cmd: unix.NL80211_CMD_CONNECT, attrs: attrs{unix.NL80211_ATTR_STATUS_CODE: u16(17)}}
		st.wantExit("status: 17 (the AP has too many stations)", causeAP)
		st.wantCalls()
	})
}

func TestSessionCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		st := startSession(t, ctx)
		st.handshake()
		cancel()
		synctest.Wait()
		// We wait for the kernel to confirm.
		st.wantCalls("disconnect 3")
		st.events <- disconnect(reasonDeauthLeaving, false)
		st.wantExit("context canceled", causeAP)
	})
}

func TestSessionFatal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := startSession(t, t.Context())
		st.connected()
		st.frame(st.ap.message1())
		st.ap.receiveMessage2(st.lastSent())
		// Not the RSN element of the beacon.
		st.frame(st.ap.message3With(ownRSNE, st.ap.gtkKDE()))
		st.wantExit("downgrade attack?", causeAP)
		st.wantCalls("send in clear", "disconnect 17")
	})
}

// A connection whose keys could not be installed must not be authorized.
func TestSessionKeyRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := startSession(t, t.Context())
		st.drv.fail["pairwise key"] = unix.EINVAL
		st.connected()
		st.frame(st.ap.message1())
		st.ap.receiveMessage2(st.lastSent())
		st.frame(st.ap.message3())
		st.wantExit("installing the pairwise key", causeLocal)
		st.wantCalls("send in clear", "send in clear", "pairwise key", "disconnect 1")
		if !st.s.authorizedAt.IsZero() {
			t.Error("authorized after a failed key installation")
		}
	})
}

func TestSessionZeroKey(t *testing.T) {
	st := newSessionTest(t)
	for _, resp := range []*response{
		{pairwiseKey: make([]byte, tkLen)},
		{groupKeys: []*groupKey{{index: 1, key: make([]byte, tkLen)}}},
	} {
		if err := st.s.apply(resp); err == nil || causeOf(err) != causeLocal {
			t.Errorf("apply(%+v) = %v, want an error on our side", resp, err)
		}
	}
	if diff := cmp.Diff([]string{"send", "send"}, st.drv.calls); diff != "" {
		t.Errorf("calls mismatch (-want +got):\n%s", diff)
	}
}

// An error from the kernel is a failure on our side, not the AP's:
// it must not make us avoid the AP.
func TestSessionSocketError(t *testing.T) {
	t.Run("the kernel refuses to connect", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st := startSession(t, t.Context())
			st.events <- event{err: unix.EINVAL}
			st.wantExit("invalid argument", causeLocal)
			st.wantCalls()
		})
	})
	t.Run("connected", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st := startSession(t, t.Context())
			st.handshake()
			st.events <- event{err: unix.ENETDOWN}
			st.wantExit("network is down", causeLocal)
			st.wantCalls()
		})
	})
}

// The kernel gives up on an AP it no longer hears:
// that is about the AP.
func TestSessionDisconnectedByKernel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := startSession(t, t.Context())
		st.connected()
		st.events <- disconnect(4, false)
		st.wantExit("disconnected by the kernel or the driver, reason: 4", causeAP)
		st.wantCalls()
	})
}
