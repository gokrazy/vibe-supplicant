package supplicant

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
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
	mu     sync.Mutex
	calls  []string
	fail   map[string]error // by call
	frames [][]byte         // management frames sent
	gone   atomic.Bool      // the driver no longer has us associated
	auth   [][]byte         // SAE messages sent
}

func (d *fakeDriver) call(name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, name)
	return d.fail[name]
}

func (d *fakeDriver) installPairwiseKey(net.HardwareAddr, uint32, []byte) error {
	return d.call("pairwise key")
}
func (d *fakeDriver) installGroupKey(_ uint32, g *groupKey) error {
	return d.call(fmt.Sprintf("group key %d", g.index))
}
func (d *fakeDriver) authorize(net.HardwareAddr) error { return d.call("authorize") }
func (d *fakeDriver) authenticate(_ *joining, body []byte) error {
	d.mu.Lock()
	d.auth = append(d.auth, body)
	d.mu.Unlock()
	return d.call("authenticate")
}
func (d *fakeDriver) associate(*joining) error { return d.call("associate") }
func (d *fakeDriver) sendSAE(_ *joining, body []byte) error {
	d.mu.Lock()
	d.auth = append(d.auth, body)
	d.mu.Unlock()
	return d.call("sae")
}
func (d *fakeDriver) externalAuthDone(_ *joining, status uint16) error {
	return d.call(fmt.Sprintf("external auth done %d", status))
}
func (d *fakeDriver) deauthenticate(_ net.HardwareAddr, reason uint16) error {
	return d.call(fmt.Sprintf("deauthenticate(%d)", reason))
}
func (d *fakeDriver) disconnect(reason uint16) error {
	return d.call(fmt.Sprintf("disconnect %d", reason))
}

func (d *fakeDriver) associated(net.HardwareAddr) (bool, error) {
	return !d.gone.Load(), d.call("associated?")
}

func (d *fakeDriver) abortScan() error { return d.call("abort scan") }

func (d *fakeDriver) sendFrame(frame []byte) error {
	err := d.call("frame")
	d.frames = append(d.frames, frame) // after call: it locks
	return err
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
	st.start(ctx)
	return st
}

func (st *sessionTest) start(ctx context.Context) {
	go func() { st.errc <- st.s.run(ctx, st.events) }()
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
		drv:  st.drv,
		ap:   ap.addr,
		hs:   hs,
		join: &joining{candidate: &candidate{bss: &bss{bssid: ap.addr}, n: &negotiation{akm: hs.akm}}, own: ap.sta},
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
	st.events <- event{cmd: unix.NL80211_CMD_CONNECT, attrs: attrs{
		unix.NL80211_ATTR_STATUS_CODE: u16(0),
		unix.NL80211_ATTR_MAC:         st.ap.addr,
	}}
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

// leave ends the session.
func (st *sessionTest) leave() {
	st.t.Helper()
	st.events <- disconnect(reasonDeauthLeaving, true)
	st.wantExit("disconnected by the AP", causeAP)
}

// handshake gets the session authorized.
func (st *sessionTest) handshake() {
	st.connected()
	st.handshake2()
}

// handshake2 gets an associated session authorized.
func (st *sessionTest) handshake2() {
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

// brcmfmac's firmware roams on its own, and tells us afterwards.
// The handshake that the new AP starts is not one we can answer.
func TestSessionDriverRoamed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := startSession(t, t.Context())
		st.handshake()
		other := net.HardwareAddr{2, 0, 0, 0, 0, 9}
		st.events <- event{cmd: unix.NL80211_CMD_ROAM, attrs: attrs{unix.NL80211_ATTR_MAC: other}}
		st.wantExit("the driver roamed to 02:00:00:00:00:09", causeAP)
		st.wantCalls("disconnect 3")
	})
}

// An open network has no key handshakes:
// the connection is usable once we are associated.
func TestSessionOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := newSessionTest(t)
		st.s.join.n = &negotiation{akm: akmOpen}
		st.s.hs.akm, st.s.hs.pmk = akmOpen, nil
		authorized := false
		st.s.authorized = func() { authorized = true }
		var states []string
		st.s.status = func(state string) { states = append(states, state) }
		st.start(t.Context())
		st.connected()
		synctest.Wait()
		if !authorized {
			t.Error("not authorized once associated")
		}
		if diff := cmp.Diff([]string{StateAssociated}, states); diff != "" {
			t.Errorf("states mismatch (-want +got):\n%s", diff)
		}

		// Whoever sends key frames gets no answer.
		st.frame(st.ap.message1())
		time.Sleep(time.Hour)
		st.wantCalls()
		st.leave()
	})
}

func TestSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := startSession(t, t.Context())
		var states []string
		st.s.status = func(state string) { states = append(states, state) }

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
		if diff := cmp.Diff([]string{StateAssociated, StateFourWay}, states); diff != "" {
			t.Errorf("states mismatch (-want +got):\n%s", diff)
		}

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
		st.leave()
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

func TestSessionAnotherAP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := startSession(t, t.Context())
		st.events <- event{cmd: unix.NL80211_CMD_CONNECT, attrs: attrs{
			unix.NL80211_ATTR_STATUS_CODE: u16(0),
			unix.NL80211_ATTR_MAC:         {2, 0, 0, 0, 0, 0x77},
		}}
		synctest.Wait()
		st.wantCalls("disconnect 3")
		st.events <- disconnect(reasonDeauthLeaving, false)
		st.wantExit("the driver connected to 02:00:00:00:00:77, not to 02:00:00:00:00:00", causeLocal)
	})
}

// With a FullMAC driver, the firmware can drop the association
// without an event.
func TestSessionStationCheck(t *testing.T) {
	start := func(t *testing.T, fail map[string]error) *sessionTest {
		st := newSessionTest(t)
		st.s.stationCheck = stationCheckInterval
		st.drv.fail = fail
		st.start(t.Context())
		// Before the authorization, there is nothing to check.
		time.Sleep(stationCheckInterval + time.Second)
		st.handshake()
		return st
	}

	t.Run("gone", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st := start(t, nil)
			time.Sleep(2*stationCheckInterval + time.Second)
			st.wantCalls("associated?", "associated?")
			st.drv.gone.Store(true)
			time.Sleep(stationCheckInterval)
			st.wantExit("the driver no longer has us associated with 02:00:00:00:00:00", causeAP)
			st.wantCalls("associated?", fmt.Sprintf("disconnect %d", reasonDeauthLeaving))
		})
	})

	// A driver that cannot say: we keep the connection.
	t.Run("the driver cannot say", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st := start(t, map[string]error{"associated?": unix.EOPNOTSUPP})
			st.drv.gone.Store(true)
			time.Sleep(3*stationCheckInterval + time.Second)
			st.wantCalls("associated?", "associated?", "associated?")
			st.leave()
		})
	})

	// mac80211 tells us.
	t.Run("not with mac80211", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st := startSession(t, t.Context())
			st.handshake()
			st.drv.gone.Store(true)
			time.Sleep(3 * stationCheckInterval)
			st.wantCalls()
			st.leave()
		})
	})
}

// A probe that cannot be sent is logged, and the next one goes out anyway.
func TestSessionProbeAP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := newSessionTest(t)
		var probes atomic.Int32
		st.s.probeAP = func() error {
			if probes.Add(1) == 2 {
				return unix.ENETDOWN
			}
			return nil
		}
		st.start(t.Context())
		// None before the authorization.
		time.Sleep(handshakeTimeout - time.Second)
		st.handshake()
		time.Sleep(3 * apProbeInterval)
		synctest.Wait()
		if n := probes.Load(); n != 3 {
			t.Errorf("%d probes in 3 intervals, want 3", n)
		}
		st.events <- disconnect(7, true)
		st.wantExit("disconnected by the AP, reason: 7", causeAP)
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
// it must not make us avoid the AP, nor count against SAE.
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

// mgmtFrame returns a management frame from src to the station.
func (st *sessionTest) mgmtFrame(frameControl uint16, src net.HardwareAddr, body ...byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, frameControl)
	b = append(b, 0, 0)
	b = append(append(append(b, st.ap.sta...), src...), st.ap.addr...)
	return append(append(b, 0, 0), body...)
}

// unprotected delivers a deauthentication that the kernel ignored.
func (st *sessionTest) unprotected(src net.HardwareAddr, reason byte) {
	const deauth = 0x00c0
	st.events <- event{cmd: unix.NL80211_CMD_UNPROT_DEAUTHENTICATE, attrs: attrs{
		unix.NL80211_ATTR_FRAME: st.mgmtFrame(deauth, src, reason, 0),
	}}
}

// lastQuery returns the transaction ID of the last SA Query request.
func (st *sessionTest) lastQuery() []byte {
	st.t.Helper()
	synctest.Wait()
	st.drv.mu.Lock()
	defer st.drv.mu.Unlock()
	if len(st.drv.frames) == 0 {
		st.t.Fatal("no SA query sent")
	}
	f := st.drv.frames[len(st.drv.frames)-1]
	want := []byte{0xd0, 0, 0, 0} // action frame
	want = append(append(append(want, st.ap.addr...), st.ap.sta...), st.ap.addr...)
	want = append(want, 0, 0, categorySAQuery, saQueryActionRequest)
	if len(f) != len(want)+2 || !bytes.Equal(f[:len(want)], want) {
		st.t.Fatalf("SA query = %x, want %x and a transaction ID", f, want)
	}
	return f[len(want):]
}

func (st *sessionTest) answer(src net.HardwareAddr, id []byte) {
	st.events <- event{cmd: unix.NL80211_CMD_FRAME, attrs: attrs{
		unix.NL80211_ATTR_FRAME: st.mgmtFrame(frameControlAction, src, categorySAQuery, saQueryActionResponse, id[0], id[1]),
	}}
}

// With management frame protection, the kernel ignores an unprotected
// deauthentication. We ask the AP whether it sent it.
func TestSessionSAQuery(t *testing.T) {
	attacker := net.HardwareAddr{2, 0, 0, 0, 0, 0x66}
	begin := func(t *testing.T) *sessionTest {
		st := newSessionTest(t)
		st.s.saQuery = true
		st.start(t.Context())
		st.handshake()
		return st
	}
	synctest.Test(t, func(t *testing.T) {
		st := begin(t)
		// Not what an AP sends that lost us, or not from the AP's address.
		st.unprotected(st.ap.addr, reasonDeauthLeaving)
		st.unprotected(attacker, reasonClass3FromNonassoc)
		st.wantCalls()

		st.unprotected(st.ap.addr, reasonClass3FromNonassoc)
		first := st.lastQuery()
		st.wantCalls("frame")
		// Only the AP's answer counts, and only to our question.
		st.answer(attacker, first)
		st.answer(st.ap.addr, []byte{first[0] + 1, first[1]})
		// The connection goes on meanwhile.
		st.ap.gtk.index = 2
		st.frame(st.ap.groupMessage1())
		st.wantCalls("send", "group key 2")
		time.Sleep(saQueryRetryTimeout)
		second := st.lastQuery()
		st.wantCalls("frame")
		if bytes.Equal(first, second) {
			t.Errorf("both SA queries have the transaction ID %x", first)
		}
		// An answer to any of our requests counts.
		st.answer(st.ap.addr, first)
		time.Sleep(time.Minute)
		st.wantCalls()

		// A flood of forged frames must not make us flood the AP.
		st.unprotected(st.ap.addr, reasonClass2FromNonauth)
		st.answer(st.ap.addr, st.lastQuery())
		st.unprotected(st.ap.addr, reasonClass2FromNonauth)
		time.Sleep(saQueryMinInterval - time.Second)
		st.unprotected(st.ap.addr, reasonClass2FromNonauth)
		st.wantCalls("frame")
		time.Sleep(time.Second)
		st.unprotected(st.ap.addr, reasonClass2FromNonauth)
		st.answer(st.ap.addr, st.lastQuery())
		st.wantCalls("frame")
		st.leave()
	})
	t.Run("no answer", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st := begin(t)
			st.unprotected(st.ap.addr, reasonClass3FromNonassoc)
			st.wantExit("did not answer our SA query", causeAP)
			st.wantCalls("frame", "frame", "frame", "frame", "frame", "disconnect 3")
		})
	})
	t.Run("sending fails", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st := newSessionTest(t)
			st.s.saQuery = true
			st.drv.fail["frame"] = errors.New("no buffer space")
			st.start(t.Context())
			st.handshake()
			st.unprotected(st.ap.addr, reasonClass3FromNonassoc)
			st.wantExit("did not answer our SA query", causeAP)
		})
	})
	// Without the AP's answers reaching us,
	// every query would end the connection.
	t.Run("cannot ask", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st := startSession(t, t.Context())
			st.handshake()
			st.unprotected(st.ap.addr, reasonClass3FromNonassoc)
			time.Sleep(time.Minute)
			st.wantCalls()
			st.leave()
		})
	})
}

// After the firmware moved to another AP, the channel of the AP we chose
// is not where the next attempt should look first (see conn.connect).
func TestSessionNotesDriverRoamed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := startSession(t, t.Context())
		st.handshake()
		st.events <- event{cmd: unix.NL80211_CMD_ROAM, attrs: attrs{unix.NL80211_ATTR_MAC: otherAP}}
		st.wantExit("the driver roamed", causeAP)
		if !st.s.roamed {
			t.Error("the session does not say that the driver roamed")
		}

		st = startSession(t, t.Context())
		st.handshake()
		st.leave()
		if st.s.roamed {
			t.Error("the session says that the driver roamed, after the AP disconnected us")
		}
	})
}

// With SAE in firmware, the firmware answers the AP's EAPOL frames.
// Ours would be a second answer.
// The handshake has a PMK here, unlike in a real session,
// to show that no frame gets as far as that.
func TestSessionSAEInFirmwareFrames(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := newSessionTest(t)
		st.s.join.n = &negotiation{akm: st.s.hs.akm, offload: true}
		st.start(t.Context())
		st.frame(st.ap.message1())
		st.connected()
		st.frame(st.ap.message1())
		st.events <- event{cmd: unix.NL80211_CMD_PORT_AUTHORIZED}
		st.frame(st.ap.message1())
		st.wantCalls()
		st.leave()
	})
}

// A scan must not keep message 4/4 in the kernel's queue
// until the new key is installed: the AP could not decrypt it.
func TestSessionPTKRekeyAbortsScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := newSessionTest(t)
		st.drv.fail["abort scan"] = unix.ENOENT // none is running
		st.start(t.Context())
		st.handshake()
		st.ap.anonce[1]++ // for another key
		st.frame(st.ap.message1())
		st.ap.receiveMessage2(st.lastSent())
		st.frame(st.ap.message3())
		st.wantCalls("send", "abort scan", "send", "pairwise key")
		// The key is installed: nothing can go wrong with a retransmission.
		st.frame(st.ap.message3())
		st.wantCalls("send")
		st.leave()
	})
}
