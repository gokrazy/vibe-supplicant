package supplicant

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gokrazy/vibe-supplicant/internal/sae"
	"golang.org/x/sys/unix"
)

// saeTest is a session that joins with SAE, and the AP.
// SAE is symmetric: a second exchange plays the AP's part.
type saeTest struct {
	*sessionTest
	apx *sae.Exchange
}

func startSAE(t *testing.T, ctx context.Context, apPassword string) *saeTest {
	t.Helper()
	st := newSessionTest(t)
	st.ap.akm, st.s.hs.akm, st.s.hs.pmk = akmSAE, akmSAE, nil
	st.s.join.n = &negotiation{akm: akmSAE, mfp: true}
	exchange := func(password string, own, ap net.HardwareAddr) *sae.Exchange {
		x, err := sae.New(sae.Config{Password: []byte(password), Own: own, AP: ap})
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	st.s.sae = exchange("password", st.ap.sta, st.ap.addr)
	sa := &saeTest{sessionTest: st, apx: exchange(apPassword, st.ap.addr, st.ap.sta)}
	st.start(ctx)
	return sa
}

// authFrame delivers an SAE message from src.
func (sa *saeTest) authFrame(src net.HardwareAddr, body []byte) {
	sa.events <- event{cmd: unix.NL80211_CMD_AUTHENTICATE, attrs: attrs{
		unix.NL80211_ATTR_FRAME: sae.AuthFrame(sa.ap.sta, src, body),
	}}
}

// toAP hands the AP a message of the station, and returns its answer.
func (sa *saeTest) toAP(body []byte) []byte {
	sa.t.Helper()
	reply, _, err := sa.apx.Handle(sae.AuthFrame(sa.ap.addr, sa.ap.sta, body))
	if err != nil {
		sa.t.Fatal(err)
	}
	return reply
}

// lastAuth returns the SAE message the station sent last.
func (sa *saeTest) lastAuth() []byte {
	sa.t.Helper()
	synctest.Wait()
	sa.drv.mu.Lock()
	defer sa.drv.mu.Unlock()
	if len(sa.drv.auth) == 0 {
		sa.t.Fatal("the station sent no SAE message")
	}
	return sa.drv.auth[len(sa.drv.auth)-1]
}

// commits exchanges the commits, and returns the AP's confirm.
func (sa *saeTest) commits() []byte {
	sa.t.Helper()
	sa.authFrame(sa.ap.addr, sa.apx.Commit())
	confirm := sa.toAP(sa.s.sae.Commit())
	// With another password, the AP does not accept our confirm.
	sa.apx.Handle(sae.AuthFrame(sa.ap.addr, sa.ap.sta, sa.lastAuth()))
	sa.wantCalls("authenticate")
	return confirm
}

func (sa *saeTest) authenticate() {
	sa.t.Helper()
	sa.authFrame(sa.ap.addr, sa.commits())
	sa.wantCalls("associate")
	pmk := sa.apx.PMK()
	sa.ap.pmk = pmk[:]
}

func saeMessage(transaction, status uint16) []byte {
	return binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16(nil, transaction), status)
}

const frameControlDeauth = 0x00c0

func timedOut(cmd uint8) event {
	return event{cmd: cmd, attrs: attrs{unix.NL80211_ATTR_TIMED_OUT: {}}}
}

func TestSessionSAE(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sa := startSAE(t, t.Context(), "password")
		attacker := net.HardwareAddr{2, 0, 0, 0, 0, 0x66}
		// Anyone can send authentication frames, also with the AP's address.
		sa.authFrame(attacker, sa.apx.Commit())
		sa.authFrame(sa.ap.addr, append(saeMessage(1, 0), 19, 0, 1, 2, 3))
		sa.authFrame(sa.ap.addr, saeMessage(2, 0))
		sa.wantCalls()

		confirm := sa.commits()
		// hostapd retransmits its commit when our confirm is late.
		sa.authFrame(sa.ap.addr, sa.apx.Commit())
		sa.wantCalls()
		sa.authFrame(sa.ap.addr, confirm)
		sa.wantCalls("associate")

		pmk := sa.apx.PMK()
		sa.ap.pmk = pmk[:]
		sa.handshake()
		sa.leave()
	})
}

func TestSessionSAEFailures(t *testing.T) {
	const statusChallengeFailure = 15
	refused := errors.New("refused")
	for _, tt := range []struct {
		name       string
		apPassword string // empty: ours
		events     func(sa *saeTest)
		want       string
		cause      cause
		calls      []string
		after      time.Duration
	}{
		{
			name:   "no answer to our commit",
			events: func(sa *saeTest) { sa.events <- timedOut(unix.NL80211_CMD_AUTHENTICATE) },
			want:   "SAE authentication with 02:00:00:00:00:00 did not complete in time",
			calls:  []string{"deauthenticate(1)"},
		},
		{
			// hostapd does not answer a confirm that does not verify.
			name:   "no answer to our confirm",
			events: func(sa *saeTest) { sa.commits(); sa.events <- timedOut(unix.NL80211_CMD_AUTHENTICATE) },
			want:   "did not confirm in time: wrong passphrase?",
			cause:  causeCredentials,
			calls:  []string{"deauthenticate(1)"},
		},
		{
			name:   "nothing from the kernel either",
			events: func(sa *saeTest) {},
			want:   "did not complete in time",
			calls:  []string{"deauthenticate(1)"},
			after:  handshakeTimeout,
		},
		{
			name:       "another password",
			apPassword: "another password",
			events:     func(sa *saeTest) { sa.authFrame(sa.ap.addr, sa.commits()) },
			want:       "the AP's confirm does not verify: wrong passphrase?",
			cause:      causeCredentials,
			calls:      []string{"deauthenticate(1)"},
		},
		{
			name:   "the AP rejects our confirm",
			events: func(sa *saeTest) { sa.commits(); sa.authFrame(sa.ap.addr, saeMessage(2, statusChallengeFailure)) },
			want:   "the AP rejected our confirm: wrong passphrase?",
			cause:  causeCredentials,
			calls:  []string{"deauthenticate(1)"},
		},
		{
			name:   "the AP refuses",
			events: func(sa *saeTest) { sa.authFrame(sa.ap.addr, saeMessage(1, 17)) },
			want:   "the AP rejected our commit, status: 17",
			calls:  []string{"deauthenticate(1)"},
		},
		{
			name: "the kernel does not send our confirm",
			events: func(sa *saeTest) {
				sa.drv.fail["authenticate"] = refused
				sa.authFrame(sa.ap.addr, sa.apx.Commit())
			},
			want:  "refused",
			cause: causeLocal,
			calls: []string{"authenticate", "deauthenticate(1)"},
		},
		{
			name: "the kernel does not associate",
			events: func(sa *saeTest) {
				sa.drv.fail["associate"] = refused
				sa.authFrame(sa.ap.addr, sa.commits())
			},
			want:  "refused",
			cause: causeLocal,
			calls: []string{"associate", "deauthenticate(1)"},
		},
		// After the kernel's verdict on the association, there is nothing to end.
		{
			name:   "no answer to the association request",
			events: func(sa *saeTest) { sa.authenticate(); sa.events <- timedOut(unix.NL80211_CMD_ASSOCIATE) },
			want:   "the association timed out",
		},
		{
			name: "the AP refuses the association",
			events: func(sa *saeTest) {
				sa.authenticate()
				sa.events <- event{cmd: unix.NL80211_CMD_CONNECT, attrs: attrs{unix.NL80211_ATTR_STATUS_CODE: u16(17)}}
			},
			want: "status: 17 (the AP has too many stations)",
		},
		{
			name: "the AP deauthenticates us instead",
			events: func(sa *saeTest) {
				sa.authenticate()
				// The kernel also reports the frames we send.
				sa.events <- event{cmd: unix.NL80211_CMD_DEAUTHENTICATE, attrs: attrs{
					unix.NL80211_ATTR_FRAME: sa.mgmtFrame(frameControlDeauth, sa.ap.sta, 3, 0),
				}}
				sa.wantCalls()
				sa.events <- event{cmd: unix.NL80211_CMD_DEAUTHENTICATE, attrs: attrs{
					unix.NL80211_ATTR_FRAME: sa.mgmtFrame(frameControlDeauth, sa.ap.addr, 6, 0),
				}}
			},
			want: "deauthenticated by the AP while associating, reason: 6",
		},
		{
			name:   "the kernel says nothing about the association",
			events: func(sa *saeTest) { sa.authenticate() },
			want:   "the association did not complete in time",
			calls:  []string{"deauthenticate(1)"},
			after:  handshakeTimeout,
		},
		{
			name: "we cannot end the authentication",
			events: func(sa *saeTest) {
				sa.drv.fail["deauthenticate(1)"] = refused
				sa.events <- timedOut(unix.NL80211_CMD_AUTHENTICATE)
			},
			want:  "did not complete in time (and ending the authentication failed: refused)",
			cause: causeLocal,
			calls: []string{"deauthenticate(1)"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				if tt.apPassword == "" {
					tt.apPassword = "password"
				}
				sa := startSAE(t, t.Context(), tt.apPassword)
				start := time.Now()
				tt.events(sa)
				sa.wantExit(tt.want, tt.cause)
				// We do not wait for the kernel to confirm.
				if got := time.Since(start); got != tt.after {
					t.Errorf("run() returned after %v, want %v", got, tt.after)
				}
				sa.wantCalls(tt.calls...)
			})
		})
	}
}

func TestSessionSAECanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		sa := startSAE(t, ctx, "password")
		sa.commits()
		cancel()
		// An authentication has no owner:
		// closing our socket would not end it.
		sa.wantExit("context canceled", causeAP)
		sa.wantCalls("deauthenticate(3)")
	})
}

func TestSessionTransitionDisable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sa := startSAE(t, t.Context(), "password")
		disabled := 0
		sa.s.disableTransition = func() { disabled++ }
		sa.authenticate()
		sa.connected()
		td := []byte{elemVendor, 5, 0x50, 0x6f, 0x9a, 0x20, transitionDisableWPA3Personal}
		// Anyone can send message 1/4, but not a message 3/4 we accept.
		for want := 1; want <= 2; want++ {
			sa.frame(sa.ap.message1())
			sa.ap.receiveMessage2(sa.lastSent())
			sa.frame(sa.ap.message3With(apRSNE, sa.ap.gtkKDE(), td))
			synctest.Wait()
			if disabled != want {
				t.Errorf("after %d handshakes: told %d times that the AP disabled transition mode", want, disabled)
			}
			sa.enc = frameEncrypted
		}
		sa.leave()
	})
}

// startOffload starts a session with a driver whose firmware does SAE
// and the key handshakes.
func startOffload(t *testing.T) *sessionTest {
	st := newSessionTest(t)
	st.s.hs.akm, st.s.hs.pmk = akmSAE, nil
	st.s.join.n = &negotiation{akm: akmSAE, mfp: true, offload: true}
	st.start(t.Context())
	return st
}

func TestSessionSAEInFirmware(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := startOffload(t)
		authorized := 0
		st.s.authorized = func() { authorized++ }
		st.connected()
		// The firmware does the key handshakes: the frames are not for us.
		st.frame(st.ap.message1())
		synctest.Wait()
		if authorized != 0 {
			t.Error("authorized before the firmware said so")
		}
		st.events <- event{cmd: unix.NL80211_CMD_PORT_AUTHORIZED}
		synctest.Wait()
		if authorized != 1 {
			t.Errorf("authorized %d times, want 1", authorized)
		}
		st.frame(st.ap.message1())
		// Nothing is ours to do: no reply, no keys, no authorization.
		st.wantCalls()
		st.leave()
		if st.s.authorizedAt.IsZero() {
			t.Error("the session does not count as authorized")
		}
	})
}

func TestSessionSAEInFirmwareFailures(t *testing.T) {
	for _, tt := range []struct {
		name   string
		events func(st *sessionTest)
		want   string
		calls  []string
		after  time.Duration
	}{
		{
			// brcmfmac reports every failure like this.
			name: "the firmware gives up",
			events: func(st *sessionTest) {
				st.events <- event{cmd: unix.NL80211_CMD_CONNECT, attrs: attrs{unix.NL80211_ATTR_STATUS_CODE: u16(16)}}
			},
			want: "the firmware could not connect (SAE, association or 4-way handshake; wrong passphrase?), status: 16",
		},
		{
			name:   "the firmware says nothing",
			events: func(*sessionTest) {},
			want:   "the firmware did not connect in time",
			calls:  []string{"disconnect 1"},
			after:  handshakeTimeout + disconnectWait,
		},
		{
			name:   "the firmware does not authorize",
			events: func(st *sessionTest) { st.connected() },
			want:   "the firmware did not authorize the connection in time",
			calls:  []string{"disconnect 15"},
			after:  handshakeTimeout + disconnectWait,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				st := startOffload(t)
				start := time.Now()
				tt.events(st)
				// Not a wrong passphrase for sure: no backoff as for one.
				st.wantExit(tt.want, causeAP)
				if got := time.Since(start); got != tt.after {
					t.Errorf("run() returned after %v, want %v", got, tt.after)
				}
				st.wantCalls(tt.calls...)
			})
		})
	}
}
