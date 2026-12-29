package supplicant

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gokrazy/vibe-supplicant/internal/eap"
	"github.com/google/go-cmp/cmp"
)

// fakeEAP is our side of EAP as the session sees it.
// The packets are words: the real thing is tested in internal/eap,
// the session only relays, and takes the key.
type fakeEAP struct {
	msk             []byte
	started, nakked bool
	finished        bool // the method is done on our side, and waits for the EAP-Success
	closed          bool
	recheck         *eap.Recheck
}

func (f *fakeEAP) Handle(packet []byte) ([]byte, eap.Result, error) {
	switch string(packet) {
	case "identity?":
		f.started, f.nakked = false, false
		return []byte("anonymous"), eap.Continue, nil
	case "another method":
		f.nakked = true
		return []byte("nak"), eap.Continue, nil
	case "our method":
		f.started, f.nakked = true, false
		return []byte("client hello"), eap.Continue, nil
	case "server finished":
		f.finished = true
		return []byte("ack"), eap.Continue, nil
	case "success":
		f.finished = false
		return nil, eap.Succeeded, nil
	case "failure":
		return nil, eap.Failed, nil
	case "bad certificate":
		return nil, eap.Continue, &eap.FatalError{Err: errors.New("the server's certificate is not valid")}
	}
	return nil, eap.Continue, errors.New("malformed EAP packet")
}

func (f *fakeEAP) MSK() []byte   { return f.msk }
func (f *fakeEAP) Started() bool { return f.started }
func (f *fakeEAP) Nakked() bool  { return f.nakked }
func (f *fakeEAP) Close()        { f.closed = true }

func (f *fakeEAP) ServerRecheck() *eap.Recheck { return f.recheck }

func (f *fakeEAP) LowerLayerSuccess() bool {
	was := f.finished
	f.finished = false
	return was
}

type eapTest struct {
	*sessionTest
	peer *fakeEAP
}

// startEAP runs a session on a WPA2-Enterprise network.
func startEAP(t *testing.T, ctx context.Context) *eapTest {
	et := newEAPTest(t)
	et.start(ctx)
	return et
}

// The AP's PMK is the first half of the MSK.
func newEAPTest(t *testing.T) *eapTest {
	st := newSessionTest(t)
	msk := bytes.Repeat([]byte{0x4d}, 64)
	peer := &fakeEAP{msk: msk}
	st.ap.akm, st.ap.pmk = akm8021X, msk[:pmkLen]
	st.s.hs.akm, st.s.hs.pmk = akm8021X, nil
	st.s.join.n = &negotiation{akm: akm8021X}
	st.s.eap, st.s.eapMethod, st.s.eapIdentity = peer, "EAP-TLS", "anonymous@example.org"
	return &eapTest{sessionTest: st, peer: peer}
}

// request delivers an EAP packet from the AP, in EAPOL version 2.
func (et *eapTest) request(packet string) {
	et.frame(eapolFrame(2, eapolEAP, []byte(packet)))
}

func (et *eapTest) wantResponse(want string) {
	et.t.Helper()
	if got, want := et.lastSent(), eapolFrame(2, eapolEAP, []byte(want)); !bytes.Equal(got, want) {
		et.t.Fatalf("sent %x, want %x (EAP response %q)", got, want, want)
	}
}

// authenticate runs EAP to its success.
func (et *eapTest) authenticate() {
	et.t.Helper()
	et.request("identity?")
	et.wantResponse("anonymous")
	et.request("our method")
	et.wantResponse("client hello")
	et.request("success")
}

func TestSessionEAP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		et := startEAP(t, t.Context())
		var states []string
		et.s.status = func(state string) { states = append(states, state) }
		et.connected()

		// Before EAP succeeded, there is no PMK:
		// whoever sends a message 1/4 gets no reply.
		et.frame(et.ap.message1())
		et.wantCalls()

		et.authenticate()
		et.wantCalls("send in clear", "send in clear")
		// EAP runs in the associated state.
		if diff := cmp.Diff([]string{StateAssociated}, states); diff != "" {
			t.Errorf("states mismatch (-want +got):\n%s", diff)
		}

		et.frame(et.ap.message1())
		et.ap.receiveMessage2(et.lastSent())
		et.frame(et.ap.message3())
		et.wantCalls("send in clear", "send in clear", "pairwise key", "group key 1", "authorize")
		et.enc = frameEncrypted
		if diff := cmp.Diff([]string{StateAssociated, StateFourWay}, states); diff != "" {
			t.Errorf("states mismatch (-want +got):\n%s", diff)
		}

		// The AP asks us to authenticate again: the same, encrypted,
		// and the next 4-way handshake uses the new key.
		msk := bytes.Repeat([]byte{0x4e}, 64)
		et.peer.msk, et.ap.pmk = msk, msk[:pmkLen]
		et.authenticate()
		et.wantCalls("send", "send")
		et.frame(et.ap.message1())
		et.ap.receiveMessage2(et.lastSent())
		et.frame(et.ap.message3())
		et.wantCalls("send", "abort scan", "send", "pairwise key")

		et.leave()
		if !et.peer.closed {
			t.Error("the session did not close the EAP peer")
		}
	})
}

// An AP that waits for the station to start gets up to three EAPOL-Starts.
func TestSessionEAPOLStart(t *testing.T) {
	start := eapolFrame(1, eapolStart, nil)
	synctest.Test(t, func(t *testing.T) {
		et := startEAP(t, t.Context())
		et.connected()
		for i := range maxEAPOLStarts {
			time.Sleep(eapolStartDelay - time.Millisecond)
			et.wantCalls()
			time.Sleep(time.Millisecond)
			if got := et.lastSent(); !bytes.Equal(got, start) {
				t.Fatalf("after %d s: sent %x, want an EAPOL-Start (%x)", 2*(i+1), got, start)
			}
			et.wantCalls("send in clear")
		}
		// Once the AP talks, no more of them.
		et.request("identity?")
		et.wantCalls("send in clear")
		time.Sleep(2 * eapolStartDelay)
		et.wantCalls()
		et.leave()
	})

	synctest.Test(t, func(t *testing.T) {
		et := startEAP(t, t.Context())
		et.connected()
		began := time.Now()
		time.Sleep(eapHandshakeTimeout)
		et.wantExit("the AP did not start EAP in time", causeAP)
		if got, want := time.Since(began), eapHandshakeTimeout+disconnectWait; got != want {
			t.Errorf("gave up after %v, want %v", got, want)
		}
		et.wantCalls("send in clear", "send in clear", "send in clear", "disconnect 15")
	})
}

func TestSessionEAPFailures(t *testing.T) {
	for _, tt := range []struct {
		name     string
		requests []string
		wait     time.Duration
		want     string
		cause    cause
		reason   string
	}{
		{
			name:     "rejected",
			requests: []string{"identity?", "our method", "failure"},
			want:     "the RADIUS server rejected us (EAP-TLS): wrong identity, password or certificate?",
			cause:    causeCredentials,
		},
		{
			// The server has seen nothing of our credentials yet.
			name:     "failure before the method",
			requests: []string{"identity?", "failure"},
			want:     `EAP-Failure before any method: did the RADIUS server reject the outer identity "anonymous@example.org"?`,
		},
		{
			name:     "the server does not offer our method",
			requests: []string{"identity?", "another method", "failure"},
			want:     "EAP-Failure after we asked for EAP-TLS instead of the server's method",
		},
		{
			name:     "a server we must not trust",
			requests: []string{"identity?", "our method", "bad certificate"},
			want:     "EAP: the server's certificate is not valid",
		},
		{
			name:     "the RADIUS server does not answer",
			requests: []string{"identity?"},
			wait:     eapHandshakeTimeout,
			want:     "EAP did not complete in time (the RADIUS server did not answer?)",
			reason:   "disconnect 15",
		},
		{
			name:     "the method stalls",
			requests: []string{"identity?", "our method"},
			wait:     eapHandshakeTimeout,
			want:     "EAP-TLS did not complete in time (the RADIUS server did not answer?)",
			reason:   "disconnect 15",
		},
		{
			name:     "no 4-way handshake after EAP",
			requests: []string{"identity?", "our method", "success"},
			wait:     eapHandshakeTimeout,
			want:     "the 4-way handshake did not complete in time",
			reason:   "disconnect 15",
		},
		{
			// Anyone can send those: they must not end the connection.
			name:     "packets that make no sense",
			requests: []string{"identity?", "garbage", "our method", "garbage", "failure"},
			want:     "the RADIUS server rejected us",
			cause:    causeCredentials,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				et := startEAP(t, t.Context())
				et.connected()
				for _, r := range tt.requests {
					et.request(r)
				}
				time.Sleep(tt.wait)
				et.wantExit(tt.want, tt.cause)
				reason := tt.reason
				if reason == "" {
					reason = "disconnect 23"
				}
				synctest.Wait()
				if calls := et.drv.calls; len(calls) == 0 || calls[len(calls)-1] != reason {
					t.Errorf("calls %q, want the last one to be %q", calls, reason)
				}
			})
		})
	}
}

// A reauthentication that fails does not end the connection.
// Where EAPOL frames come over a packet socket,
// anyone in range can send in the AP's name what makes one fail.
// The keys in use stay, and the AP can ask again,
// or disconnect us if it means it.
func TestSessionEAPReauthenticationFails(t *testing.T) {
	for _, tt := range []struct {
		name     string
		requests []string
		sends    int
	}{
		{"rejected", []string{"identity?", "our method", "failure"}, 2},
		{"failure before the method", []string{"identity?", "failure"}, 1},
		{"the server does not offer our method", []string{"identity?", "another method", "failure"}, 2},
		{"a server we must not trust", []string{"identity?", "our method", "bad certificate"}, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				et := startEAP(t, t.Context())
				et.connected()
				et.authenticate()
				et.frame(et.ap.message1())
				et.ap.receiveMessage2(et.lastSent())
				et.frame(et.ap.message3())
				et.wantCalls("send in clear", "send in clear", "send in clear", "send in clear", "pairwise key", "group key 1", "authorize")
				et.enc = encryptionUnknown
				for _, r := range tt.requests {
					et.request(r)
				}
				et.wantCalls(slices.Repeat([]string{"send"}, tt.sends)...)

				et.ap.gtk.index = 2
				et.frame(et.ap.groupMessage1())
				et.wantCalls("send", "group key 2")

				msk := bytes.Repeat([]byte{0x4e}, 64)
				et.peer.msk, et.ap.pmk = msk, msk[:pmkLen]
				et.authenticate()
				et.frame(et.ap.message1())
				et.ap.receiveMessage2(et.lastSent())
				et.frame(et.ap.message3())
				et.wantCalls("send", "send", "send", "abort scan", "send", "pairwise key")
				et.leave()
			})
		})
	}
}

// The real peer ignores an identity request while its method runs.
// After a conversation that we gave up,
// the AP's next identity request must start a new one.
func TestSessionEAPAfterFailedReauthentication(t *testing.T) {
	cert := testCert(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := (&eap.Config{Method: "peap", Identity: "alice@example.org", Password: "secret", CAFile: ca}).Load()
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		et := newEAPTest(t)
		et.s.eap = eap.NewPeer(settings, t.Logf)
		givenUp := 0
		et.s.logf = func(format string, v ...any) {
			if strings.Contains(format, "giving up this EAP conversation") {
				givenUp++
			}
			t.Logf(format, v...)
		}
		// As with a cached PMK: the 4-way handshake comes first.
		et.s.hs.pmk = et.ap.pmk
		et.enc = encryptionUnknown
		et.start(t.Context())
		et.connected()
		et.frame(et.ap.message1())
		et.ap.receiveMessage2(et.lastSent())
		et.frame(et.ap.message3())
		et.wantCalls("send in clear", "send in clear", "pairwise key", "group key 1", "authorize")

		const request, failure, identity, peap, start = 1, 4, 1, 25, 0x20
		et.frame(eapolFrame(2, eapolEAP, []byte{request, 7, 0, 5, identity}))
		et.frame(eapolFrame(2, eapolEAP, []byte{request, 8, 0, 6, peap, start}))
		et.frame(eapolFrame(2, eapolEAP, []byte{failure, 8, 0, 4}))
		et.wantCalls("send", "send")
		et.frame(eapolFrame(2, eapolEAP, []byte{request, 9, 0, 5, identity}))
		et.wantCalls("send")

		// Whoever can make conversations fail must not fill the log:
		// it says so the 1st, 2nd and 4th time.
		for id := byte(10); id < 16; id += 2 {
			et.frame(eapolFrame(2, eapolEAP, []byte{request, id, 0, 6, peap, start}))
			et.frame(eapolFrame(2, eapolEAP, []byte{failure, id, 0, 4}))
			et.frame(eapolFrame(2, eapolEAP, []byte{request, id + 1, 0, 5, identity}))
			et.wantCalls("send", "send")
		}
		if givenUp != 3 {
			t.Errorf("%d log lines about a failed conversation after 4 of them, want 3", givenUp)
		}
		et.leave()
	})
}

// Once the pairwise key is installed, the AP's EAP packets come encrypted.
// Anyone can send unencrypted ones, which must not reach the EAP peer:
// they would start a conversation in the AP's name, and make it fail.
func TestSessionEAPUnencrypted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		et := startEAP(t, t.Context())
		et.connected()
		et.authenticate()
		et.frame(et.ap.message1())
		et.ap.receiveMessage2(et.lastSent())
		et.frame(et.ap.message3())
		et.wantCalls("send in clear", "send in clear", "send in clear", "send in clear", "pairwise key", "group key 1", "authorize")

		for _, forged := range []string{"identity?", "another method", "failure"} {
			et.request(forged)
		}
		et.wantCalls()
		if et.peer.nakked {
			t.Error("forged requests reached the EAP peer")
		}

		// The AP's own.
		et.enc = frameEncrypted
		et.authenticate()
		et.wantCalls("send", "send")
		et.leave()
	})
}

// EAP packets on a network with a passphrase are somebody's attempt.
func TestSessionEAPUnexpected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := startSession(t, t.Context())
		st.connected()
		st.frame(eapolFrame(2, eapolEAP, []byte("identity?")))
		st.wantCalls()
		st.handshake2()
		st.frame(eapolFrame(2, eapolEAP, []byte("failure")))
		st.wantCalls()
		st.leave()
	})
}

// Nobody retransmits an EAP-Success.
// If it is lost, the AP's message 1/4 stands for it,
// once the method is done on our side.
func TestSessionEAPSuccessLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		et := startEAP(t, t.Context())
		et.connected()
		et.request("identity?")
		et.request("our method")
		et.wantCalls("send in clear", "send in clear")

		// The method is not done: anyone can send a message 1/4.
		et.frame(et.ap.message1())
		et.wantCalls()

		et.request("server finished")
		et.wantCalls("send in clear")
		et.frame(et.ap.message1())
		et.ap.receiveMessage2(et.lastSent())
		et.frame(et.ap.message3())
		et.wantCalls("send in clear", "send in clear", "pairwise key", "group key 1", "authorize")
		et.enc = frameEncrypted

		// The same when we authenticate again: the next handshake has the new key.
		msk := bytes.Repeat([]byte{0x4e}, 64)
		et.peer.msk, et.ap.pmk = msk, msk[:pmkLen]
		et.request("identity?")
		et.request("our method")
		et.request("server finished")
		et.wantCalls("send", "send", "send")
		// Not for a message 1/4 that the handshake would not answer.
		et.enc = frameUnencrypted
		et.frame(et.ap.message1())
		et.wantCalls()
		et.enc = frameEncrypted
		et.frame(et.ap.message1())
		et.ap.receiveMessage2(et.lastSent())
		et.frame(et.ap.message3())
		et.wantCalls("send", "abort scan", "send", "pairwise key")
		et.leave()
	})
}

// A message 1/4 that the handshake does not answer
// does not stand for the EAP-Success.
func TestSessionEAPSuccessLostNotAnswered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		et := startEAP(t, t.Context())
		et.connected()
		et.request("identity?")
		et.request("our method")
		et.request("server finished")
		et.wantCalls("send in clear", "send in clear", "send in clear")

		m := et.ap.message(infoPairwise)
		m.Nonce, m.MIC = et.ap.anonce, [micLen]byte{1}
		et.frame(m.marshal())
		et.wantCalls()
		et.leave()
		if !et.peer.finished {
			t.Error("a message 1/4 with a MIC field stood for the EAP-Success")
		}
	})
}

// Once the pairwise key is installed, the AP sends message 1/4 encrypted.
// An unencrypted one, which anyone can send,
// does not end the EAP conversation in the AP's place.
func TestSessionEAPSuccessLostUnencrypted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		et := startEAP(t, t.Context())
		et.connected()
		et.authenticate()
		et.frame(et.ap.message1())
		et.ap.receiveMessage2(et.lastSent())
		et.frame(et.ap.message3())
		et.wantCalls("send in clear", "send in clear", "send in clear", "send in clear", "pairwise key", "group key 1", "authorize")

		et.enc = frameEncrypted
		et.request("identity?")
		et.request("our method")
		et.request("server finished")
		et.wantCalls("send", "send", "send")
		et.enc = frameUnencrypted
		et.frame(et.ap.message1())
		et.wantCalls()
		et.leave()
		if !et.peer.finished {
			t.Error("an unencrypted message 1/4 stood for the EAP-Success")
		}
	})
}

// testCert makes a certificate that is its own CA.
func testCert(t *testing.T, notBefore, notAfter time.Time) *x509.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "radius.example"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// certRecheck is what EAP hands us for a certificate
// that it accepted while the clock was wrong (before floor).
func certRecheck(cert *x509.Certificate, floor time.Time) *eap.Recheck {
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &eap.Recheck{Certs: []*x509.Certificate{cert}, Roots: roots, Floor: floor}
}

// A device that boots in 1970 accepts the RADIUS server's certificate
// as of a time it assumes, and gets the real time over the network.
// Then the certificate must still be valid.
func TestSessionCertRecheck(t *testing.T) {
	for _, tt := range []struct {
		name     string
		validFor time.Duration
		reauth   bool   // the AP has us authenticate again, with the clock right
		wantExit string // empty: the connection stays
	}{
		{name: "still valid", validFor: 24 * time.Hour},
		{name: "expired", validFor: 30 * time.Minute, wantExit: "the clock is right now, and the RADIUS server's certificate, accepted while it was not, is not valid"},
		// The reauthentication checked the certificate with the right clock.
		{name: "expired, but authenticated again", validFor: 30 * time.Minute, reauth: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// The clock is wrong for the first hour.
				now := time.Now()
				cert := testCert(t, now.Add(-time.Hour), now.Add(tt.validFor))
				et := startEAP(t, t.Context())
				et.peer.recheck = certRecheck(cert, now.Add(time.Hour))
				et.connected()
				et.authenticate()
				et.frame(et.ap.message1())
				et.ap.receiveMessage2(et.lastSent())
				et.frame(et.ap.message3())
				et.enc = frameEncrypted

				time.Sleep(time.Hour - time.Minute)
				if tt.reauth {
					et.peer.recheck = nil
					et.authenticate()
				}
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				if tt.wantExit != "" {
					et.wantExit(tt.wantExit, causeAP)
					return
				}
				et.leave()
			})
		})
	}
}

func TestParseEAPOL(t *testing.T) {
	frame := eapolFrame(2, eapolEAP, []byte("packet"))
	if want := []byte("\x02\x00\x00\x06packet"); !bytes.Equal(frame, want) {
		t.Errorf("eapolFrame() = %x, want %x", frame, want)
	}
	for _, tt := range []struct {
		name    string
		frame   []byte
		wantErr bool
	}{
		{name: "a frame", frame: frame},
		{name: "with padding", frame: append(bytes.Clone(frame), 0, 0, 0)},
		{name: "truncated", frame: frame[:len(frame)-1], wantErr: true},
		{name: "too short", frame: frame[:3], wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			version, typ, body, err := parseEAPOL(tt.frame)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseEAPOL() = %d, %d, %x, want an error", version, typ, body)
				}
				return
			}
			if err != nil || version != 2 || typ != eapolEAP || string(body) != "packet" {
				t.Errorf("parseEAPOL() = %d, %d, %q, %v, want 2, 0, \"packet\"", version, typ, body, err)
			}
		})
	}
}
