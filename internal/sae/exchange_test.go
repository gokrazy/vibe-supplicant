package sae

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"filippo.io/nistec"
	"github.com/google/go-cmp/cmp"
)

const testPassword = "mekmitasdigoat"

var (
	testOwn = j10Addr1
	testAP  = j10Addr2
)

// fakeAP is the AP's side of an exchange.
type fakeAP struct {
	t    testing.TB
	side *side
	h2e  bool
	akm  []byte // its commit's AKM Suite Selector element, if any
}

func (ap *fakeAP) frame(tx uint16, st status, body []byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, tx)
	b = binary.LittleEndian.AppendUint16(b, uint16(st))
	return AuthFrame(testOwn, testAP, append(b, body...))
}

func (ap *fakeAP) commitStatus() status {
	if ap.h2e {
		return statusHashToElement
	}
	return statusSuccess
}

// receiveCommit processes our commit and returns the AP's commit frame.
func (ap *fakeAP) receiveCommit(b []byte) []byte {
	ap.t.Helper()
	if got := status(binary.LittleEndian.Uint16(b[2:])); got != ap.commitStatus() {
		ap.t.Fatalf("commit with status %v, want %v", got, ap.commitStatus())
	}
	body := b[4:]
	peer, err := parseCommit(body[groupLen : groupLen+commitLen])
	if err != nil {
		ap.t.Fatal(err)
	}
	if err := ap.side.process(peer); err != nil {
		ap.t.Fatal(err)
	}
	return ap.frame(txCommit, ap.commitStatus(), slices.Concat([]byte{group, 0}, ap.side.own.bytes(), ap.akm))
}

func (ap *fakeAP) confirm() []byte {
	return append([]byte{1, 0}, ap.side.ownConfirm(1)...)
}

// receiveConfirm verifies our confirm and returns the AP's confirm frame.
func (ap *fakeAP) receiveConfirm(b []byte) []byte {
	ap.t.Helper()
	body := b[4:]
	if !ap.side.verifies(binary.LittleEndian.Uint16(body), body[sendConfirmLen:]) {
		ap.t.Fatal("our confirm does not verify")
	}
	return ap.frame(txConfirm, statusSuccess, ap.confirm())
}

// Deriving a PWE takes far longer
// than everything else a test or a fuzz iteration does.
var testPWEs sync.Map // Config.H2E and password → *nistec.P256Point

// newPair returns an AP that knows testPassword,
// and our side of an exchange with it, with the given password.
func newPair(t testing.TB, password string, h2e bool) (*fakeAP, *Exchange) {
	t.Helper()
	c := Config{SSID: []byte("test"), Own: testOwn, AP: testAP, H2E: h2e}
	pwe := func(password string) *nistec.P256Point {
		key := struct {
			h2e      bool
			password string
		}{h2e, password}
		p, ok := testPWEs.Load(key)
		if !ok {
			c := c
			c.Password = []byte(password)
			pwe, err := c.pwe()
			if err != nil {
				t.Fatal(err)
			}
			p, _ = testPWEs.LoadOrStore(key, pwe)
		}
		return nistec.NewP256Point().Set(p.(*nistec.P256Point))
	}
	return &fakeAP{t: t, side: newSide(pwe(testPassword)), h2e: h2e}, newExchange(c, pwe(password))
}

func TestExchange(t *testing.T) {
	for _, h2e := range []bool{false, true} {
		ap, sta := newPair(t, testPassword, h2e)
		confirm, done, err := sta.Handle(ap.receiveCommit(sta.Commit()))
		if err != nil || done {
			t.Fatalf("h2e %v: Handle(AP commit) = %v, %v", h2e, done, err)
		}
		if _, done, err := sta.Handle(ap.receiveConfirm(confirm)); err != nil || !done {
			t.Fatalf("h2e %v: Handle(AP confirm) = %v, %v; want done", h2e, done, err)
		}
		if sta.PMK() != ap.side.pmk {
			t.Errorf("h2e %v: PMKs differ", h2e)
		}
	}
}

func TestAntiCloggingToken(t *testing.T) {
	token := bytes.Repeat([]byte{0x7a}, 32)
	for _, tt := range []struct {
		h2e  bool
		body []byte // the AP's request
	}{
		{false, append([]byte{group, 0}, token...)},
		{true, append([]byte{group, 0, elemExtension, byte(1 + len(token)), extTokenContainer}, token...)},
	} {
		ap, sta := newPair(t, testPassword, tt.h2e)
		first := sta.Commit()
		retry, _, err := sta.Handle(ap.frame(txCommit, statusTokenRequired, tt.body))
		if err != nil {
			t.Fatal(err)
		}
		// The commit again, with the token before the scalar,
		// or with hash to element, the request's container at the end.
		want := slices.Concat(first[:4+groupLen], token, first[4+groupLen:])
		if tt.h2e {
			want = slices.Concat(first, tt.body[groupLen:])
		}
		if diff := cmp.Diff(want, retry); diff != "" {
			t.Errorf("h2e %v: commit with token mismatch (-want +got):\n%s", tt.h2e, diff)
		}
		confirm, _, err := sta.Handle(ap.receiveCommit(first))
		if err != nil {
			t.Fatal(err)
		}
		if _, done, err := sta.Handle(ap.receiveConfirm(confirm)); err != nil || !done {
			t.Errorf("h2e %v: Handle(AP confirm) = %v, %v; want done", tt.h2e, done, err)
		}
	}
}

// TestStatusMismatch checks that the AP must derive the PWE
// the way we told it to:
// status 126 (hash to element) in answer to 0 (hunting and pecking),
// or the other way around,
// means that someone tampered with the beacon or with our commit.
func TestStatusMismatch(t *testing.T) {
	for _, h2e := range []bool{false, true} {
		ap, sta := newPair(t, testPassword, h2e)
		f := ap.receiveCommit(sta.Commit())
		st := statusHashToElement
		if h2e {
			st = statusSuccess
		}
		binary.LittleEndian.PutUint16(f[mgmtHeaderLen+4:], uint16(st))
		if _, done, err := sta.Handle(f); done || err == nil || !strings.Contains(err.Error(), "rejected our commit") {
			t.Errorf("h2e %v: AP commit with status %v: Handle() = %v, %v; want an error", h2e, st, done, err)
		}
	}
}

// forgedCommit is a commit that takes no password:
// the scalar 2 and the generator.
func forgedCommit(ap *fakeAP) []byte {
	scalar := make([]byte, feLen)
	scalar[feLen-1] = 2
	g := nistec.NewP256Point().SetGenerator().Bytes()[1:]
	return ap.frame(txCommit, ap.commitStatus(), slices.Concat([]byte{group, 0}, scalar, g))
}

// TestTwoCommits checks that the password is not blamed
// once two different commits came in the AP's name.
// Anyone can send the first: we answer it,
// and the AP, which sent the other, cannot confirm what we confirmed.
func TestTwoCommits(t *testing.T) {
	timedOut := func(_ *fakeAP, sta *Exchange) error { return sta.TimedOut() }
	handle := func(st status, confirm bool) func(*fakeAP, *Exchange) error {
		return func(ap *fakeAP, sta *Exchange) error {
			var body []byte
			if confirm {
				body = ap.confirm()
			}
			_, _, err := sta.Handle(ap.frame(txConfirm, st, body))
			return err
		}
	}
	for _, tt := range []struct {
		name        string
		forgedFirst bool
		end         func(*fakeAP, *Exchange) error
	}{
		{"ForgedFirstTimedOut", true, timedOut},
		{"ForgedFirstConfirm", true, handle(statusSuccess, true)},
		{"ForgedFirstRejected", true, handle(statusChallengeFailure, false)},
		{"ForgedSecondTimedOut", false, timedOut},
		{"ForgedSecondRejected", false, handle(statusChallengeFailure, false)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ap, sta := newPair(t, testPassword, false)
			commits := [][]byte{ap.receiveCommit(sta.Commit()), forgedCommit(ap)}
			if tt.forgedFirst {
				slices.Reverse(commits)
			}
			for _, c := range commits {
				if _, _, err := sta.Handle(c); err != nil {
					t.Fatal(err)
				}
			}
			err := tt.end(ap, sta)
			if err == nil || errors.Is(err, ErrPassword) || !strings.Contains(err.Error(), "a second, different commit") {
				t.Errorf("after two different commits: %v; want an error about a second commit that is not ErrPassword", err)
			}
		})
	}

	// The AP's own commit again is no second one, with whatever status.
	ap, sta := newPair(t, "wrong", false)
	commit := ap.receiveCommit(sta.Commit())
	again := ap.frame(txCommit, statusChallengeFailure, slices.Concat([]byte{group, 0}, ap.side.own.bytes()))
	for _, c := range [][]byte{commit, commit, again} {
		if _, _, err := sta.Handle(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := sta.TimedOut(); !errors.Is(err, ErrPassword) {
		t.Errorf("TimedOut() after the AP's commit, three times = %v, want ErrPassword", err)
	}
}

// TestSecondCommit checks that any commit after the AP's first is ignored,
// also a request for a token, and that the exchange goes on.
func TestSecondCommit(t *testing.T) {
	other, _ := newPair(t, testPassword, false)
	for _, tt := range []struct {
		name   string
		second []byte
	}{
		{"Retransmission", nil},
		{"OtherCommit", other.frame(txCommit, statusSuccess, append([]byte{group, 0}, other.side.own.bytes()...))},
		{"TokenRequest", other.frame(txCommit, statusTokenRequired, []byte{group, 0, 1})},
		{"Rejection", other.frame(txCommit, 1, nil)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ap, sta := newPair(t, testPassword, false)
			first := ap.receiveCommit(sta.Commit())
			confirm, _, err := sta.Handle(first)
			if err != nil {
				t.Fatal(err)
			}
			if tt.second == nil {
				tt.second = first
			}
			if reply, done, err := sta.Handle(tt.second); reply != nil || done || err != nil {
				t.Fatalf("Handle(a second commit) = %x, %v, %v; want nothing", reply, done, err)
			}
			if _, done, err := sta.Handle(ap.receiveConfirm(confirm)); !done || err != nil {
				t.Errorf("Handle(the AP's confirm) = %v, %v; want done", done, err)
			}
		})
	}
}

// TestConfirmElements checks that elements may follow the AP's confirm.
func TestConfirmElements(t *testing.T) {
	ap, sta := newPair(t, testPassword, false)
	if _, _, err := sta.Handle(ap.receiveCommit(sta.Commit())); err != nil {
		t.Fatal(err)
	}
	body := append(ap.confirm(), 221, 4, 0x00, 0x11, 0x22, 0x33) // vendor-specific
	if _, done, err := sta.Handle(ap.frame(txConfirm, statusSuccess, body)); !done || err != nil {
		t.Errorf("Handle(confirm with a vendor-specific element) = %v, %v; want done", done, err)
	}
}

func TestFailures(t *testing.T) {
	for _, tt := range []struct {
		name     string
		password string
		frame    func(ap *fakeAP, sta *Exchange) []byte // the frame that fails
		want     string
		ignored  bool // the frame does not end the attempt
	}{
		{"WrongPassword", "wrong", func(ap *fakeAP, sta *Exchange) []byte {
			sta.Handle(ap.receiveCommit(sta.Commit()))
			return ap.frame(txConfirm, statusSuccess, ap.confirm())
		}, "does not verify: wrong passphrase?", false},
		{"ConfirmRejected", "wrong", func(ap *fakeAP, sta *Exchange) []byte {
			sta.Handle(ap.receiveCommit(sta.Commit()))
			return ap.frame(txConfirm, statusChallengeFailure, nil)
		}, "rejected our confirm: wrong passphrase?", false},
		{"Rejected", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			return ap.frame(txCommit, 1, nil)
		}, "status: 1 (unspecified failure)", false},
		{"GroupNotSupported", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			return ap.frame(txCommit, statusGroupNotSupported, []byte{group, 0})
		}, "group 19", false},
		{"RejectedBeforeCommit", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			return ap.frame(txConfirm, statusChallengeFailure, nil)
		}, "refused before its commit, status: 15", false},
		{"ConfirmFirst", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			return ap.frame(txConfirm, statusSuccess, make([]byte, 34))
		}, "before its commit", true},
		{"OtherGroup", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			return ap.frame(txCommit, statusSuccess, append([]byte{20, 0}, ap.side.own.bytes()...))
		}, "group 19", true},
		{"ShortCommit", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			f := ap.receiveCommit(sta.Commit())
			return f[:len(f)-1]
		}, "too short", true},
		{"ScalarOne", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			f := ap.receiveCommit(sta.Commit())
			scalar := f[mgmtHeaderLen+authHeaderLen+groupLen:][:feLen]
			clear(scalar)
			scalar[feLen-1] = 1
			return f
		}, "scalar out of range", true},
		{"Reflection", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			return ap.frame(txCommit, statusSuccess, append([]byte{group, 0}, sta.side.own.bytes()...))
		}, "reflection", true},
		{"OtherSender", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			f := ap.receiveCommit(sta.Commit())
			f[sourceOffset+5] ^= 1
			return f
		}, "invalid authentication frame", true},
		{"ShortFrame", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			return ap.receiveCommit(sta.Commit())[:mgmtHeaderLen+authHeaderLen-1]
		}, "invalid authentication frame", true},
		{"OtherAlgorithm", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			f := ap.receiveCommit(sta.Commit())
			f[mgmtHeaderLen] = 0 // Open System
			return f
		}, "algorithm 0", true},
		{"OtherTransaction", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			return ap.frame(3, statusSuccess, nil)
		}, "transaction 3", true},
		{"TokenRequestOtherGroup", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			return ap.frame(txCommit, statusTokenRequired, []byte{20, 0, 1})
		}, "not for group 19", true},
		{"EmptyToken", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			return ap.frame(txCommit, statusTokenRequired, []byte{group, 0})
		}, "empty token", true},
		{"LongToken", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			return ap.frame(txCommit, statusTokenRequired, append([]byte{group, 0}, make([]byte, maxTokenLen+1)...))
		}, "more than 254", true},
		{"PasswordIdentifier", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			f := ap.receiveCommit(sta.Commit())
			return append(f, elemExtension, 3, extPasswordID, 'i', 'd')
		}, "password identifier", true},
		{"TrailingGarbage", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			return append(ap.receiveCommit(sta.Commit()), 0xdd)
		}, "truncated element", true},
		{"ShortConfirm", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			sta.Handle(ap.receiveCommit(sta.Commit()))
			return ap.frame(txConfirm, statusSuccess, ap.confirm()[:33])
		}, "33 bytes, want at least 34", false},
		{"ConfirmTrailingGarbage", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			sta.Handle(ap.receiveCommit(sta.Commit()))
			return ap.frame(txConfirm, statusSuccess, append(ap.confirm(), 0xdd))
		}, "truncated element", false},
		{"TooManyTokenRequests", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			request := ap.frame(txCommit, statusTokenRequired, []byte{group, 0, 1})
			for range maxTokenRequests {
				if _, _, err := sta.Handle(request); err != nil {
					ap.t.Fatal(err)
				}
			}
			return request
		}, "keeps asking", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ap, sta := newPair(t, tt.password, false)
			_, done, err := sta.Handle(tt.frame(ap, sta))
			if done || err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Handle() = %v, %v; want an error containing %q", done, err, tt.want)
			}
			if ignored := errors.As(err, new(*Ignored)); ignored != tt.ignored {
				t.Errorf("Handle() = %v: ignored %v, want %v", err, ignored, tt.ignored)
			}
			if wrong := errors.Is(err, ErrPassword); wrong != (tt.password != testPassword) {
				t.Errorf("Handle() = %v: ErrPassword %v, want %v", err, wrong, !wrong)
			}
			if !tt.ignored {
				return
			}
			// The exchange with the AP goes on after an ignored frame.
			confirm, _, err := sta.Handle(ap.receiveCommit(sta.Commit()))
			if err != nil {
				t.Fatalf("the AP's commit after the ignored frame: %v", err)
			}
			if _, done, err := sta.Handle(ap.receiveConfirm(confirm)); !done || err != nil {
				t.Errorf("the AP's confirm after the ignored frame: done %v, %v", done, err)
			}
		})
	}
}

func TestTimedOut(t *testing.T) {
	ap, sta := newPair(t, "wrong", false)
	if err := sta.TimedOut(); err == nil || errors.Is(err, ErrPassword) {
		t.Errorf("TimedOut() before the AP's commit = %v, want an error that is not ErrPassword", err)
	}
	if _, _, err := sta.Handle(ap.receiveCommit(sta.Commit())); err != nil {
		t.Fatal(err)
	}
	if err := sta.TimedOut(); !errors.Is(err, ErrPassword) {
		t.Errorf("TimedOut() after our confirm = %v, want ErrPassword", err)
	}
}

func TestIsAuthFrame(t *testing.T) {
	ap, sta := newPair(t, testPassword, false)
	commit := ap.receiveCommit(sta.Commit())
	with := func(offset int, v byte) []byte {
		b := bytes.Clone(commit)
		b[offset] = v
		return b
	}
	for _, tt := range []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"Commit", commit, true},
		{"Retry", with(1, 0x08), true}, // a flag in the frame control field
		{"Deauthentication", with(0, 0xc0), false},
		{"OpenSystem", with(mgmtHeaderLen, 0), false},
		{"Short", commit[:mgmtHeaderLen+1], false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsAuthFrame(tt.frame); got != tt.want {
				t.Errorf("IsAuthFrame() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestExternalForged checks that with Config.External,
// frames that do not fit the state of the exchange are ignored
// (IEEE 802.11-2020, 12.4.8.6.4 and 12.4.8.6.5), whatever their status:
// one forged frame must not end the attempt,
// least of all as a wrong password.
func TestExternalForged(t *testing.T) {
	garbage := make([]byte, sendConfirmLen+32)
	for _, tt := range []struct {
		name  string
		after bool // the frame comes after the AP's commit (and our confirm)
		frame func(ap *fakeAP) []byte
	}{
		{"RejectedConfirmFirst", false, func(ap *fakeAP) []byte { return ap.frame(txConfirm, statusChallengeFailure, nil) }},
		{"FailedConfirmFirst", false, func(ap *fakeAP) []byte { return ap.frame(txConfirm, 1, nil) }},
		{"ConfirmFirst", false, func(ap *fakeAP) []byte { return ap.frame(txConfirm, statusSuccess, garbage) }},
		{"RejectedCommitAfter", true, func(ap *fakeAP) []byte { return ap.frame(txCommit, 1, nil) }},
		{"GroupNotSupportedAfter", true, func(ap *fakeAP) []byte {
			return ap.frame(txCommit, statusGroupNotSupported, []byte{group, 0})
		}},
		{"ConfirmNotVerifying", true, func(ap *fakeAP) []byte { return ap.frame(txConfirm, statusSuccess, garbage) }},
		{"ShortConfirm", true, func(ap *fakeAP) []byte { return ap.frame(txConfirm, statusSuccess, []byte{1, 0}) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ap, sta := newPair(t, testPassword, false)
			sta.external = true
			apCommit := ap.receiveCommit(sta.Commit())
			var confirm []byte
			if tt.after {
				var err error
				if confirm, _, err = sta.Handle(apCommit); err != nil {
					t.Fatal(err)
				}
			}
			if reply, done, err := sta.Handle(tt.frame(ap)); reply != nil || done || (err != nil && !errors.As(err, new(*Ignored))) {
				t.Fatalf("Handle(forged frame) = %x, %v, %v; want an ignored frame", reply, done, err)
			}
			if !tt.after {
				var err error
				if confirm, _, err = sta.Handle(apCommit); err != nil {
					t.Fatalf("the AP's commit after the forged frame: %v", err)
				}
			}
			if _, done, err := sta.Handle(ap.receiveConfirm(confirm)); !done || err != nil {
				t.Errorf("the AP's confirm after the forged frame: done %v, %v", done, err)
			}
		})
	}

	// The AP's own answer to a wrong password still ends the attempt.
	ap, sta := newPair(t, "wrong", false)
	sta.external = true
	if _, _, err := sta.Handle(ap.receiveCommit(sta.Commit())); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sta.Handle(ap.frame(txConfirm, statusChallengeFailure, nil)); !errors.Is(err, ErrPassword) || errors.As(err, new(*Ignored)) {
		t.Errorf("Handle(status 15 after our confirm) = %v, want ErrPassword", err)
	}

	// Unless we answered a forged commit and ignored the AP's own:
	// then its answer, or its silence, is not about the passphrase (see TestTwoCommits).
	for _, end := range []func(*fakeAP, *Exchange) error{
		func(ap *fakeAP, sta *Exchange) error {
			_, _, err := sta.Handle(ap.frame(txConfirm, statusChallengeFailure, nil))
			return err
		},
		func(_ *fakeAP, sta *Exchange) error { return sta.TimedOut() },
	} {
		ap, sta := newPair(t, testPassword, false)
		sta.external = true
		for _, c := range [][]byte{forgedCommit(ap), ap.receiveCommit(sta.Commit())} {
			if _, _, err := sta.Handle(c); err != nil {
				t.Fatal(err)
			}
		}
		// The AP's confirm for its own commit is ignored like a forged one.
		if _, done, err := sta.Handle(ap.frame(txConfirm, statusSuccess, ap.confirm())); done || !errors.As(err, new(*Ignored)) {
			t.Errorf("Handle(the AP's confirm after a forged commit) = %v, %v; want an ignored frame", done, err)
		}
		if err := end(ap, sta); err == nil || errors.Is(err, ErrPassword) || !strings.Contains(err.Error(), "a second, different commit") {
			t.Errorf("after a forged commit and the AP's: %v; want an error about a second commit that is not ErrPassword", err)
		}
	}
}

// TestExtKey checks the AKM Suite Selector elements of SAE-EXT-KEY:
// ours, at the end of our commit, and the AP's, which must match.
func TestExtKey(t *testing.T) {
	const extKey = 0x000fac18 // 00-0F-AC:24
	selector := []byte{elemExtension, 5, extAKMSuite, 0x00, 0x0f, 0xac, 24}
	for _, tt := range []struct {
		name    string
		apAKM   []byte
		wantErr string
	}{
		{"Match", selector, ""},
		{"Missing", nil, "names AKM , want 000fac18"},
		{"SAE", []byte{elemExtension, 5, extAKMSuite, 0x00, 0x0f, 0xac, 8}, "names AKM 000fac08"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ap, sta := newPair(t, testPassword, true)
			sta.akm = extKey
			ap.akm = tt.apAKM
			commit := sta.Commit()
			if !bytes.HasSuffix(commit, selector) {
				t.Fatalf("our commit %x does not end with %x", commit, selector)
			}
			_, _, err := sta.Handle(ap.receiveCommit(commit))
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatal(err)
			case tt.wantErr != "" && (!errors.As(err, new(*Ignored)) || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("Handle(AP commit) = %v, want an ignored frame containing %q", err, tt.wantErr)
			}
		})
	}

	// With SAE, our commit has no AKM Suite Selector, and the AP's may.
	ap, sta := newPair(t, testPassword, true)
	ap.akm = selector
	commit := sta.Commit()
	if bytes.Contains(commit, selector[:3]) {
		t.Errorf("SAE commit %x has an AKM Suite Selector", commit)
	}
	if _, _, err := sta.Handle(ap.receiveCommit(commit)); err != nil {
		t.Error(err)
	}
}
