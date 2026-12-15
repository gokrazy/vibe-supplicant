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
	return ap.frame(txCommit, ap.commitStatus(), append([]byte{group, 0}, ap.side.own.bytes()...))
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

func TestFailures(t *testing.T) {
	for _, tt := range []struct {
		name     string
		password string
		frame    func(ap *fakeAP, sta *Exchange) []byte // the frame that fails
		want     string
	}{
		{"WrongPassword", "wrong", func(ap *fakeAP, sta *Exchange) []byte {
			sta.Handle(ap.receiveCommit(sta.Commit()))
			return ap.frame(txConfirm, statusSuccess, ap.confirm())
		}, "does not verify: wrong passphrase?"},
		{"ConfirmRejected", "wrong", func(ap *fakeAP, sta *Exchange) []byte {
			sta.Handle(ap.receiveCommit(sta.Commit()))
			return ap.frame(txConfirm, statusChallengeFailure, nil)
		}, "rejected our confirm: wrong passphrase?"},
		{"Rejected", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			return ap.frame(txCommit, 1, nil)
		}, "status: 1 (unspecified failure)"},
		{"GroupNotSupported", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			return ap.frame(txCommit, statusGroupNotSupported, []byte{group, 0})
		}, "group 19"},
		{"RejectedBeforeCommit", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			return ap.frame(txConfirm, statusChallengeFailure, nil)
		}, "refused before its commit, status: 15"},
		{"ShortConfirm", testPassword, func(ap *fakeAP, sta *Exchange) []byte {
			sta.Handle(ap.receiveCommit(sta.Commit()))
			return ap.frame(txConfirm, statusSuccess, ap.confirm()[:33])
		}, "33 bytes, want at least 34"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ap, sta := newPair(t, tt.password, false)
			_, done, err := sta.Handle(tt.frame(ap, sta))
			if done || err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Handle() = %v, %v; want an error containing %q", done, err, tt.want)
			}
			if wrong := errors.Is(err, ErrPassword); wrong != (tt.password != testPassword) {
				t.Errorf("Handle() = %v: ErrPassword %v, want %v", err, wrong, !wrong)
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
