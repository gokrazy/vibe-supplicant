package eap

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The example of RFC 2759, 9.2.
func TestMSCHAPv2(t *testing.T) {
	const (
		user     = "User"
		password = "clientPass"
	)
	authChallenge := unhex(t, "5B 5D 7C 7D 7B 3F 2F 3E 3C 2C 60 21 32 26 26 28")
	peerChallenge := unhex(t, "21 40 23 24 25 5E 26 2A 28 29 5F 2B 3A 33 7C 7E")

	if got, want := challengeHash(peerChallenge, authChallenge, user), unhex(t, "D0 2E 43 86 BC E9 12 26"); !bytes.Equal(got, want) {
		t.Errorf("challengeHash = %X, want %X", got, want)
	}
	if got, want := ntPasswordHash(password), unhex(t, "44 EB BA 8D 53 12 B8 D6 11 47 44 11 F5 69 89 AE"); !bytes.Equal(got, want) {
		t.Errorf("ntPasswordHash = %X, want %X", got, want)
	}
	ntResp := ntResponse(authChallenge, peerChallenge, user, password)
	if want := unhex(t, "82 30 9E CD 8D 70 8B 5E A0 8F AA 39 81 CD 83 54 42 33 11 4A 3D 85 D6 DF"); !bytes.Equal(ntResp, want) {
		t.Errorf("ntResponse = %X, want %X", ntResp, want)
	}
	if got, want := authenticatorResponse(password, ntResp, peerChallenge, authChallenge, user), "S=407A5589115FD0D6209F510FE9C04566932CDA56"; got != want {
		t.Errorf("authenticatorResponse = %s, want %s", got, want)
	}

	newExchange := func() *mschapv2 {
		m := &mschapv2{identity: user, password: password, random: func(b []byte) { copy(b, peerChallenge) }}
		m.respond(authChallenge)
		return m
	}
	m := newExchange()
	if err := m.checkSuccess([]byte("S=407A5589115FD0D6209F510FE9C04566932CDA56 M=welcome")); err != nil || !m.proven {
		t.Errorf("checkSuccess(right) = %v, proven %v", err, m.proven)
	}
	// RFC 3079, 3.5.3, the same exchange:
	// the server's send key, which is our receive key, the second half of the ISK
	// (as wpa_supplicant's test_ms_funcs checks it).
	if got, want := m.innerSessionKey()[16:], unhex(t, "8B 7C DC 14 9B 99 3A 1B A1 18 CB 15 3F 56 DC CB"); !bytes.Equal(got, want) {
		t.Errorf("innerSessionKey()[16:] = %X, want %X", got, want)
	}

	m = newExchange()
	if err := m.checkSuccess([]byte("S=407A5589115FD0D6209F510FE9C04566932CDA57")); err == nil || m.proven {
		t.Errorf("checkSuccess(wrong) = %v, proven %v, want an error", err, m.proven)
	}
	// Not even the response that fits our state before we responded:
	// it is the same every time, and so proves nothing.
	m = &mschapv2{identity: user, password: password}
	if err := m.checkSuccess([]byte(authenticatorResponse(password, nil, nil, nil, user))); err == nil || m.proven {
		t.Errorf("checkSuccess before our response = %v, proven %v, want an error", err, m.proven)
	}
}

func TestUserName(t *testing.T) {
	for in, want := range map[string]string{
		"alice@uni.example": "alice@uni.example",
		`UNI\alice`:         "alice",
		"alice":             "alice",
	} {
		if got := userName(in); got != want {
			t.Errorf("userName(%q) = %q, want %q", in, got, want)
		}
	}
}

// The response names the user with the domain,
// and its hash is over the name without.
func TestEAPMSCHAPv2Name(t *testing.T) {
	const identity, password = `UNI\alice`, "secret"
	m := &mschapv2{identity: identity, password: password, random: func(b []byte) {}}
	authChallenge := bytes.Repeat([]byte{7}, challengeLen)
	req := append([]byte{opChallenge, 1, 0, 4 + 1 + challengeLen, challengeLen}, authChallenge...)
	resp, err := m.handleEAP(req, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp) < 5+responseValueLen {
		t.Fatalf("response %x: too short", resp)
	}
	value := resp[5 : 5+responseValueLen]
	if got := string(resp[5+responseValueLen:]); got != identity {
		t.Errorf("name in the response = %q, want %q", got, identity)
	}
	if got, want := value[24:48], ntResponse(authChallenge, value[:16], "alice", password); !bytes.Equal(got, want) {
		t.Errorf("NT response = %X, want %X (over the name without the domain)", got, want)
	}
}
