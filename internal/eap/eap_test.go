package eap

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// PEAP and TTLS go up to TLS 1.2: with TLS 1.3, their keys are RFC 9427's,
// which we do not derive. A server that does nothing but TLS 1.3
// gets no handshake, rather than a peer with another key than its own.
func TestTLS13Only(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	for _, typ := range []byte{typePEAP, typeTTLS} {
		srv := newTestServer(t, pki, typ)
		srv.only13 = true
		peer := newTestPeer(t, pki.config(configName(typ)))
		if res, err := srv.converse(peer); err == nil || res == Succeeded || srv.key != nil || peer.MSK() != nil {
			t.Errorf("%s with a server that only does TLS 1.3: %v, %v, the server's key %x; want no handshake",
				configName(typ), res, err, srv.key)
		}
	}
	// EAP-TLS does TLS 1.3.
	srv := newTestServer(t, pki, typeTLS)
	srv.only13 = true
	if res, err := srv.converse(newTestPeer(t, pki.config("tls"))); err != nil || res != Succeeded {
		t.Errorf("EAP-TLS with a server that only does TLS 1.3: %v, %v; want success", res, err)
	}
}

func TestConversation(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	type identities struct{ Outer, Inner string }
	for _, tt := range []struct {
		name string
		cfg  func(*Config)
		srv  func(*testServer)
		typ  byte
		want identities
	}{
		{
			name: "PEAP",
			typ:  typePEAP,
			want: identities{"anonymous@uni.example", "alice@uni.example"},
		},
		{
			name: "PEAPAnonymousIdentity",
			cfg:  func(c *Config) { c.AnonymousIdentity = "@uni.example" },
			typ:  typePEAP,
			want: identities{"@uni.example", "alice@uni.example"},
		},
		{
			name: "PEAPAfterNak",
			typ:  typePEAP,
			srv:  func(srv *testServer) { srv.nakFirst = typeTTLS },
			want: identities{"anonymous@uni.example", "alice@uni.example"},
		},
		{
			// Without a realm, not the user name in the clear.
			name: "PEAPNoRealm",
			cfg:  func(c *Config) { c.Identity = "alice" },
			typ:  typePEAP,
			srv:  func(srv *testServer) { srv.identity = "alice" },
			want: identities{"anonymous", "alice"},
		},
		{
			name: "TTLSMSCHAPv2",
			typ:  typeTTLS,
			want: identities{"anonymous@uni.example", "alice@uni.example"},
		},
		{
			name: "TTLSPAP",
			cfg: func(c *Config) {
				c.Phase2, c.Password = "pap", "a password of more than 16 bytes"
			},
			typ: typeTTLS,
			srv: func(srv *testServer) {
				srv.phase2, srv.password = "pap", "a password of more than 16 bytes"
			},
			want: identities{"anonymous@uni.example", "alice@uni.example"},
		},
		{
			// Each inner message in two TLS records.
			name: "PEAPSplitRecords",
			typ:  typePEAP,
			srv:  func(srv *testServer) { srv.splitRecords = true },
			want: identities{"anonymous@uni.example", "alice@uni.example"},
		},
		{
			name: "TTLSSplitRecords",
			typ:  typeTTLS,
			srv:  func(srv *testServer) { srv.splitRecords = true },
			want: identities{"anonymous@uni.example", "alice@uni.example"},
		},
		{
			name: "TLS12",
			typ:  typeTLS,
			want: identities{Outer: "alice@uni.example"},
		},
		{
			name: "TLS13",
			typ:  typeTLS,
			srv:  func(srv *testServer) { srv.tls13 = true },
			want: identities{Outer: "alice@uni.example"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := pki.config(configName(tt.typ))
			if tt.cfg != nil {
				tt.cfg(&cfg)
			}
			srv := newTestServer(t, pki, tt.typ)
			if tt.srv != nil {
				tt.srv(srv)
			}
			peer := newTestPeer(t, cfg)
			res, err := srv.converse(peer)
			if err != nil || res != Succeeded {
				t.Fatalf("conversation: %v, %v; want success", res, err)
			}
			if msk := peer.MSK(); len(msk) != 64 || !bytes.Equal(msk, srv.key) {
				t.Errorf("peer's MSK %x, server's %x", msk, srv.key)
			}
			if diff := cmp.Diff(tt.want, identities{srv.gotOuter, srv.gotInner}); diff != "" {
				t.Errorf("identities the server got (-want +got):\n%s", diff)
			}
			peer.Close()
			if msk := peer.MSK(); msk != nil {
				t.Errorf("MSK() = %x after Close", msk)
			}
		})
	}
}

// configName is Config.Method for an EAP type.
func configName(typ byte) string {
	return map[byte]string{typePEAP: "peap", typeTTLS: "ttls", typeTLS: "tls"}[typ]
}

// With a server that sends a Crypto-Binding TLV (like hostapd and NPS),
// the peer answers with its own (which the server checks),
// and the MSK comes from the compound key.
// Without one (like FreeRADIUS), it comes from the tunnel.
// The server's MAC is over its TLV as sent: also with a flag in the header.
func TestPEAPCryptoBinding(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	for _, binding := range []string{"", "mandatory", "none"} {
		t.Run(binding, func(t *testing.T) {
			srv := newTestServer(t, pki, typePEAP)
			srv.binding = binding
			peer := newTestPeer(t, pki.config("peap"))
			res, err := srv.converse(peer)
			if err != nil || res != Succeeded {
				t.Fatalf("conversation: %v, %v; want success", res, err)
			}
			msk := peer.MSK()
			if !bytes.Equal(msk, srv.key) {
				t.Errorf("peer's MSK %x, server's %x", msk, srv.key)
			}
			if bound := !bytes.Equal(msk, srv.tlsKey); bound != (binding != "none") {
				t.Errorf("MSK from the compound key: %v, want %v", bound, binding != "none")
			}
		})
	}
}

func TestRejected(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	for _, tt := range []struct {
		name   string
		typ    byte
		phase2 string
	}{
		{"PEAP", typePEAP, ""},
		{"TTLSMSCHAPv2", typeTTLS, "mschapv2"},
		{"TTLSPAP", typeTTLS, "pap"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := pki.config(configName(tt.typ))
			cfg.Phase2, cfg.Password = tt.phase2, "wrong"
			srv := newTestServer(t, pki, tt.typ)
			srv.phase2 = tt.phase2
			peer := newTestPeer(t, cfg)
			res, err := srv.converse(peer)
			if err != nil || res != Failed {
				t.Fatalf("conversation: %v, %v; want failure", res, err)
			}
			if !peer.Started() || peer.MSK() != nil {
				t.Errorf("Started() = %v, MSK() = %x; want a method that started, and no key", peer.Started(), peer.MSK())
			}
		})
	}
}

// A server whose certificate is not from the configured CA,
// or not for the configured name,
// gets nothing but the outer identity and our ClientHello.
func TestRogueServer(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	rogue := newTestPKI(t, "radius.uni.example")
	for _, tt := range []struct {
		name    string
		srvPKI  *testPKI
		names   []string
		wantErr string
	}{
		{"OtherCA", rogue, []string{"uni.example"}, "certificate signed by unknown authority"},
		{"OtherName", pki, []string{"radius.other.example"}, "not for"},
		{"Suffix", pki, []string{"ni.example"}, "not for"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := pki.config("peap")
			cfg.ServerNames = tt.names
			srv := newTestServer(t, tt.srvPKI, typePEAP)
			peer := newTestPeer(t, cfg)
			_, err := srv.converse(peer)
			if fe := (*FatalError)(nil); !errors.As(err, &fe) || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("conversation: %v; want a fatal error containing %q", err, tt.wantErr)
			}
			if srv.gotInner != "" {
				t.Errorf("the rogue server got the inner identity %q", srv.gotInner)
			}
		})
	}
}

// A server with the right certificate (its private key stolen, say)
// that shows no MS-CHAPv2 proof that the password is known
// does not get past phase 2: we do not take its word for the success.
// The proof need not be its own, though: such a server can pass the inner
// exchange on to the real one. Against that, there is only the certificate check.
func TestUnproven(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	mandatory := appendAVP(nil, 99, 0, []byte{1})
	for _, tt := range []struct {
		name    string
		typ     byte
		phase2  string
		srv     func(*testServer)
		wantErr string
	}{
		{"PEAPNoMSCHAPSuccess", typePEAP, "", func(srv *testServer) { srv.noMSCHAPSuccess = true }, "without having proven"},
		{"PEAPWrongAuthResp", typePEAP, "", func(srv *testServer) { srv.wrongAuthResp = true }, "authenticator response is wrong"},
		{"TTLSWrongAuthResp", typeTTLS, "mschapv2", func(srv *testServer) { srv.wrongAuthResp = true }, "authenticator response is wrong"},
		// A relay of the inner exchange from another tunnel,
		// or a server with other keys.
		{"PEAPWrongBindingMAC", typePEAP, "", func(srv *testServer) { srv.binding = "wrongMAC" }, "Crypto-Binding TLV has the wrong MAC"},
		// A Crypto-Binding TLV that is not version 0's request, whatever its MAC.
		{"PEAPBindingVersion", typePEAP, "", func(srv *testServer) { srv.binding = "version" }, "Crypto-Binding TLV of version 1"},
		{"PEAPBindingSubtype", typePEAP, "", func(srv *testServer) { srv.binding = "subtype" }, "Crypto-Binding TLV of subtype 1"},
		{"TTLSWrongIdent", typeTTLS, "mschapv2", func(srv *testServer) { srv.wrongIdent = true }, "MS-CHAP2-Success with identifier"},
		// What the server marks mandatory, and we do not know.
		{"TTLSMandatoryAVP", typeTTLS, "mschapv2", func(srv *testServer) { srv.extraAVP = mandatory }, "mandatory AVP 99"},
		{"TTLSPAPMandatoryAVP", typeTTLS, "pap", func(srv *testServer) { srv.extraAVP = mandatory }, "mandatory AVP 99"},
		{"PEAPMandatoryTLV", typePEAP, "", func(srv *testServer) { srv.extraTLV = []byte{0x80, 99, 0, 1, 1} }, "mandatory TLV of type 99"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := pki.config(configName(tt.typ))
			cfg.Phase2 = tt.phase2
			srv := newTestServer(t, pki, tt.typ)
			srv.phase2 = tt.phase2
			tt.srv(srv)
			peer := newTestPeer(t, cfg)
			res, err := srv.converse(peer)
			if res == Succeeded || peer.MSK() != nil {
				t.Fatalf("conversation: %v, MSK %x; want no success", res, peer.MSK())
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("conversation: %v; want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

// With TLS 1.3, the server says that it accepted our certificate
// with a single byte of application data, 0. Anything else is not a success.
func TestTLS13Commitment(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	for _, commitment := range [][]byte{{1}, {0, 0}} {
		t.Run(fmt.Sprintf("%x", commitment), func(t *testing.T) {
			srv := newTestServer(t, pki, typeTLS)
			srv.tls13, srv.commitment = true, commitment
			peer := newTestPeer(t, pki.config("tls"))
			res, err := srv.converse(peer)
			if res == Succeeded || peer.MSK() != nil {
				t.Fatalf("conversation: %v, MSK %x; want no success", res, peer.MSK())
			}
			if err == nil || !strings.Contains(err.Error(), "unexpected application data") {
				t.Errorf("conversation: %v; want an error about the application data", err)
			}
		})
	}
}

// An EAP-Success, which anyone can send, ends the conversation
// only once the server has sent the last thing our method checks.
func TestEarlySuccess(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	success := packet{code: codeSuccess, id: 1}.marshal()
	for _, tt := range []struct {
		name  string
		typ   byte
		tls13 bool
	}{
		{"PEAP", typePEAP, false},
		{"TTLS", typeTTLS, false},
		{"TLS12", typeTLS, false},
		{"TLS13", typeTLS, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := newTestServer(t, pki, tt.typ)
			srv.tls13 = tt.tls13
			peer := newTestPeer(t, pki.config(configName(tt.typ)))
			req := srv.request(typeIdentity, nil)
			proved := false // the peer has the request with the server's proof
			for round := 0; ; round++ {
				if _, res, err := peer.Handle(success); res == Succeeded {
					if !proved {
						t.Fatalf("round %d: a forged EAP-Success ended the conversation before the server proved anything", round)
					}
					return
				} else if err == nil || res != Continue {
					t.Fatalf("round %d: forged EAP-Success: %v, %v; want an error, Continue", round, res, err)
				}
				resp, _, err := peer.Handle(req)
				if err != nil {
					t.Fatal(err)
				}
				proved = srv.proved
				if req, err = srv.next(resp); err != nil {
					t.Fatalf("server: %v", err)
				}
			}
		})
	}
}

// A retransmitted request gets the same response,
// without going through the method again.
func TestRetransmission(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	srv := newTestServer(t, pki, typePEAP)
	peer := newTestPeer(t, pki.config("peap"))
	if _, _, err := peer.Handle(srv.request(typeIdentity, nil)); err != nil {
		t.Fatal(err)
	}
	start := srv.start()
	first, _, err := peer.Handle(start)
	if err != nil {
		t.Fatal(err)
	}
	again, _, err := peer.Handle(start)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, again) {
		t.Errorf("response to the retransmission differs")
	}
}

// An EAP-Failure counts only as the end of a conversation in progress,
// with the identifier of the last request. An EAP-Success likewise ends one only once.
func TestFinal(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	peer := newTestPeer(t, pki.config("peap"))
	failure := func(id byte) []byte { return packet{code: codeFailure, id: id}.marshal() }
	if _, res, err := peer.Handle(failure(0)); err == nil || res != Continue {
		t.Errorf("failure before any request: %v, %v; want an error, Continue", res, err)
	}
	if _, _, err := peer.Handle(packet{code: codeRequest, id: 7, typ: typeIdentity}.marshal()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []byte{6, 8, 0xab} {
		if _, res, err := peer.Handle(failure(id)); err == nil || res != Continue {
			t.Errorf("failure with identifier %d after request 7: %v, %v; want an error, Continue", id, res, err)
		}
	}
	// Before any method, it is no sign of wrong credentials.
	if _, res, err := peer.Handle(failure(7)); err != nil || res != Failed || peer.Started() || peer.Nakked() {
		t.Errorf("failure with identifier 7 after request 7: %v, %v, Started() = %v, Nakked() = %v; want Failed, before any method", res, err, peer.Started(), peer.Nakked())
	}
	if _, res, err := peer.Handle(failure(7)); err == nil || res != Continue {
		t.Errorf("second failure: %v, %v; want an error, Continue", res, err)
	}

	srv := newTestServer(t, pki, typePEAP)
	if res, err := srv.converse(peer); err != nil || res != Succeeded {
		t.Fatalf("conversation: %v, %v; want success", res, err)
	}
	for _, code := range []byte{codeSuccess, codeFailure} {
		if _, res, err := peer.Handle(srv.final(code)); err == nil || res != Continue {
			t.Errorf("packet with code %d after the conversation ended: %v, %v; want an error, Continue", code, res, err)
		}
	}
	if !bytes.Equal(peer.MSK(), srv.key) {
		t.Errorf("MSK() = %x after forged packets, want the conversation's %x", peer.MSK(), srv.key)
	}
}
