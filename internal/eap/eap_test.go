package eap

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"testing/synctest"
	"time"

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

// Without a CA file, the server's certificate must be from one of the system's CAs.
// crypto/x509 reads them (and SSL_CERT_FILE and SSL_CERT_DIR) once per process:
// the test runs again in a process of its own,
// in which the CA of the test's PKI is the system's only one.
func TestSystemCAs(t *testing.T) {
	if os.Getenv("EAP_TEST_SYSTEM_CAS") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestSystemCAs$", "-test.v")
		cmd.Env = append(os.Environ(), "EAP_TEST_SYSTEM_CAS=1")
		out, err := cmd.CombinedOutput()
		t.Logf("%s", out)
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	pki := newTestPKI(t, "radius.uni.example")
	rogue := newTestPKI(t, "radius.uni.example")
	t.Setenv("SSL_CERT_FILE", pki.caFile)
	t.Setenv("SSL_CERT_DIR", t.TempDir()) // not the machine's CAs
	for _, tt := range []struct {
		name    string
		caFile  string
		srvPKI  *testPKI
		wantErr string
	}{
		{"SystemCA", "", pki, ""},
		// What NetworkManager on NixOS names for 802-1x.system-ca-certs:
		// the system's CAs, and so SSL_CERT_FILE, not the file itself.
		{"SystemCAFile", "/etc/ssl/certs/ca-certificates.crt", pki, ""},
		{"OtherCA", "", rogue, "certificate signed by unknown authority"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := pki.config("peap")
			cfg.CAFile, cfg.ServerNames, cfg.ServerNamesExact = tt.caFile, nil, []string{"radius.uni.example"}
			srv := newTestServer(t, tt.srvPKI, typePEAP)
			res, err := srv.converse(newTestPeer(t, cfg))
			if tt.wantErr == "" {
				if err != nil || res != Succeeded {
					t.Fatalf("conversation: %v, %v; want success", res, err)
				}
				return
			}
			if fe := (*FatalError)(nil); !errors.As(err, &fe) || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("conversation: %v; want a fatal error containing %q", err, tt.wantErr)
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

// An EAP-Failure after we proposed our method says so,
// also when a packet we ignored came in between.
func TestFailureAfterNak(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	srv := newTestServer(t, pki, typePEAP)
	peer := newTestPeer(t, pki.config("peap"))
	if _, _, err := peer.Handle(srv.request(typeIdentity, nil)); err != nil {
		t.Fatal(err)
	}
	resp, _, err := peer.Handle(srv.request(4, []byte{16})) // MD5-Challenge
	if err != nil {
		t.Fatal(err)
	}
	if nak, err := parsePacket(resp); err != nil || nak.typ != typeNak || !bytes.Equal(nak.data, []byte{typePEAP}) {
		t.Fatalf("response %x (%v), want a Nak proposing PEAP", resp, err)
	}
	// Ignored: a Nak from the AP.
	if _, _, err := peer.Handle(packet{code: codeRequest, id: 0xab, typ: typeNak}.marshal()); err == nil {
		t.Error("a Nak from the AP: no error")
	}
	if _, res, err := peer.Handle(srv.final(codeFailure)); err != nil || res != Failed || peer.Started() || !peer.Nakked() {
		t.Errorf("failure after our Nak: %v, %v, Started() = %v, Nakked() = %v; want Failed, after a Nak, before any method", res, err, peer.Started(), peer.Nakked())
	}
}

// forgedRequests are requests for PEAP that anyone can make up.
func forgedRequests(id byte) map[string][]byte {
	return map[string][]byte{
		"NoFlags":     {codeRequest, id, 0, 5, typePEAP},
		"Empty":       {codeRequest, id, 0, 6, typePEAP, 0},
		"ShortLength": {codeRequest, id, 0, 8, typePEAP, flagLength, 0, 0},
		"Start":       {codeRequest, id, 0, 6, typePEAP, flagStart},
		"TooLong":     {codeRequest, id, 0, 10, typePEAP, flagLength, 0, 0x10, 0, 0},
	}
}

// What anyone in radio range can send while the method runs is ignored,
// and the conversation goes on.
func TestForgedMidMethod(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	forged := forgedRequests(0xab)
	forged["Identity"] = []byte{codeRequest, 0xab, 0, 5, typeIdentity}
	forged["OtherMethod"] = []byte{codeRequest, 0xab, 0, 6, 4, 16}
	for name, forged := range forged {
		t.Run(name, func(t *testing.T) {
			srv := newTestServer(t, pki, typePEAP)
			peer := newTestPeer(t, pki.config("peap"))
			req := srv.request(typeIdentity, nil)
			for round := 0; req[0] == codeRequest; round++ {
				resp, _, err := peer.Handle(req)
				if err != nil {
					t.Fatal(err)
				}
				if round == 2 {
					resp, res, err := peer.Handle(forged)
					if fe := (*FatalError)(nil); err == nil || errors.As(err, &fe) || res != Continue || resp != nil {
						t.Fatalf("forged request: %x, %v, %v; want an error that is not fatal", resp, res, err)
					}
				}
				if req, err = srv.next(resp); err != nil {
					t.Fatalf("server: %v", err)
				}
			}
			if _, res, err := peer.Handle(req); err != nil || res != Succeeded || !bytes.Equal(peer.MSK(), srv.key) {
				t.Errorf("end of the conversation: %v, %v, MSK %x; want success with the server's key %x", res, err, peer.MSK(), srv.key)
			}
		})
	}
}

// Once EAP succeeded, a request for the method
// that does not follow an identity request belongs to no conversation.
// Before the 4-way handshake, anyone in radio range can send one,
// and after it, a host on the AP's wired network.
func TestRequestAfterSuccess(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	// In a bubble: a method that took such a request
	// would wait for its TLS side, which has ended, until a timeout.
	synctest.Test(t, func(t *testing.T) {
		srv := newTestServer(t, pki, typePEAP)
		peer := newTestPeer(t, pki.config("peap"))
		for range 2 { // the second time: a reauthentication
			if res, err := srv.converse(peer); err != nil || res != Succeeded {
				t.Fatalf("conversation: %v, %v; want success", res, err)
			}
			forged := forgedRequests(srv.id + 1)
			forged["Record"] = packet{code: codeRequest, id: srv.id + 1, typ: typePEAP, data: []byte{0, 0x17, 3, 3, 0, 4, 0xde, 0xad, 0xbe, 0xef}}.marshal()
			for name, forged := range forged {
				resp, res, err := peer.Handle(forged)
				if fe := (*FatalError)(nil); err == nil || errors.As(err, &fe) || res != Continue || resp != nil {
					t.Errorf("%s: %x, %v, %v; want an error that is not fatal", name, resp, res, err)
				}
			}
			if !bytes.Equal(peer.MSK(), srv.key) {
				t.Errorf("MSK() = %x after forged requests, want the conversation's %x", peer.MSK(), srv.key)
			}
		}
	})
}

// A conversation that stops after the method started
// (a reauthentication that stalls at a RADIUS proxy,
// or one forged by a host on the AP's wired network)
// must not block every later one:
// after idleTimeout without a request, an identity request starts a new one.
func TestStalledConversation(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	synctest.Test(t, func(t *testing.T) {
		srv := newTestServer(t, pki, typePEAP)
		peer := newTestPeer(t, pki.config("peap"))
		identity := func(id byte) []byte {
			return packet{code: codeRequest, id: id, typ: typeIdentity}.marshal()
		}
		if _, _, err := peer.Handle(identity(200)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := peer.Handle(packet{code: codeRequest, id: 201, typ: typePEAP, data: []byte{flagStart}}.marshal()); err != nil {
			t.Fatal(err)
		}

		time.Sleep(idleTimeout - time.Second)
		if _, _, err := peer.Handle(identity(202)); err == nil {
			t.Error("identity request within the idle time: no error")
		}
		time.Sleep(time.Second)
		if res, err := srv.converse(peer); err != nil || res != Succeeded {
			t.Fatalf("conversation after the idle time: %v, %v; want success", res, err)
		}
	})
}

// The EAP-Success is lost on the air.
// The AP's message 1/4, which follows it, counts as the success
// once the method has succeeded on our side, and not before.
func TestLostSuccess(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	srv := newTestServer(t, pki, typePEAP)
	peer := newTestPeer(t, pki.config("peap"))
	if peer.LowerLayerSuccess() {
		t.Fatal("LowerLayerSuccess() = true before any conversation")
	}
	req := srv.request(typeIdentity, nil)
	for req[0] == codeRequest {
		resp, _, err := peer.Handle(req)
		if err != nil {
			t.Fatal(err)
		}
		if req, err = srv.next(resp); err != nil {
			t.Fatalf("server: %v", err)
		}
		if req[0] == codeRequest && peer.LowerLayerSuccess() {
			t.Fatal("LowerLayerSuccess() = true before the server's last request")
		}
	}
	if !peer.LowerLayerSuccess() || !bytes.Equal(peer.MSK(), srv.key) {
		t.Fatalf("LowerLayerSuccess() = false or MSK() = %x, want the server's key %x", peer.MSK(), srv.key)
	}
	// The EAP-Success that comes late is ignored.
	if _, res, err := peer.Handle(req); err == nil || res != Continue {
		t.Errorf("late EAP-Success: %v, %v; want an error, Continue", res, err)
	}
	if peer.LowerLayerSuccess() {
		t.Error("LowerLayerSuccess() = true a second time")
	}
}

// A notification after the conversation ended starts none:
// an EAP-Success or EAP-Failure after it is still no end of a conversation.
func TestNotificationAfterSuccess(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	for _, code := range []byte{codeSuccess, codeFailure} {
		srv := newTestServer(t, pki, typePEAP)
		peer := newTestPeer(t, pki.config("peap"))
		if res, err := srv.converse(peer); err != nil || res != Succeeded {
			t.Fatalf("conversation: %v, %v; want success", res, err)
		}
		note := packet{code: codeRequest, id: srv.id + 1, typ: typeNotification, data: []byte("hello")}.marshal()
		if _, _, err := peer.Handle(note); err != nil {
			t.Fatalf("notification: %v", err)
		}
		if _, res, err := peer.Handle(packet{code: code, id: srv.id + 1}.marshal()); err == nil || res != Continue {
			t.Errorf("packet with code %d after a notification after the conversation ended: %v, %v; want an error, Continue", code, res, err)
		}
	}
}
