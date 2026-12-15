package eap

import (
	"bytes"
	"testing"
)

func TestConversation(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	for _, tt := range []struct {
		name string
		cfg  func(*Config)
		srv  func(*testServer)
		want string // the identity the server gets
	}{
		{
			name: "TLS12",
			want: "alice@uni.example",
		},
		{
			name: "TLS13",
			srv:  func(srv *testServer) { srv.tls13 = true },
			want: "alice@uni.example",
		},
		{
			name: "AnonymousIdentity",
			cfg:  func(c *Config) { c.AnonymousIdentity = "@uni.example" },
			want: "@uni.example",
		},
		{
			name: "AfterNak",
			srv:  func(srv *testServer) { srv.nakFirst = 4 }, // MD5-Challenge
			want: "alice@uni.example",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := pki.config("tls")
			if tt.cfg != nil {
				tt.cfg(&cfg)
			}
			srv := newTestServer(t, pki, typeTLS)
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
			if srv.gotOuter != tt.want {
				t.Errorf("the server got the identity %q, want %q", srv.gotOuter, tt.want)
			}
			peer.Close()
			if msk := peer.MSK(); msk != nil {
				t.Errorf("MSK() = %x after Close", msk)
			}
		})
	}
}

// A retransmitted request gets the same response,
// without going through the method again.
func TestRetransmission(t *testing.T) {
	pki := newTestPKI(t, "radius.uni.example")
	srv := newTestServer(t, pki, typeTLS)
	peer := newTestPeer(t, pki.config("tls"))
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
