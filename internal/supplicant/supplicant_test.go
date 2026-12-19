package supplicant

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gokrazy/vibe-supplicant/internal/eap"
	"github.com/google/go-cmp/cmp"
	"golang.org/x/sys/unix"
)

func TestFailedOnOurSide(t *testing.T) {
	lost := local(fmt.Errorf("lost events from the kernel: %w", unix.ENOBUFS))
	for _, tt := range []struct {
		name string
		res  result
		err  error
		want bool
	}{
		{"the kernel refuses", result{cause: causeLocal}, local(unix.EINVAL), true},
		{"after a connection that lasted", result{cause: causeLocal, lasted: true}, local(unix.EINVAL), false},
		{"the AP's doing", result{cause: causeAP}, errors.New("deauthenticated"), false},
		{"lost events", result{cause: causeLocal}, lost, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := failedOnOurSide(tt.res, tt.err); got != tt.want {
				t.Errorf("failedOnOurSide(%+v, %v) = %v, want %v", tt.res, tt.err, got, tt.want)
			}
		})
	}
}

func TestBackoff(t *testing.T) {
	const s = time.Second
	failed := func(c cause) result { return result{cause: c} }
	for _, tt := range []struct {
		name    string
		results []result
		want    []time.Duration
	}{
		{
			name:    "the AP refuses us",
			results: []result{failed(causeAP), failed(causeAP), failed(causeAP), failed(causeAP), failed(causeAP)},
			want:    []time.Duration{5 * s, 10 * s, 20 * s, 30 * s, 30 * s},
		},
		{
			name: "wrong passphrase",
			results: []result{
				failed(causeCredentials), failed(causeCredentials), failed(causeCredentials), failed(causeCredentials),
				failed(causeCredentials), failed(causeCredentials), failed(causeCredentials), failed(causeCredentials),
			},
			want: []time.Duration{5 * s, 10 * s, 20 * s, 40 * s, 80 * s, 160 * s, 300 * s, 300 * s},
		},
		{
			name:    "a connection that lasted starts over",
			results: []result{failed(causeAP), failed(causeAP), {lasted: true}, failed(causeAP)},
			want:    []time.Duration{5 * s, 10 * s, 1 * s, 5 * s},
		},
		{
			name:    "the AP is gone, comes back and is gone again",
			results: []result{failed(causeNoAP), failed(causeNoAP), failed(causeAP), failed(causeNoAP)},
			want:    []time.Duration{5 * s, 10 * s, 5 * s, 5 * s},
		},
		{
			name:    "our side",
			results: []result{failed(causeLocal), failed(causeLocal)},
			want:    []time.Duration{5 * s, 10 * s},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := newBackoff()
			var got []time.Duration
			for _, res := range tt.results {
				got = append(got, b.after(res))
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("delays mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCause(t *testing.T) {
	err := errors.New("boom")
	if got := causeOf(err); got != causeAP {
		t.Errorf("causeOf(unmarked) = %d, want causeAP", got)
	}
	marked := fmt.Errorf("wrapped: %w", local(err))
	if got := causeOf(marked); got != causeLocal {
		t.Errorf("causeOf(local) = %d, want causeLocal", got)
	}
	// The first mark stays.
	if got := causeOf(withCause(causeCredentials, marked)); got != causeLocal {
		t.Errorf("causeOf(marked twice) = %d, want causeLocal", got)
	}
	if local(nil) != nil {
		t.Error("local(nil) is not nil")
	}
	if !errors.Is(marked, err) {
		t.Error("a marked error does not unwrap")
	}
}

func TestNewConn(t *testing.T) {
	psk := strings.Repeat("0123456789abcdef", 4)
	for _, tt := range []struct {
		name         string
		cfg          Config
		psk, sae     bool // what the passphrase is good for
		wantErr, log string
	}{
		{name: "a passphrase", cfg: Config{SSID: "test", Passphrase: "password"}, psk: true, sae: true},
		{name: "none", cfg: Config{SSID: "test"}, wantErr: "no passphrase"},
		// It would match every AP that hides its SSID.
		{name: "no SSID", cfg: Config{Passphrase: "password"}, wantErr: `SSID "": want 1 to 32 bytes`},
		{name: "the longest SSID", cfg: Config{SSID: strings.Repeat("s", 32), Passphrase: "password"}, psk: true, sae: true},
		{name: "an SSID too long", cfg: Config{SSID: strings.Repeat("s", 33), Passphrase: "password"}, wantErr: "want 1 to 32 bytes"},
		{name: "an SSID too long, in bytes", cfg: Config{SSID: strings.Repeat("ä", 17), Passphrase: "password"}, wantErr: "want 1 to 32 bytes"},
		{name: "too short for WPA2", cfg: Config{SSID: "test", Passphrase: "pass"}, sae: true, log: "connecting only with WPA3"},
		{name: "too long for WPA2", cfg: Config{SSID: "test", Passphrase: strings.Repeat("x", 100)}, sae: true, log: "connecting only with WPA3"},
		{name: "too short for WPA2, which we do not want", cfg: Config{SSID: "test", Passphrase: "pass", RequireSAE: true}, sae: true},
		{name: "the PSK", cfg: Config{SSID: "test", Passphrase: psk}, psk: true},
		{name: "a PSK of zeros", cfg: Config{SSID: "test", Passphrase: strings.Repeat("0", 64)}, wantErr: "PSK of all zeros"},
		{name: "the PSK, but we require SAE", cfg: Config{SSID: "test", Passphrase: psk, RequireSAE: true}, wantErr: "needs the passphrase, not the PSK"},
		{name: "an SAE password that looks like the PSK", cfg: Config{Networks: []Network{{SSID: "test", SAEPassword: psk, RequireSAE: true}}}, sae: true},
		{name: "the PSK, and an SAE password", cfg: Config{Networks: []Network{{SSID: "test", Passphrase: psk, SAEPassword: "pass"}}}, psk: true, sae: true},
		{name: "an open network with an SAE password", cfg: Config{Networks: []Network{{SSID: "test", Open: true, SAEPassword: "password"}}}, wantErr: "an open network goes without a passphrase"},
		{name: "EAP and an SAE password", cfg: Config{Networks: []Network{{SSID: "test", SAEPassword: "password", EAP: &eap.Config{Method: "tls"}}}}, wantErr: "EAP (WPA2/WPA3-Enterprise) goes without a passphrase"},
		{name: "EAP and a passphrase", cfg: Config{SSID: "test", Passphrase: "password", EAP: &eap.Config{Method: "tls"}}, wantErr: "EAP (WPA2/WPA3-Enterprise) goes without a passphrase"},
		{name: "EAP with a method we do not know", cfg: Config{SSID: "test", EAP: &eap.Config{Method: "md5"}}, wantErr: `EAP method "md5"`},
		{name: "EAP whose files are not there", cfg: Config{SSID: "test", EAP: &eap.Config{Method: "tls", Identity: "alice", CAFile: "/nonexistent/ca.pem", ServerNames: []string{"radius.example"}, ClientCertFile: "/nonexistent/cert.pem", ClientKeyFile: "/nonexistent/key.pem"}}, wantErr: "/nonexistent/"},
		{name: "an open network", cfg: Config{Networks: []Network{{SSID: "test", Open: true}}}},
		{name: "an open network with a passphrase", cfg: Config{Networks: []Network{{SSID: "test", Open: true, Passphrase: "password"}}}, wantErr: "an open network goes without a passphrase"},
		{name: "an open network with management frame protection", cfg: Config{Networks: []Network{{SSID: "test", Open: true, RequireMFP: true}}}, wantErr: "an open network goes without"},
		{name: "unknown EAPOL transport", cfg: Config{SSID: "test", Passphrase: "password", EAPOLTransport: "pigeon"}, wantErr: `unknown EAPOL transport "pigeon"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var log strings.Builder
			tt.cfg.Logf = func(format string, v ...any) { fmt.Fprintf(&log, format+"\n", v...) }
			c, err := newConn(tt.cfg)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("newConn() = %v, want an error containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := c.pmk != nil; got != tt.psk {
				t.Errorf("usable for PSK: %v, want %v", got, tt.psk)
			}
			if got := c.password != nil; got != tt.sae {
				t.Errorf("usable for SAE: %v, want %v", got, tt.sae)
			}
			if !strings.Contains(log.String(), tt.log) || tt.log == "" && log.Len() > 0 {
				t.Errorf("log %q, want %q", log.String(), tt.log)
			}
		})
	}
}

func TestCapabilities(t *testing.T) {
	psk := strings.Repeat("0123456789abcdef", 4)
	w := &wiphyInfo{ciphers: withBIP}
	for _, tt := range []struct {
		name   string
		cfg    Config
		labor  labor
		change func(*conn)
		want   capabilities
	}{
		{
			name:  "a passphrase",
			cfg:   Config{SSID: "test", Passphrase: "password"},
			labor: labor{sae: saeByUs},
			want:  capabilities{ciphers: withBIP, mfpOptional: true, rsnOverriding: true, psk: true, sae: saeByUs, noPSK: "needs a passphrase of 8 to 63 characters, or the PSK"},
		},
		{
			name:  "the driver cannot do SAE",
			cfg:   Config{SSID: "test", Passphrase: "password"},
			labor: labor{noSAE: "the driver does not support it"},
			want:  capabilities{ciphers: withBIP, mfpOptional: true, rsnOverriding: true, psk: true, noSAE: "the driver does not support it", noPSK: "needs a passphrase of 8 to 63 characters, or the PSK"},
		},
		{
			// The kernel refuses NL80211_ATTR_SAE_PASSWORD over SAE_PASSWORD_MAX_LEN.
			name:  "the firmware does SAE, with a password too long for it",
			cfg:   Config{SSID: "test", Passphrase: strings.Repeat("p", 129)},
			labor: labor{firmwareJoins: true, sae: saeInFirmware},
			want:  capabilities{ciphers: withBIP, noSAE: "the firmware takes a password of up to 128 bytes", noPSK: "needs a passphrase of 8 to 63 characters, or the PSK"},
		},
		{
			name:  "the PSK",
			cfg:   Config{SSID: "test", Passphrase: psk},
			labor: labor{sae: saeByUs},
			want:  capabilities{ciphers: withBIP, mfpOptional: true, rsnOverriding: true, psk: true, noSAE: "needs the passphrase, not the PSK", noPSK: "needs a passphrase of 8 to 63 characters, or the PSK"},
		},
		{
			name:  "a short password",
			cfg:   Config{SSID: "test", Passphrase: "pass"},
			labor: labor{sae: saeByUs},
			want:  capabilities{ciphers: withBIP, mfpOptional: true, rsnOverriding: true, sae: saeByUs, noPSK: "needs a passphrase of 8 to 63 characters, or the PSK"},
		},
		{
			name:  "we require SAE and MFP",
			cfg:   Config{SSID: "test", Passphrase: "password", RequireSAE: true, RequireMFP: true},
			labor: labor{sae: saeByUs},
			want:  capabilities{ciphers: withBIP, mfpOptional: true, rsnOverriding: true, requireMFP: true, sae: saeByUs, noPSK: "the configuration requires SAE"},
		},
		{
			name:   "the network disabled transition mode",
			cfg:    Config{SSID: "test", Passphrase: "password"},
			labor:  labor{sae: saeByUs},
			change: func(c *conn) { c.disableTransition() },
			want:   capabilities{ciphers: withBIP, mfpOptional: true, rsnOverriding: true, sae: saeByUs, noPSK: "the network disabled WPA3 transition mode"},
		},
		{
			name:   "SAE keeps failing",
			cfg:    Config{SSID: "test", Passphrase: "password"},
			labor:  labor{sae: saeByUs},
			change: func(c *conn) { c.saeFailures, c.pskSince = maxSAEFailures, time.Now() },
			want:   capabilities{ciphers: withBIP, mfpOptional: true, rsnOverriding: true, psk: true, sae: saeByUs, pskFirst: true, noPSK: "needs a passphrase of 8 to 63 characters, or the PSK"},
		},
		{
			name:  "the firmware joins",
			cfg:   Config{SSID: "test", Passphrase: "password"},
			labor: labor{firmwareJoins: true, noSAE: "the driver authenticates in its firmware, which neither does SAE nor lets us do it"},
			want:  capabilities{ciphers: withBIP, psk: true, noSAE: "the driver authenticates in its firmware, which neither does SAE nor lets us do it", noPSK: "needs a passphrase of 8 to 63 characters, or the PSK"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.Logf = t.Logf
			c, err := newConn(tt.cfg)
			if err != nil {
				t.Fatal(err)
			}
			if tt.change != nil {
				tt.change(c)
			}
			if diff := cmp.Diff(tt.want, c.capabilities(w, tt.labor), cmp.AllowUnexported(capabilities{})); diff != "" {
				t.Errorf("capabilities() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestSAEFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ap := net.HardwareAddr{2, 0, 0, 0, 0, 1}
		var (
			saeFailed = result{ap: ap, sae: true}
			saeLocal  = result{ap: ap, sae: true, cause: causeLocal}
			saeLasted = result{ap: ap, sae: true, authorized: true, lasted: true}
			saeShort  = result{ap: ap, sae: true, authorized: true} // authorized, but over early
			pskFailed = result{ap: ap}
			pskLasted = result{ap: ap, authorized: true, lasted: true}
		)
		c := &conn{network: &network{pmk: testPMK()}, avoids: make(map[string]time.Time), logf: t.Logf}
		step := func(res result, want bool) {
			t.Helper()
			c.finished(res)
			if got := c.pskFirst(); got != want {
				t.Errorf("after %+v: PSK first: %v, want %v", res, got, want)
			}
		}
		// Failures on our side do not count,
		// and a connection with SAE that lasts starts the count again.
		step(saeFailed, false)
		step(saeFailed, false)
		step(saeLocal, false)
		// Neither does an end after the connection was authorized: SAE worked.
		step(saeShort, false)
		step(saeLasted, false)
		step(saeFailed, false)
		step(saeFailed, false)
		step(saeFailed, true)
		// A connection with PSK changes nothing:
		// the next attempts use PSK right away.
		step(pskLasted, true)
		// After a while, we try SAE again.
		time.Sleep(retrySAEAfter)
		if c.pskFirst() {
			t.Errorf("PSK first after %v, want SAE first again", retrySAEAfter)
		}
		// If PSK fails as well, we are back to SAE.
		step(saeFailed, false)
		step(saeFailed, false)
		step(saeFailed, true)
		step(pskFailed, false)
	})
}

func TestAvoids(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &conn{network: &network{}, avoids: make(map[string]time.Time)}
		ap1, ap2, ap3 := net.HardwareAddr{1}, net.HardwareAddr{2}, net.HardwareAddr{3}
		c.finished(result{ap: ap1, cause: causeAP})
		c.finished(result{ap: ap2, cause: causeLocal}) // not the AP's fault
		c.finished(result{ap: ap3, lasted: true})
		c.finished(result{cause: causeNoAP})
		if _, ok := c.avoids[string(ap1)]; !ok || len(c.avoids) != 1 {
			t.Errorf("avoids = %v, want only AP 1", c.avoids)
		}
		time.Sleep(avoidFailedAP + time.Second)
		c.finished(result{cause: causeNoAP})
		if len(c.avoids) != 0 {
			t.Errorf("avoids = %v after %v, want none", c.avoids, avoidFailedAP)
		}
	})
}

// A configuration that ends up in a log must not take its secrets there.
func TestConfigString(t *testing.T) {
	const secret = "correct horse"
	enterprise := &eap.Config{Method: "peap", Identity: "alice@example.org", Password: secret, CAFile: "/etc/ca.pem", ServerNames: []string{"radius.example.org"}}
	for _, tt := range []struct {
		name string
		cfg  Config
		want string
	}{
		{
			name: "a passphrase",
			cfg:  Config{Interface: "wlan0", SSID: "home", Passphrase: secret, RequireSAE: true},
			want: `{Interface:wlan0 Networks:[{SSID:"home" Hidden:false RequireSAE:true RequireMFP:false}]}`,
		},
		{
			name: "EAP",
			cfg:  Config{Interface: "wlan0", SSID: "eduroam", EAP: enterprise},
			want: `{Interface:wlan0 Networks:[{SSID:"eduroam" Hidden:false RequireMFP:false EAP:{Method:peap Identity:"alice@example.org" AnonymousIdentity:"" Phase2: CAFile:/etc/ca.pem ServerNames:["radius.example.org"] ServerNamesExact:[] ClientCertFile:}}]}`,
		},
		{
			name: "several networks",
			cfg:  Config{Interface: "wlan0", Networks: []Network{{SSID: "home", Passphrase: secret}, {SSID: "café", Open: true, Hidden: true}}},
			want: `{Interface:wlan0 Networks:[{SSID:"home" Hidden:false RequireSAE:false RequireMFP:false} {SSID:"café" Hidden:true Open:true}]}`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, format := range []string{"%v", "%+v", "%s"} {
				got := fmt.Sprintf(format, tt.cfg)
				if got != tt.want {
					t.Errorf("Sprintf(%q) = %s, want %s", format, got, tt.want)
				}
				if got := fmt.Sprintf(format, &tt.cfg); strings.Contains(got, secret) {
					t.Errorf("Sprintf(%q) of a pointer shows the secret: %s", format, got)
				}
			}
			// %#v is for debugging, and shows everything: nothing we use.
		})
	}
}

func TestEnded(t *testing.T) {
	ap := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	lost := errors.New("disconnected by the AP")
	for _, tt := range []struct {
		name           string
		res            result
		wantAuthorized []bool
		want           Status
	}{
		{
			name: "no AP found",
			res:  result{cause: causeNoAP},
			want: Status{State: StateDisconnected, Err: lost},
		},
		{
			name: "a wrong passphrase",
			res:  result{ap: ap, cause: causeCredentials},
			want: Status{State: StateDisconnected, BSSID: ap, Err: lost, Credentials: true},
		},
		{
			name:           "a connection that was authorized",
			res:            result{ap: ap, authorized: true, lasted: true},
			wantAuthorized: []bool{false},
			want:           Status{State: StateDisconnected, BSSID: ap, Err: lost},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var authorized []bool
			var got []Status
			c := &conn{cfg: Config{
				Authorized: func(yes bool) { authorized = append(authorized, yes) },
				Status:     func(st Status) { got = append(got, st) },
			}}
			c.ended(tt.res, lost)
			if diff := cmp.Diff(tt.wantAuthorized, authorized); diff != "" {
				t.Errorf("Authorized mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff([]Status{tt.want}, got, cmp.Comparer(func(a, b error) bool { return a == b })); diff != "" {
				t.Errorf("Status mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// Only an AP that failed us gets us to try another one right away,
// and only if the scan found one.
func TestTryOthers(t *testing.T) {
	ap := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	for _, tt := range []struct {
		name string
		res  result
		want bool
	}{
		{"the AP refused us", result{ap: ap, cause: causeAP, others: true}, true},
		{"the only AP refused us", result{ap: ap, cause: causeAP}, false},
		{"a wrong passphrase", result{ap: ap, cause: causeCredentials, others: true}, false},
		{"our side failed", result{ap: ap, cause: causeLocal, others: true}, false},
		{"no AP", result{cause: causeNoAP, others: true}, false},
		{"a connection that was authorized", result{ap: ap, cause: causeAP, authorized: true, others: true}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.res.tryOthers(); got != tt.want {
				t.Errorf("tryOthers() = %v, want %v", got, tt.want)
			}
		})
	}
}
