package supplicant

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gokrazy/vibe-supplicant/internal/eap"
)

func TestStateFile(t *testing.T) {
	name := filepath.Join(t.TempDir(), "state.json")
	cfg := Config{SSID: "test", Passphrase: "password", StateFile: name, Logf: t.Logf}
	newTestConn := func(cfg Config) *conn {
		t.Helper()
		c, err := newConn(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := newTestConn(cfg)
	if c.saeOnly {
		t.Fatal("SAE only without a state file")
	}
	c.disableTransition()
	c.disableTransition() // again: no second entry
	other := cfg
	other.SSID = "other"
	o := newTestConn(other)
	if o.saeOnly {
		t.Error("SAE only for another network")
	}
	o.disableTransition()
	if !newTestConn(cfg).saeOnly || !newTestConn(other).saeOnly {
		t.Error("not SAE only after both networks disabled transition mode")
	}
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(b), `{"sae_only":["74657374","6f74686572"]}`+"\n"; got != want {
		t.Errorf("state file: %s, want %s", got, want)
	}

	// A file we cannot parse is reported, not fatal, and gets replaced.
	if err := os.WriteFile(name, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	c = newTestConn(cfg)
	if c.saeOnly {
		t.Error("SAE only from an invalid state file")
	}
	c.disableTransition()
	if !newTestConn(cfg).saeOnly {
		t.Error("not SAE only after replacing an invalid state file")
	}

	// Without a place to remember it: until the process exits.
	cfg.StateFile = filepath.Join(t.TempDir(), "missing", "state.json")
	c = newTestConn(cfg)
	c.disableTransition()
	if !c.saeOnly {
		t.Error("not SAE only when the state file cannot be written")
	}
}

// The state file is replaced in one step, never rewritten in place:
// whatever happens meanwhile, it is the old one or the new one.
// It names the networks we use, which is nobody else's business.
func TestWriteState(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "state.json")
	const old = `{"sae_only":["6f6c64"]}` + "\n"
	if err := os.WriteFile(name, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	// Whoever has the old file open goes on reading the old state.
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := writeState(name, state{SAEOnly: []string{"6e6577"}}); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(f); err != nil || string(b) != old {
		t.Errorf("the old file now reads %q (%v), want %q: it was written to", b, err, old)
	}
	if b, err := os.ReadFile(name); err != nil || string(b) != `{"sae_only":["6e6577"]}`+"\n" {
		t.Errorf("state file %q (%v), want the new state", b, err)
	}
	fi, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0600 {
		t.Errorf("mode %o, want 600", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("%d files in the directory, want only the state file", len(entries))
	}
}

// A file we cannot read just now is left alone:
// replacing it would lose what it holds about other networks.
// The AP says so again with the next 4-way handshake.
func TestRememberTime(t *testing.T) {
	name := filepath.Join(t.TempDir(), "state.json")
	// Later than the time of any build of this test.
	floor := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	enterprise := &network{ssid: []byte("test"), eap: &eap.Settings{}}
	c := &conn{cfg: Config{StateFile: name}, network: enterprise, nets: []*network{enterprise}, floor: floor, logf: t.Logf}
	known := func() string {
		t.Helper()
		st, err := readState(name)
		if err != nil {
			t.Fatal(err)
		}
		if st.KnownTime.IsZero() {
			return ""
		}
		return st.KnownTime.Format(time.DateTime)
	}

	// 1970: the clock has not been set.
	c.rememberTime(time.Unix(100, 0))
	if got := known(); got != "" {
		t.Errorf("remembered %s from a clock that is wrong", got)
	}
	c.rememberTime(floor.Add(24 * time.Hour))
	if got, want := known(), "2100-01-02 00:00:00"; got != want {
		t.Errorf("known time %q, want %q", got, want)
	}
	// Not with every connection: the file is on an SD card.
	c.rememberTime(floor.Add(24*time.Hour + 59*time.Minute))
	if got, want := known(), "2100-01-02 00:00:00"; got != want {
		t.Errorf("known time %q within the hour, want %q", got, want)
	}
	c.rememberTime(floor.Add(25 * time.Hour))
	if got, want := known(), "2100-01-02 01:00:00"; got != want {
		t.Errorf("known time %q, want %q", got, want)
	}

	// What else the file holds stays, and the next start begins at the known time.
	c.disableTransition()
	c.rememberTime(floor.Add(48 * time.Hour))
	c2, err := newConn(Config{SSID: "test", Passphrase: "password", StateFile: name, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	if want := floor.Add(48 * time.Hour); !c2.saeOnly || !c2.floor.Equal(want) {
		t.Errorf("after a restart: SAE only %v, floor %v, want true and %v", c2.saeOnly, c2.floor, want)
	}

	// Only EAP checks certificates.
	other := filepath.Join(t.TempDir(), "state.json")
	c = &conn{cfg: Config{StateFile: other}, nets: []*network{{ssid: []byte("test")}}, floor: floor, logf: t.Logf}
	c.rememberTime(floor.Add(24 * time.Hour))
	if _, err := os.Stat(other); err == nil {
		t.Error("a network with a passphrase wrote the state file to remember the time")
	}

	// A file that does not parse may hold what we must not forget.
	if err := os.WriteFile(other, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	c = &conn{cfg: Config{StateFile: other}, nets: []*network{enterprise}, floor: floor, logf: t.Logf}
	c.rememberTime(floor.Add(24 * time.Hour))
	if b, err := os.ReadFile(other); err != nil || string(b) != "{" {
		t.Errorf("state file %q (%v), want it untouched", b, err)
	}
}

func TestStateFileUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads it anyway")
	}
	name := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(name, []byte(`{"sae_only":["6f74686572"]}`), 0); err != nil {
		t.Fatal(err)
	}
	cfg := Config{SSID: "test", Passphrase: "password", StateFile: name, Logf: t.Logf}
	c, err := newConn(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.disableTransition()
	if !c.saeOnly {
		t.Error("not SAE only when the state file cannot be read")
	}
	if err := os.Chmod(name, 0600); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(name); err != nil || string(b) != `{"sae_only":["6f74686572"]}` {
		t.Errorf("state file after a read error: %s (%v), want it untouched", b, err)
	}
	c.disableTransition()
	b, err := os.ReadFile(name)
	if err != nil || !strings.Contains(string(b), "6f74686572") || !strings.Contains(string(b), "74657374") {
		t.Errorf("state file: %s (%v), want both networks", b, err)
	}
	if c, err = newConn(cfg); err != nil || !c.saeOnly {
		t.Errorf("after a restart: not SAE only (%v)", err)
	}
}
