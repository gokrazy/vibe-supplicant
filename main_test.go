package main

import (
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gokrazy/vibe-supplicant/internal/wifijson"
	"github.com/google/go-cmp/cmp"
)

// testFiles makes configFiles two files in directories of the test,
// the user's and the instance's, and returns them.
func testFiles(t *testing.T) (perm, etc string) {
	dir := t.TempDir()
	perm, etc = filepath.Join(dir, "perm", "wifi.json"), filepath.Join(dir, "etc", "wifi.json")
	for _, name := range []string{perm, etc} {
		if err := os.Mkdir(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old := configFiles
	configFiles = []string{perm, etc}
	t.Cleanup(func() { configFiles = old })
	return perm, etc
}

func write(t *testing.T, name, content string) {
	t.Helper()
	// Like an editor: a new file takes the place of the old one.
	if err := os.WriteFile(name+".new", []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(name+".new", name); err != nil {
		t.Fatal(err)
	}
}

func TestLoadConfig(t *testing.T) {
	perm, etc := testFiles(t)
	if c, err := loadConfig(); c != nil || err != nil {
		t.Fatalf("loadConfig() without a file = %v, %v, want nil, nil", c, err)
	}

	write(t, etc, `{"ssid": "instance", "psk": "correct horse battery"}`)
	want := &wifijson.Config{Network: wifijson.Network{SSID: "instance", PSK: "correct horse battery"}, Region: "00"}
	got, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("loadConfig() mismatch (-want +got):\n%s", diff)
	}

	write(t, perm, `{"ssid": "user", "region": "CH"}`)
	want = &wifijson.Config{Network: wifijson.Network{SSID: "user"}, Region: "CH"}
	if got, err = loadConfig(); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("loadConfig() mismatch (-want +got):\n%s", diff)
	}

	// The user's file counts, also when it is wrong.
	for _, tt := range []struct{ content, wantErr string }{
		{`{"psk": "correct horse battery"}`, "SSID"},
		{`{"ssid": "user", "require-wpa3": true}`, "require-wpa3"},
		{`{"ssid": `, "unexpected"},
	} {
		write(t, perm, tt.content)
		if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), tt.wantErr) || !strings.Contains(err.Error(), perm) {
			t.Errorf("loadConfig() of %s = %v, want an error with %q and the file's name", tt.content, err, tt.wantErr)
		}
	}
}

func TestWatchConfig(t *testing.T) {
	perm, etc := testFiles(t)
	write(t, etc, `{"ssid": "instance"}`)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	changed := make(chan struct{}, 1)
	if err := watchConfig(changed); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// await returns the next configuration that differs from cfg.
	await := func() *wifijson.Config {
		t.Helper()
		next := awaitChange(ctx, cfg, changed)
		if ctx.Err() != nil {
			t.Fatal("the change went unnoticed")
		}
		cfg = next
		return next
	}

	write(t, perm, `{"ssid": "user"}`)
	if got := await(); got == nil || got.SSID != "user" {
		t.Errorf("after the user's file appeared: %+v, want the network user", got)
	}

	// A file that is wrong, another file in the directory,
	// and the same configuration again change nothing.
	write(t, perm, `{"psk": "correct horse battery"}`)
	write(t, filepath.Join(filepath.Dir(perm), "other.json"), `{}`)
	write(t, perm, `{"ssid": "user", "region": "00"}`)
	time.Sleep(500 * time.Millisecond) // longer than the file takes to settle
	write(t, perm, `{"ssid": "user", "region": "CH"}`)
	if got := await(); got == nil || got.Region != "CH" {
		t.Errorf("after the region changed: %+v, want region CH", got)
	}

	if err := os.Remove(perm); err != nil {
		t.Fatal(err)
	}
	if got := await(); got == nil || got.SSID != "instance" {
		t.Errorf("after the user's file went away: %+v, want the network instance", got)
	}
	if err := os.Remove(etc); err != nil {
		t.Fatal(err)
	}
	if got := await(); got != nil {
		t.Errorf("after both files went away: %+v, want nil", got)
	}
}

func TestFlagConfig(t *testing.T) {
	for _, tt := range []struct {
		name     string
		args     []string
		wantOpen bool
		wantErr  string
	}{
		{name: "a passphrase", args: []string{"-ssid=home", "-psk=secret passphrase"}},
		{name: "an open network", args: []string{"-ssid=café"}, wantOpen: true},
		// Not an open network: we would join anyone's AP of that name.
		{name: "an empty passphrase", args: []string{"-ssid=home", "-psk="}, wantErr: "-psk is empty"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fs := flag.NewFlagSet("vibe-supplicant", flag.ContinueOnError)
			ssid := fs.String("ssid", "", "")
			psk := fs.String("psk", "", "")
			if err := fs.Parse(tt.args); err != nil {
				t.Fatal(err)
			}
			cfg, err := flagConfig(fs, *ssid, *psk, "")
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("flagConfig() = %v, want an error containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Supplicant()[0].Open; got != tt.wantOpen {
				t.Errorf("Open = %v, want %v", got, tt.wantOpen)
			}
		})
	}
}
