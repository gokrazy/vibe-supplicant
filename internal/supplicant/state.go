package supplicant

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// state is the content of Config.StateFile:
// what we must not forget when the process restarts.
type state struct {
	// SAEOnly lists the networks that disabled WPA3 transition mode,
	// by SSID in hexadecimal digits (SSIDs need not be text).
	SAEOnly []string `json:"sae_only"`

	// KnownTime is the last time we saw the clock right
	// (see conn.rememberTime), with an EAP network.
	KnownTime time.Time `json:"known_time,omitzero"`
}

// readState reads the state file. No name or no file is an empty state.
func readState(name string) (state, error) {
	var st state
	if name == "" {
		return st, nil
	}
	b, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(b, &st)
}

// writeState replaces the state file in one step,
// and makes sure that it is on disk:
// a power cut must not leave half of it, or none.
func writeState(name string, st state) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := name + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, name); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// rememberTimeEvery is how often at most rememberTime writes the state file:
// SD cards wear out.
const rememberTimeEvery = time.Hour

// rememberTime records in the state file that the clock is right at now,
// with an EAP network.
// A device without a clock of its own starts in 1970.
// internal/eap then checks the RADIUS server's certificate
// as of the latest time it knows the clock has been past:
// that of the build, or this one, which is closer to the real time.
// A certificate that expired between the two no longer passes.
//
// A state file that does not parse is left alone:
// it may hold what we must not forget (state.SAEOnly).
func (c *conn) rememberTime(now time.Time) {
	name := c.cfg.StateFile
	if name == "" || now.Before(c.floor) || now.Sub(c.knownTime) < rememberTimeEvery ||
		!slices.ContainsFunc(c.nets, func(nw *network) bool { return nw.eap != nil }) {
		return
	}
	// Before the write: it throttles, also while writing fails.
	c.knownTime = now
	st, err := readState(name)
	if err != nil {
		c.logf("reading %s: %v (not remembering the time)", name, err)
		return
	}
	st.KnownTime = now.UTC().Truncate(time.Second)
	if err := writeState(name, st); err != nil {
		c.logf("remembering the time in %s: %v", name, err)
	}
}

func (c *conn) rememberSAEOnly(name string) error {
	st, err := readState(name)
	_, syntax := errors.AsType[*json.SyntaxError](err)
	_, typ := errors.AsType[*json.UnmarshalTypeError](err)
	switch {
	case syntax || typ:
		// What it held is lost anyway:
		// start over rather than never remember.
		c.logf("reading %s: %v (replacing it)", name, err)
		st = state{}
	case err != nil:
		// A read error may pass: replacing the file
		// would lose what it holds about other networks.
		return err
	}
	if ssid := hex.EncodeToString(c.ssid); !slices.Contains(st.SAEOnly, ssid) {
		st.SAEOnly = append(st.SAEOnly, ssid)
	}
	return writeState(name, st)
}
