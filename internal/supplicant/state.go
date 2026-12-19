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

	// Known lists the networks that we connected to,
	// the one of the last connection first,
	// with the channels on which we saw their APs then:
	// a first scan of only those channels finds them in a fraction
	// of the time that a scan of all channels takes (see KnownChannels).
	Known []knownNetwork `json:"known,omitempty"`
}

// knownNetwork is a network that we connected to, in state.Known.
type knownNetwork struct {
	SSID string `json:"ssid"` // in hexadecimal digits
	// Freqs are the channels (MHz) on which the scan
	// that found the AP of the last connection saw the network's APs,
	// that AP's first.
	Freqs []uint32 `json:"freqs"`
}

// maxKnownChannels is how many channels state.Known holds at most,
// and so the first scan (see KnownChannels).
// On an Intel BE211, a scan of 2 channels takes 0.12 s,
// one of all channels (2.4, 5 and 6 GHz) 3 to 5 s.
const maxKnownChannels = 8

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

// rememberChannels records in the state file
// that we connected to ap, and on which channels we saw its network's APs.
// The networks of earlier connections stay
// as long as their channels fit into maxKnownChannels.
// It writes the file only when that changes what it holds:
// SD cards wear out.
func (c *conn) rememberChannels(ap *candidate) {
	name := c.cfg.StateFile
	if name == "" {
		return
	}
	st, err := readState(name)
	if err != nil {
		c.logf("reading %s: %v (not remembering the channels)", name, err)
		return
	}
	ssid := hex.EncodeToString(ap.nw.ssid)
	var freqs []uint32
	for _, f := range append([]uint32{ap.freqMHz}, ap.freqs...) {
		if !slices.Contains(freqs, f) && len(freqs) < maxKnownChannels {
			freqs = append(freqs, f)
		}
	}
	known := []knownNetwork{{SSID: ssid, Freqs: freqs}}
	all := slices.Clone(freqs)
	for _, k := range st.Known {
		if k.SSID == ssid {
			continue
		}
		more := slices.DeleteFunc(slices.Clone(k.Freqs), func(f uint32) bool { return slices.Contains(all, f) })
		if len(all)+len(more) > maxKnownChannels {
			break
		}
		all = append(all, more...)
		known = append(known, k)
	}
	if slices.EqualFunc(known, st.Known, func(a, b knownNetwork) bool { return a.SSID == b.SSID && slices.Equal(a.Freqs, b.Freqs) }) {
		return
	}
	st.Known = known
	if err := writeState(name, st); err != nil {
		c.logf("remembering the channels in %s: %v", name, err)
	}
}

// KnownChannels returns, from the state file name,
// the SSIDs of the networks that we connected to, the last one first,
// and the channels on which we saw them (at most maxKnownChannels).
// No name or no file: none.
func KnownChannels(name string) (ssids [][]byte, freqs []uint32, _ error) {
	st, err := readState(name)
	if err != nil {
		return nil, nil, err
	}
	for _, k := range st.Known {
		ssid, err := hex.DecodeString(k.SSID)
		if err != nil {
			continue
		}
		ssids = append(ssids, ssid)
		for _, f := range k.Freqs {
			if !slices.Contains(freqs, f) && len(freqs) < maxKnownChannels {
				freqs = append(freqs, f)
			}
		}
	}
	return ssids, freqs, nil
}
