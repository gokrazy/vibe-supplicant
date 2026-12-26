// Package wpasdbus offers the supplicant on D-Bus
// under wpa_supplicant's name and API (fi.w1.wpa_supplicant1),
// so that NetworkManager uses it in place of wpa_supplicant:
// with its usual configuration (wifi.backend=wpa_supplicant),
// its UI, its profiles and its secret agents.
//
// It implements what NetworkManager uses to join networks
// (see NetworkManager's src/core/supplicant/):
// interfaces, scans and their results,
// adding, selecting and removing networks, and the state.
// Not WPS, P2P, mesh, AP mode or the rest of wpa_supplicant's API.
//
// NetworkManager keeps the profiles and the secrets,
// and hands over each network as wpa_supplicant configuration options.
// The supplicant keeps nothing but its state file.
package wpasdbus

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/prop"
)

const (
	busName = "fi.w1.wpa_supplicant1"

	rootPath = dbus.ObjectPath("/fi/w1/wpa_supplicant1")

	rootIface  = "fi.w1.wpa_supplicant1"
	ifaceIface = "fi.w1.wpa_supplicant1.Interface"
	bssIface   = "fi.w1.wpa_supplicant1.BSS"
	netIface   = "fi.w1.wpa_supplicant1.Network"
	propsIface = "org.freedesktop.DBus.Properties"

	errUnknownIface = "fi.w1.wpa_supplicant1.InterfaceUnknown"
	errExists       = "fi.w1.wpa_supplicant1.InterfaceExists"
	errInvalidArgs  = "fi.w1.wpa_supplicant1.InvalidArgs"
	errUnknownNet   = "fi.w1.wpa_supplicant1.NetworkUnknown"
	errNotConnected = "fi.w1.wpa_supplicant1.NotConnected"
	errBlobExists   = "fi.w1.wpa_supplicant1.BlobExists"
	errBlobUnknown  = "fi.w1.wpa_supplicant1.BlobUnknown"
	errUnknown      = "fi.w1.wpa_supplicant1.UnknownError"
)

// Config is the configuration of Serve.
type Config struct {
	// StateDir holds the supplicant's state file of each interface
	// (<interface>-state.json),
	// and the certificates that NetworkManager hands over.
	StateDir string
	// RoamThreshold, if not zero, replaces the supplicant's
	// (see supplicant.Config.RoamThreshold).
	RoamThreshold int
	// NoBeaconProtection is passed on to the supplicant.
	NoBeaconProtection bool
	// Queue: if wpa_supplicant has the bus name,
	// wait until it gives it up (when it stops) instead of failing.
	// NetworkManager then changes over to us without a gap
	// in which D-Bus activation would start wpa_supplicant again.
	Queue bool
	// Logf is where the log goes (nil: log.Printf).
	Logf func(format string, v ...any)
}

type server struct {
	// config
	cfg  Config
	conn *dbus.Conn

	// state
	mu     sync.Mutex
	ifaces map[string]*iface // by interface name
	nextID int
	props  *prop.Properties

	// exportMu is held for every export and unexport:
	// godbus reads its table of objects without its lock when it exports,
	// and writes it when the first interface of an object comes
	// or the last one goes.
	// Nothing else is taken with it held.
	exportMu sync.Mutex
}

// Serve takes wpa_supplicant's bus name on conn
// and serves until ctx is done, or until it loses the name.
func Serve(ctx context.Context, conn *dbus.Conn, cfg Config) error {
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	s := &server{cfg: cfg, conn: conn, ifaces: make(map[string]*iface)}
	rw := func(v any) *prop.Prop { return &prop.Prop{Value: v, Writable: true, Emit: prop.EmitTrue} }
	var err error
	s.props, err = s.exportProps(rootPath, prop.Map{rootIface: {
		// With "pmf", NetworkManager sets the interface's Pmf property.
		// It does without what is missing here:
		// "ap", "p2p", "mesh", "fils", "ft", "sha384", "owe".
		"Capabilities":   {Value: []string{"pmf"}},
		"EapMethods":     {Value: []string{"TLS", "PEAP", "TTLS", "MSCHAPV2"}},
		"Interfaces":     {Value: []dbus.ObjectPath{}, Emit: prop.EmitTrue},
		"DebugLevel":     rw("info"),
		"DebugTimestamp": rw(false),
		"DebugShowKeys":  rw(false),
		"Version":        {Value: "2.12-vibe"},
		"WFDIEs":         {Value: []byte{}, Writable: true},
	}})
	if err != nil {
		return err
	}
	// The methods last: they use the properties.
	err = s.exportMethods(map[string]any{
		"CreateInterface": s.createInterface,
		"GetInterface":    s.getInterface,
		"RemoveInterface": s.removeInterface,
	}, rootPath, rootIface)
	if err != nil {
		return err
	}
	// The bus sends us the signals about our name without a match rule.
	sigs := make(chan *dbus.Signal, 16)
	conn.Signal(sigs)
	defer conn.RemoveSignal(sigs)
	about := func(sig *dbus.Signal, name string) bool {
		return sig.Name == "org.freedesktop.DBus."+name && len(sig.Body) == 1 && sig.Body[0] == busName
	}
	// godbus closes sigs when the connection ends.
	errGone := errors.New("the connection to D-Bus is gone")
	flags := dbus.NameFlagDoNotQueue
	if cfg.Queue {
		flags = 0
	}
	reply, err := conn.RequestName(busName, flags)
	if err != nil {
		return err
	}
	switch reply {
	case dbus.RequestNameReplyPrimaryOwner:
	case dbus.RequestNameReplyInQueue:
		cfg.Logf("waiting for the D-Bus name %s, which wpa_supplicant has: stop wpa_supplicant to get it", busName)
		for acquired := false; !acquired; {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case sig, ok := <-sigs:
				if !ok {
					return errGone
				}
				acquired = about(sig, "NameAcquired")
			}
		}
	default:
		return fmt.Errorf("D-Bus name %s is taken (is wpa_supplicant running?)", busName)
	}
	// The blob files of a run that ended without closing its interfaces:
	// they can be private keys. Only now: until we have the name,
	// they can be those of the one who has it.
	if err := os.RemoveAll(filepath.Join(cfg.StateDir, "blobs")); err != nil {
		return err
	}
	cfg.Logf("serving %s on D-Bus", busName)
	defer s.close()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case sig, ok := <-sigs:
			if !ok {
				return errGone
			}
			if about(sig, "NameLost") {
				return fmt.Errorf("lost the D-Bus name %s", busName)
			}
		}
	}
}

func (s *server) close() {
	s.mu.Lock()
	ifaces := slices.Collect(maps.Values(s.ifaces))
	s.mu.Unlock()
	for _, i := range ifaces {
		i.closeOnce()
	}
}

// export is conn.Export (v nil: unexport), one at a time.
func (s *server) export(v any, path dbus.ObjectPath, iface string) error {
	s.exportMu.Lock()
	defer s.exportMu.Unlock()
	return s.conn.Export(v, path, iface)
}

func (s *server) exportMethods(methods map[string]any, path dbus.ObjectPath, iface string) error {
	s.exportMu.Lock()
	defer s.exportMu.Unlock()
	return s.conn.ExportMethodTable(methods, path, iface)
}

func (s *server) exportProps(path dbus.ObjectPath, props prop.Map) (*prop.Properties, error) {
	s.exportMu.Lock()
	defer s.exportMu.Unlock()
	return prop.Export(s.conn, path, props)
}

func dbusErr(name, format string, v ...any) *dbus.Error {
	return dbus.NewError(name, []any{fmt.Sprintf(format, v...)})
}

func (s *server) createInterface(args map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	name, _ := args["Ifname"].Value().(string)
	if name == "" {
		return "", dbusErr(errInvalidArgs, "no Ifname")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.ifaces[name]; ok {
		return "", dbusErr(errExists, "wpa_supplicant already controls this interface.")
	}
	path := dbus.ObjectPath(fmt.Sprintf("%s/Interfaces/%d", rootPath, s.nextID))
	s.nextID++
	i, err := newIface(s, name, path)
	if err != nil {
		s.cfg.Logf("interface %s: %v", name, err)
		return "", dbusErr(errUnknown, "%v", err)
	}
	s.ifaces[name] = i
	s.updateInterfaces()
	s.conn.Emit(rootPath, rootIface+".InterfaceAdded", path, getAll(i.props, ifaceIface))
	s.cfg.Logf("interface %s: added as %s", name, path)
	return path, nil
}

func (s *server) getInterface(name string) (dbus.ObjectPath, *dbus.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.ifaces[name]
	if !ok {
		return "", dbusErr(errUnknownIface, "wpa_supplicant knows nothing about this interface.")
	}
	return i.path, nil
}

func (s *server) removeInterface(path dbus.ObjectPath) *dbus.Error {
	unknown := dbusErr(errUnknownIface, "wpa_supplicant knows nothing about this interface.")
	s.mu.Lock()
	var found *iface
	for _, i := range s.ifaces {
		if i.path == path {
			found = i
		}
	}
	s.mu.Unlock()
	if found == nil {
		return unknown
	}
	// The name stays taken until the interface is closed:
	// a CreateInterface that comes meanwhile must not start
	// on a device that we have not let go of.
	found.closeOnce()
	s.mu.Lock()
	removed := s.ifaces[found.name] == found
	if removed {
		delete(s.ifaces, found.name)
		s.updateInterfaces()
	}
	s.mu.Unlock()
	if !removed {
		// Another RemoveInterface, which came meanwhile, has said so.
		return unknown
	}
	s.conn.Emit(rootPath, rootIface+".InterfaceRemoved", path)
	s.cfg.Logf("interface %s: removed", found.name)
	return nil
}

// s.mu is held.
func (s *server) updateInterfaces() {
	paths := []dbus.ObjectPath{}
	for _, i := range s.ifaces {
		paths = append(paths, i.path)
	}
	slices.Sort(paths)
	s.set(s.props, rootIface, "Interfaces", paths)
}

// set sets a property, like SetMust, but without its panic
// when the change cannot be announced:
// with the connection to the bus gone, a panic on any of our goroutines
// would end the process before Serve has disconnected the interfaces.
func (s *server) set(p *prop.Properties, iface, name string, v any) {
	defer func() {
		if r := recover(); r != nil && r != dbus.ErrClosed {
			s.cfg.Logf("property %s of %s: %v", name, iface, r)
		}
	}()
	p.SetMust(iface, name, v)
}

func getAll(p *prop.Properties, iface string) map[string]dbus.Variant {
	all, err := p.GetAll(iface)
	if err != nil {
		return map[string]dbus.Variant{}
	}
	return all
}
