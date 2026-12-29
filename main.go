// Program vibe-supplicant joins a WiFi network on gokrazy.
// It takes the place of github.com/gokrazy/wifi,
// reads the same configuration file,
// and does the key handshakes itself,
// where gokrazy/wifi leaves them to the WiFi chip's firmware:
//
//	# echo '{"ssid": "My Network", "psk": "secret passphrase"}' > /perm/wifi.json
//	% gok add github.com/gokrazy/vibe-supplicant
//
// The file is /perm/wifi.json, or /etc/wifi.json if that does not exist.
// Package wifijson describes it:
// several networks, WPA3 only, WPA2/WPA3-Enterprise, and more.
//
// It carries no WiFi firmware files: gokrazy/wifi has them
// (in its _gokrazy/extrafiles.tar, which gok puts into the image).
// An instance keeps github.com/gokrazy/wifi for them,
// with "DontStart": true in its PackageConfig.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"sync"
	"syscall"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/gokrazy/vibe-supplicant/internal/supplicant"
	"github.com/gokrazy/vibe-supplicant/internal/wifijson"
	"github.com/stapelberg/stampit"
	"golang.org/x/sys/unix"
)

// One interface: gokrazy's network setup and DHCP client know only this one.
const wlan = "wlan0"

// Where the supplicant remembers the networks that told it
// to never use WPA2 with them again.
const stateFile = "/perm/wifi-state.json"

// The first one that exists counts:
// /perm is the user's, /etc comes with the gokrazy instance.
var configFiles = []string{"/perm/wifi.json", "/etc/wifi.json"}

// loadConfig returns nil if there is no configuration file.
func loadConfig() (*wifijson.Config, error) {
	for _, name := range configFiles {
		c, err := wifijson.Load(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return c, validate(c, name)
	}
	return nil, nil
}

func supplicantConfig(c *wifijson.Config) supplicant.Config {
	return supplicant.Config{
		Interface: wlan,
		Networks:  c.Supplicant(),
		StateFile: stateFile,
	}
}

// validate fills in the defaults, and refuses now
// what the supplicant would refuse when it starts.
func validate(c *wifijson.Config, name string) error {
	if c.Region == "" {
		// Anywhere: a safe choice, with fewer channels and less power
		// than the rules of most countries allow.
		c.Region = "00"
	}
	if err := supplicantConfig(c).Validate(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// watchConfig reports on changed when a configuration file appears,
// changes or goes away.
func watchConfig(changed chan<- struct{}) error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	// The directories, not the files:
	// editors replace a file, and a watch stays with the old one.
	watching := 0
	for _, name := range configFiles {
		if err := w.Add(filepath.Dir(name)); err != nil {
			log.Printf("not watching %s: %v", name, err)
			continue
		}
		watching++
	}
	if watching == 0 {
		w.Close()
		return errors.New("no configuration file to watch")
	}
	// Here, not on the goroutine, which nothing stops:
	// it would read configFiles while a test puts the real ones back.
	base := filepath.Base(configFiles[0])
	go func() {
		defer w.Close()
		// Report once the file has been left alone for a moment:
		// in the middle of a write, it is half a file.
		var settled <-chan time.Time
		for {
			select {
			case ev := <-w.Events:
				if filepath.Base(ev.Name) == base {
					settled = time.After(200 * time.Millisecond)
				}
			case err := <-w.Errors:
				log.Printf("watching the configuration files: %v", err)
			case <-settled:
				changed <- struct{}{}
			}
		}
	}()
	return nil
}

// awaitChange returns the configuration that is not cfg anymore
// (nil: no configuration file), or cfg when ctx is done.
func awaitChange(ctx context.Context, cfg *wifijson.Config, changed <-chan struct{}) *wifijson.Config {
	for {
		select {
		case <-ctx.Done():
			return cfg
		case <-changed:
		}
		next, err := loadConfig()
		switch {
		case err != nil:
			log.Printf("%v (keeping the previous configuration)", err)
		case reflect.DeepEqual(next, cfg):
		case next == nil:
			log.Printf("the configuration file is gone: disconnecting")
			return nil
		default:
			log.Printf("the configuration changed")
			return next
		}
	}
}

// dhcp runs gokrazy's DHCP client while the connection takes data frames.
type dhcp struct {
	mu   sync.Mutex
	stop context.CancelFunc
}

// authorized starts a new client for each connection, which asks at once:
// the network may be another one, and a lease from before of no use.
func (d *dhcp) authorized(ok bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stop != nil {
		d.stop()
		d.stop = nil
	}
	if !ok {
		return
	}
	ctx, stop := context.WithCancel(context.Background())
	d.stop = stop
	go func() {
		for {
			cmd := exec.CommandContext(ctx, "/gokrazy/dhcp", "-interface="+wlan)
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			// For when we are killed, and cannot stop it.
			cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
			log.Printf("starting %v", cmd.Args)
			err := cmd.Run()
			if ctx.Err() != nil {
				return
			}
			log.Printf("%v: %v; starting it again", cmd.Args, err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}()
}

// join stays connected to a network of cfg until ctx is done.
// It returns earlier only if the supplicant gives up.
func join(ctx context.Context, cfg *wifijson.Config) error {
	if cfg == nil {
		<-ctx.Done()
		return ctx.Err()
	}
	if err := supplicant.SetRegion(cfg.Region); err != nil {
		// Not fatal: the kernel then keeps the rules it has,
		// those for anywhere unless someone set others.
		log.Print(err)
	} else {
		log.Printf("requested the regulatory region %s", cfg.Region)
	}
	var d dhcp
	defer d.authorized(false)
	sc := supplicantConfig(cfg)
	sc.Authorized = d.authorized
	return supplicant.Run(ctx, sc)
}

// loadModules loads the WiFi driver of the Raspberry Pi, brcmfmac.
// Other drivers are built into the kernel, or loaded by another program.
func loadModules() error {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return err
	}
	dir := filepath.Join("/lib/modules", unix.ByteSliceToString(uts.Release[:]), "kernel/drivers/net/wireless/broadcom/brcm80211")
	for _, mod := range []string{
		"brcmutil/brcmutil.ko",
		"brcmfmac/brcmfmac.ko",
		// The parts for the chips of one vendor each.
		"brcmfmac/wcc/brcmfmac-wcc.ko",
		"brcmfmac/cyw/brcmfmac-cyw.ko",
	} {
		f, err := os.Open(filepath.Join(dir, mod))
		if errors.Is(err, os.ErrNotExist) {
			continue // another kernel, or one with the driver built in
		}
		if err != nil {
			return err
		}
		err = unix.FinitModule(int(f.Fd()), "", 0)
		f.Close()
		switch err {
		case nil, unix.EEXIST: // loaded, now or before
		case unix.EBUSY, unix.ENODEV, unix.ENOENT:
			// gokrazy/wifi goes on after these too.
			// If the driver is missing for it, there will be no wlan0.
			log.Printf("loading %s: %v", mod, err)
		default:
			return fmt.Errorf("loading %s: %w", mod, err)
		}
	}
	return nil
}

// The driver creates the interface a moment after it is loaded.
func awaitInterface(ctx context.Context, name string, patience time.Duration) (*net.Interface, error) {
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	for {
		ifi, err := net.InterfaceByName(name)
		if err == nil {
			return ifi, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("no interface %s after %v: %w", name, patience, err)
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// flagConfig is the configuration of the flags -ssid, -psk and -region.
func flagConfig(fs *flag.FlagSet, ssid, psk, region string) (*wifijson.Config, error) {
	// As with "psk" in the file: an empty passphrase is not an open network
	// (a variable that is not set, say).
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == "psk" })
	if given && psk == "" {
		return nil, errors.New("-psk is empty: leave it out for an open network")
	}
	cfg := &wifijson.Config{Network: wifijson.Network{SSID: ssid, PSK: psk}, Region: region}
	return cfg, validate(cfg, "flags")
}

func run() error {
	ssid := flag.String("ssid", "", "join this network, instead of the one in /perm/wifi.json or /etc/wifi.json")
	psk := flag.String("psk", "", "with -ssid: the network's passphrase (none: an open network)")
	region := flag.String("region", "", "with -ssid: the regulatory region (ISO 3166-1 alpha-2)")
	watch := flag.Bool("watch-config", false, "follow changes of /perm/wifi.json and /etc/wifi.json, and wait for one of them if there is none")
	flag.Parse()
	if *ssid == "" && (*psk != "" || *region != "") {
		return errors.New("-psk and -region go with -ssid")
	}
	if *ssid != "" && *watch {
		return errors.New("-watch-config goes without -ssid")
	}

	var cfg *wifijson.Config
	var err error
	if *ssid != "" {
		if *psk != "" {
			log.Printf("-psk: every process can read the passphrase in /proc/%d/cmdline; better put it in %s", os.Getpid(), configFiles[0])
		}
		cfg, err = flagConfig(flag.CommandLine, *ssid, *psk, *region)
	} else {
		cfg, err = loadConfig()
	}
	if err != nil {
		return err
	}
	if cfg == nil && !*watch {
		log.Printf("no configuration file (%s or %s): nothing to do", configFiles[0], configFiles[1])
		// gokrazy does not start a program again that exits with this status.
		os.Exit(125)
	}

	if err := loadModules(); err != nil {
		return err
	}
	// SIGTERM is how gokrazy stops us:
	// the supplicant then tells the AP that we leave.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ifi, err := awaitInterface(ctx, wlan, 10*time.Second)
	if err != nil {
		return err
	}
	log.Printf("%s MAC address is %v", wlan, ifi.HardwareAddr)

	var changed chan struct{}
	if *watch {
		changed = make(chan struct{}, 1)
		if err := watchConfig(changed); err != nil {
			log.Printf("%v: not following changes", err)
		}
		if cfg == nil {
			log.Printf("waiting for %s or %s to appear", configFiles[0], configFiles[1])
		}
	}
	for {
		jctx, leave := context.WithCancel(ctx)
		next := make(chan *wifijson.Config, 1)
		go func() {
			next <- awaitChange(jctx, cfg, changed)
			leave()
		}()
		err := join(jctx, cfg)
		gaveUp := jctx.Err() == nil
		leave()
		cfg = <-next
		switch {
		case ctx.Err() != nil:
			return nil
		case gaveUp:
			// gokrazy starts us again, and we look for the interface afresh.
			return err
		}
	}
}

func main() {
	stampit.HandleVersion() // -version
	// Always, also without a revision: the log then says that it is missing,
	// where stampit.Log would say nothing.
	log.Printf("vibe-supplicant version %s", stampit.Read())
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
