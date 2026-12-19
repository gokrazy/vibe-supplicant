package supplicant

import (
	"context"
	"math"
	"net"
	"sync"
	"time"
)

// ScanResult is one AP as the kernel's scan results have it,
// for programs that show networks to choose from.
type ScanResult struct {
	BSSID   net.HardwareAddr
	SSID    []byte // raw bytes: SSIDs need not be UTF-8
	FreqMHz uint32
	Signal  int // dBm (0: the driver did not report one)
	SeenAgo time.Duration
	// Capability is the Capability Information field.
	Capability uint16
	// IEs are all information elements, as received.
	IEs []byte
	// RSN is what the AP's RSN element offers
	// (nil: it sent none, several, or one that we cannot parse).
	RSN *RSN
}

// RSN is the content of an RSN element: suite selectors like 0x000fac04.
type RSN struct {
	AKMs      []uint32
	Pairwise  []uint32
	Group     uint32
	GroupMgmt uint32 // 0: not named
}

// Privacy reports whether the AP requires encryption.
func (r *ScanResult) Privacy() bool { return r.Capability&capabilityPrivacy != 0 }

// IBSS reports whether the result is an ad hoc network, not an AP.
func (r *ScanResult) IBSS() bool { return r.Capability&capabilityIBSS != 0 }

func scanResultsFrom(bsses []*bss) []ScanResult {
	results := make([]ScanResult, 0, len(bsses))
	for _, b := range bsses {
		r := ScanResult{
			BSSID:      b.bssid,
			SSID:       b.ssid,
			FreqMHz:    b.freqMHz,
			SeenAgo:    b.seenAgo,
			Capability: b.capability,
			IEs:        b.ies,
		}
		if b.signal != math.MinInt32 {
			r.Signal = int(b.signal / 100)
		}
		if len(b.rsnes) == 1 {
			if ri, err := parseRSNE(b.rsnes[0]); err == nil {
				r.RSN = &RSN{AKMs: ri.akms, Pairwise: ri.pairwise, Group: ri.group, GroupMgmt: ri.mgmt}
			}
		}
		results = append(results, r)
	}
	return results
}

// Scanner scans with an interface and reads the kernel's scan results.
// It does not connect: a Run with the same interface can go on meanwhile.
// It scans from a random address if the driver can,
// but from the interface's own while a Run is connected (see triggerScan).
// Its methods can be called from several goroutines at once.
type Scanner struct {
	// config
	nl         *nl80211
	maxSSIDs   int  // see scanBatches
	randomAddr bool // see triggerScan

	// state
	events     chan event
	done       chan struct{}
	forwarding sync.WaitGroup
	mu         sync.Mutex // one scan at a time
}

// NewScanner returns a Scanner for the interface ifname.
// Close it after use.
func NewScanner(ifname string) (*Scanner, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, err
	}
	nl, err := dialNL80211(ifi.Index)
	if err != nil {
		return nil, err
	}
	w, err := nl.wiphy()
	if err != nil {
		nl.close()
		return nil, err
	}
	s := &Scanner{
		nl:         nl,
		maxSSIDs:   w.maxScanSSIDs,
		randomAddr: w.canRandomizeScanAddr(),
		events:     make(chan event, 16),
		done:       make(chan struct{}),
	}
	s.forwarding.Go(func() { nl.forwardEvents(s.events, s.done) })
	return s, nil
}

// Close releases the Scanner's netlink sockets and ends its goroutine.
func (s *Scanner) Close() {
	close(s.done)
	s.nl.close()
	s.forwarding.Wait()
}

// Scan scans the channels freqs (none: all),
// probing for ssids (none: for the wildcard, the empty SSID, alone),
// with as many scans as the driver needs for them.
// The results are then in Results:
// those up to maxAge old are from this scan.
func (s *Scanner) Scan(ctx context.Context, ssids [][]byte, freqs []uint32) (maxAge time.Duration, _ error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(ssids) == 0 {
		ssids = [][]byte{{}}
	}
	// The events of an earlier scan, which ended after its Scan returned
	// (with its context), would end this one, with that scan's results.
	for drained := false; !drained; {
		select {
		case ev := <-s.events:
			if ev.err != nil {
				return 0, ev.err
			}
		default:
			drained = true
		}
	}
	return s.nl.scanFor(ctx, scanBatches(ssids, s.maxSSIDs), freqs, s.randomAddr, s.events)
}

// Results returns the kernel's scan results for the interface as they are,
// with those of other programs' scans, and with old ones.
func (s *Scanner) Results() ([]ScanResult, error) {
	bsses, err := s.nl.scanResults()
	if err != nil {
		return nil, err
	}
	return scanResultsFrom(bsses), nil
}
