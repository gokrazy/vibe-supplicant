package supplicant

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"iter"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func ssidElement(ssid string) []byte { return append([]byte{elemSSID, byte(len(ssid))}, ssid...) }

func u32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func TestParseBSS(t *testing.T) {
	bssid := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	marshalOn := func(freqMHz uint32, ies []byte) []byte {
		b, err := netlink.MarshalAttributes([]netlink.Attribute{
			{Type: unix.NL80211_BSS_BSSID, Data: bssid},
			{Type: unix.NL80211_BSS_FREQUENCY, Data: u32(freqMHz)},
			{Type: unix.NL80211_BSS_SIGNAL_MBM, Data: u32(uint32(0x100000000 - 4200))},
			{Type: unix.NL80211_BSS_SEEN_MS_AGO, Data: u32(1500)},
			{Type: unix.NL80211_BSS_INFORMATION_ELEMENTS, Data: ies},
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	marshal := func(ies []byte) []byte { return marshalOn(2437, ies) }
	rates := []byte{1, 2, 0x82, 0x84}

	ies := slices.Concat(ssidElement("vibe"), rates, apRSNE)
	got, err := parseBSS(marshal(ies))
	if err != nil {
		t.Fatal(err)
	}
	want := &bss{
		bssid:   bssid,
		freqMHz: 2437,
		signal:  -4200,
		seenAgo: 1500 * time.Millisecond,
		ies:     ies,
		ssid:    []byte("vibe"),
		rsnes:   [][]byte{apRSNE},
	}
	if diff := cmp.Diff(want, got, cmp.AllowUnexported(bss{}, overrides{})); diff != "" {
		t.Errorf("parseBSS() mismatch (-want +got):\n%s", diff)
	}
	if got, want := got.signalString(), "-42 dBm"; got != want {
		t.Errorf("signalString() = %q, want %q", got, want)
	}

	// A truncated element ends the list.
	got, err = parseBSS(marshal(append(ssidElement("vibe"), apRSNE[:10]...)))
	if err != nil || len(got.rsnes) != 0 {
		t.Errorf("parseBSS(truncated RSN element) = %+v, %v, want no RSN element", got, err)
	}

	// A Wi-Fi 7 AP, and vendor elements that are none of ours.
	wmm := []byte{elemVendor, 7, 0x00, 0x50, 0xf2, 2, 1, 1, 0}
	short := []byte{elemVendor, 3, 0x50, 0x6f, 0x9a}
	ies = slices.Concat(ssidElement("vibe"), apRSNE, wmm, wifi7.rsne, short, wifi7.rsne2, wifi7.rsnxe)
	got, err = parseBSS(marshal(ies))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(wifi7, got.overrides, cmp.AllowUnexported(overrides{})); diff != "" {
		t.Errorf("parseBSS(RSN override elements) mismatch (-want +got):\n%s", diff)
	}
	// Which one would the AP mean?
	if got, err := parseBSS(marshal(append(ies, wifi7.rsne2...))); err == nil {
		t.Errorf("parseBSS(two RSN Override 2 elements) = %+v, want an error", got)
	}

	// Which SSID would we compare?
	if got, err := parseBSS(marshal(append(ssidElement("vibe"), ssidElement("other")...))); err == nil {
		t.Errorf("parseBSS(two SSIDs) = %+v, want an error", got)
	}

	// The AP's own channel, and that of the scan.
	for _, tt := range []struct {
		freqMHz uint32
		channel byte
		wantErr bool
	}{
		{freqMHz: 2437, channel: 6},
		{freqMHz: 5180, channel: 36},
		{freqMHz: 5805, channel: 6, wantErr: true},
	} {
		ies := append(ssidElement("vibe"), elemDSSS, 1, tt.channel)
		if got, err := parseBSS(marshalOn(tt.freqMHz, ies)); (err != nil) != tt.wantErr {
			t.Errorf("parseBSS(%d MHz, channel %d) = %+v, %v, want error: %v", tt.freqMHz, tt.channel, got, err, tt.wantErr)
		}
	}

	if got, err := parseBSS([]byte{4, 0, 1, 0}); err == nil {
		t.Errorf("parseBSS(no BSSID) = %+v, want an error", got)
	}
}

// wifi7 are the RSN override elements of hostapd
// that offers SAE with CCMP in RSN Override,
// SAE-EXT-KEY with GCMP-256 in RSN Override 2,
// and hash to element in RSNX Override
// (next to WPA2-PSK in its RSN element: apRSNE).
var wifi7 = overrides{
	rsne:  mustHex("dd18506f9a29" + "0100000fac040100000fac040100000fac08cc00"),
	rsne2: mustHex("dd18506f9a2a" + "0100000fac040100000fac090100000fac18cc00"),
	rsnxe: mustHex("dd05506f9a2b" + "20"),
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestNegotiateWith(t *testing.T) {
	ap := &bss{rsnes: [][]byte{apRSNE}, overrides: wifi7}
	all := []uint32{cipherGCMP256, cipherBIPCMAC}
	for _, tt := range []struct {
		name    string
		ap      *bss
		can     capabilities
		want    string // the negotiation, as the log has it
		wantOwn string
		wantErr string
	}{
		{
			name:    "RSN Override 2",
			ap:      ap,
			can:     capabilities{ciphers: all, mfpOptional: true, rsnOverriding: true, psk: true, sae: saeByUs},
			want:    "SAE-EXT-KEY with hash to element, GCMP-256 (group: CCMP), management frame protection, from RSN Override 2",
			wantOwn: "301a0100000fac040100000fac090100000fac18c0000000000fac06" + "f40120" + "dd05506f9a2c02",
		},
		{
			name:    "RSN Override, a driver without GCMP-256",
			ap:      ap,
			can:     capabilities{ciphers: withBIP, mfpOptional: true, rsnOverriding: true, psk: true, sae: saeByUs},
			want:    "SAE with hash to element, management frame protection, from RSN Override",
			wantOwn: "301a0100000fac040100000fac040100000fac08c0000000000fac06" + "f40120" + "dd05506f9a2c01",
		},
		{
			// We still say that we know of the overrides, and took none.
			name:    "the RSN element, with the PSK instead of the passphrase",
			ap:      ap,
			can:     capabilities{ciphers: all, mfpOptional: true, rsnOverriding: true, psk: true, noSAE: "needs the passphrase, not the PSK"},
			want:    "PSK",
			wantOwn: "30140100000fac040100000fac040100000fac020000" + "dd05506f9a2c00",
		},
		{
			name:    "the RSN element, the firmware joins",
			ap:      ap,
			can:     capabilities{ciphers: all, psk: true, sae: saeInFirmware},
			want:    "PSK",
			wantOwn: "30140100000fac040100000fac040100000fac020000",
		},
		{
			name:    "an AP without override elements",
			ap:      &bss{rsnes: [][]byte{apRSNE}},
			can:     capabilities{ciphers: all, mfpOptional: true, rsnOverriding: true, psk: true, sae: saeByUs},
			want:    "PSK",
			wantOwn: "30140100000fac040100000fac040100000fac020000",
		},
		{
			// The RSN element's error: the one every station gets.
			name:    "nothing we can use",
			ap:      ap,
			can:     capabilities{ciphers: all, mfpOptional: true, rsnOverriding: true, noSAE: "the driver does not support it", noPSK: "the configuration requires SAE"},
			wantErr: "authentication methods [PSK]: none we can use; PSK: the configuration requires SAE",
		},
		// WEP or WPA1.
		{name: "encryption without an RSN element", ap: &bss{capability: capabilityPrivacy, overrides: wifi7}, can: capabilities{rsnOverriding: true, psk: true}, wantErr: "0 RSN elements"},
		{name: "an open network", ap: &bss{}, can: capabilities{open: true}, want: "open, no encryption"},
		// Somebody's AP with the name of our network: all we send would be readable.
		{name: "an open network, but we have a passphrase", ap: &bss{}, can: capabilities{ciphers: withBIP, psk: true, sae: saeByUs}, wantErr: "an open network, without encryption (configure it as open to join it)"},
		// A configuration without credentials cannot join these.
		{name: "open in the configuration, but the AP encrypts", ap: &bss{rsnes: [][]byte{apRSNE}}, can: capabilities{open: true}, wantErr: "not an open network: it requires encryption"},
		{name: "open in the configuration, but the AP uses WEP", ap: &bss{capability: capabilityPrivacy}, can: capabilities{open: true}, wantErr: "not an open network: it requires encryption"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n, err := negotiateWith(tt.ap, tt.can)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("negotiateWith() = %v, %v, want an error containing %q", n, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := n.String(); got != tt.want {
				t.Errorf("negotiateWith() = %s, want %s", got, tt.want)
			}
			if diff := cmp.Diff(tt.wantOwn, hex.EncodeToString(n.own)); diff != "" {
				t.Errorf("own elements mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestChooseAP(t *testing.T) {
	ap := func(last byte, signal int32) *bss {
		return &bss{
			bssid:  net.HardwareAddr{2, 0, 0, 0, 0, last},
			signal: signal,
			ssid:   []byte("vibe"),
			rsnes:  [][]byte{apRSNE},
		}
	}
	with := func(b *bss, change func(*bss)) *bss {
		change(b)
		return b
	}
	wpa3 := unhex(t, "30140100000fac040100000fac040100000fac08cc00")
	sha256 := marshalRSNE(&rsnInfo{group: cipherCCMP, pairwise: []uint32{cipherCCMP}, akms: []uint32{akmPSKSHA256.suite}})
	for _, tt := range []struct {
		name     string
		bsses    []*bss
		avoid    byte
		sae      saeWay
		pskFirst bool
		want     byte
		wantFreq uint32 // 0: any
		wantErr  string
		wantLog  string
	}{
		{name: "nothing found", wantErr: `no suitable AP found for SSID "vibe"`},
		{name: "the only one", bsses: []*bss{ap(1, -7000)}, want: 1},
		{name: "the strongest", bsses: []*bss{ap(1, -7000), ap(2, -4000), ap(3, -5000)}, want: 2},
		{name: "unknown signal is the weakest", bsses: []*bss{ap(1, math.MinInt32), ap(2, -9000)}, want: 2},
		{name: "not one that failed recently", bsses: []*bss{ap(1, -7000), ap(2, -4000), ap(3, -5000)}, avoid: 2, want: 3},
		{name: "one that failed, if it is the only one", bsses: []*bss{ap(2, -4000)}, avoid: 2, want: 2, wantLog: "failed recently"},
		{name: "other networks", bsses: []*bss{
			ap(1, -7000),
			with(ap(2, -4000), func(b *bss) { b.ssid = []byte("vibe2") }),
			with(ap(3, -4000), func(b *bss) { b.ssid = nil }),
		}, want: 1},
		{name: "where an AP that moved is now", bsses: []*bss{
			with(ap(1, -4000), func(b *bss) { b.freqMHz, b.seenAgo = 2437, 5*time.Second }),
			with(ap(1, -5000), func(b *bss) { b.freqMHz, b.seenAgo = 2462, time.Second }),
		}, want: 1, wantFreq: 2462},
		{name: "results of earlier scans", bsses: []*bss{
			ap(1, -7000),
			with(ap(2, -4000), func(b *bss) { b.seenAgo = time.Minute }),
		}, want: 1},
		{name: "not an open network", bsses: []*bss{
			with(ap(2, -4000), func(b *bss) { b.rsnes = nil }),
		}, wantErr: "no suitable AP", wantLog: "an open network, without encryption (configure it as open to join it)"},
		{name: "not two RSN elements", bsses: []*bss{
			ap(1, -7000),
			with(ap(2, -4000), func(b *bss) { b.rsnes = [][]byte{apRSNE, apRSNE} }),
		}, want: 1, wantLog: "2 RSN elements"},
		{name: "not what we cannot do", bsses: []*bss{
			ap(1, -7000),
			with(ap(2, -4000), func(b *bss) { b.rsnes = [][]byte{wpa3} }),
		}, want: 1, wantLog: "none we can use"},
		{name: "5 GHz with a good signal, not a stronger AP on 2.4 GHz", bsses: []*bss{
			with(ap(1, -3100), func(b *bss) { b.freqMHz = 2412 }),
			with(ap(2, -7200), func(b *bss) { b.freqMHz = 5220 }),
		}, want: 2},
		{name: "6 GHz with a good signal, not a stronger AP on 2.4 GHz", bsses: []*bss{
			with(ap(1, -3100), func(b *bss) { b.freqMHz = 2412 }),
			with(ap(2, -6000), func(b *bss) { b.freqMHz = 5955 }),
		}, want: 2},
		{name: "2.4 GHz, not 5 GHz with a weak signal", bsses: []*bss{
			with(ap(1, -5000), func(b *bss) { b.freqMHz = 2412 }),
			with(ap(2, -7300), func(b *bss) { b.freqMHz = 5220 }),
		}, want: 1},
		{name: "the stronger of two on 5 GHz", bsses: []*bss{
			with(ap(1, -3100), func(b *bss) { b.freqMHz = 2412 }),
			with(ap(2, -6000), func(b *bss) { b.freqMHz = 5180 }),
			with(ap(3, -5000), func(b *bss) { b.freqMHz = 5500 }),
		}, want: 3},
		{name: "5 GHz, not one that failed recently", avoid: 2, bsses: []*bss{
			with(ap(1, -3100), func(b *bss) { b.freqMHz = 2412 }),
			with(ap(2, -4000), func(b *bss) { b.freqMHz = 5220 }),
		}, want: 1},
		{name: "SAE on 2.4 GHz, not 5 GHz without it", sae: saeByUs, bsses: []*bss{
			with(ap(1, -5000), func(b *bss) { b.freqMHz, b.rsnes = 2412, [][]byte{wpa3} }),
			with(ap(2, -4000), func(b *bss) { b.freqMHz = 5220 }),
		}, want: 1},
		{name: "at equal signal, the better method", bsses: []*bss{
			ap(1, -4000),
			with(ap(2, -4000), func(b *bss) { b.rsnes = [][]byte{sha256} }),
			ap(3, -4000),
		}, want: 2},
		{name: "the stronger signal, not the better method", bsses: []*bss{
			ap(1, -4000),
			with(ap(2, -5000), func(b *bss) { b.rsnes = [][]byte{sha256} }),
		}, want: 1},
		{name: "SAE, not a stronger AP without it", sae: saeByUs, bsses: []*bss{
			with(ap(1, -7000), func(b *bss) { b.rsnes = [][]byte{wpa3} }),
			ap(2, -4000),
		}, want: 1},
		{name: "SAE, even after a failure", sae: saeByUs, avoid: 1, bsses: []*bss{
			with(ap(1, -7000), func(b *bss) { b.rsnes = [][]byte{wpa3} }),
			ap(2, -4000),
		}, want: 1},
		{name: "SAE, the strongest", sae: saeByUs, bsses: []*bss{
			with(ap(1, -7000), func(b *bss) { b.rsnes = [][]byte{wpa3} }),
			ap(2, -4000),
			with(ap(3, -5000), func(b *bss) { b.rsnes = [][]byte{wpa3} }),
		}, want: 3},
		// Then, an AP with SAE is one among the others.
		{name: "SAE keeps failing", sae: saeByUs, pskFirst: true, bsses: []*bss{
			with(ap(1, -7000), func(b *bss) { b.rsnes = [][]byte{wpa3} }),
			ap(2, -4000),
		}, want: 2},
		{name: "SAE keeps failing, but its AP is the strongest", sae: saeByUs, pskFirst: true, bsses: []*bss{
			with(ap(1, -4000), func(b *bss) { b.rsnes = [][]byte{wpa3} }),
			ap(2, -7000),
		}, want: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var log strings.Builder
			c := &conn{
				network: &network{ssid: []byte("vibe")},
				logf: func(format string, v ...any) {
					t.Logf(format, v...)
					fmt.Fprintf(&log, format+"\n", v...)
				},
				avoids: map[string]time.Time{string(net.HardwareAddr{2, 0, 0, 0, 0, tt.avoid}): time.Now().Add(time.Minute)},
			}
			got, err := c.chooseAP(c.network, tt.bsses, 10*time.Second, capabilities{ciphers: withBIP, psk: true, sae: tt.sae, pskFirst: tt.pskFirst, noSAE: "the driver does not support it"})
			if !strings.Contains(log.String(), tt.wantLog) {
				t.Errorf("log %q does not contain %q", log.String(), tt.wantLog)
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("chooseAP() = %v, %v, want an error containing %q", got, err, tt.wantErr)
				}
				if causeOf(err) != causeNoAP {
					t.Errorf("cause %d, want causeNoAP", causeOf(err))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := got.bssid[5]; got != tt.want {
				t.Errorf("chooseAP() chose AP %d, want %d", got, tt.want)
			}
			if tt.wantFreq != 0 && got.freqMHz != tt.wantFreq {
				t.Errorf("chooseAP() chose AP %d on %d MHz, want %d MHz", tt.want, got.freqMHz, tt.wantFreq)
			}
		})
	}
}

func TestElements(t *testing.T) {
	var got []element
	for e := range elements([]byte{1, 2, 0xaa, 0xbb, 2, 0, 3, 5, 0xcc}) {
		got = append(got, e)
	}
	want := []element{
		{id: 1, body: []byte{0xaa, 0xbb}, raw: []byte{1, 2, 0xaa, 0xbb}},
		{id: 2, body: []byte{}, raw: []byte{2, 0}},
	}
	if diff := cmp.Diff(want, got, cmp.AllowUnexported(element{})); diff != "" {
		t.Errorf("elements() mismatch (-want +got):\n%s", diff)
	}
}

func TestScanWait(t *testing.T) {
	const (
		started = unix.NL80211_CMD_TRIGGER_SCAN
		results = unix.NL80211_CMD_NEW_SCAN_RESULTS
		aborted = unix.NL80211_CMD_SCAN_ABORTED
	)
	for _, tt := range []struct {
		name   string
		busy   bool
		events []uint8
		want   []bool // whether the scan is over after each event
	}{
		{name: "our scan", events: []uint8{started, results}, want: []bool{false, true}},
		{name: "our scan, aborted", events: []uint8{started, aborted}, want: []bool{false, true}},
		// It ended after we joined the scan group, before our scan started.
		{name: "another program's earlier scan", events: []uint8{results, started, results}, want: []bool{false, false, true}},
		// Ours did not start: there is no announcement to wait for.
		{name: "another program's scan is running", busy: true, events: []uint8{results}, want: []bool{true}},
		{name: "other events", events: []uint8{started, unix.NL80211_CMD_NOTIFY_CQM, results}, want: []bool{false, false, true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newScanWait(time.Now(), tt.busy)
			var got []bool
			for _, cmd := range tt.events {
				got = append(got, w.over(cmd))
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("over() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// What programs that list networks get: the scan results, less raw.
func TestScanResults(t *testing.T) {
	ap := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	ies := slices.Concat(ssidElement("vibe"), apRSNE)
	got := scanResultsFrom([]*bss{
		{bssid: ap, freqMHz: 2437, signal: -4250, seenAgo: time.Second, capability: capabilityPrivacy, ies: ies, ssid: []byte("vibe"), rsnes: [][]byte{apRSNE}},
		// An open network, from a driver that reports no signal.
		{bssid: otherAP, freqMHz: 5180, signal: math.MinInt32, ssid: []byte("café")},
		// Two RSN elements: which one counts?
		{bssid: otherAP, signal: -3000, capability: capabilityPrivacy | capabilityIBSS, rsnes: [][]byte{apRSNE, apRSNE}},
	})
	want := []ScanResult{
		{
			BSSID: ap, SSID: []byte("vibe"), FreqMHz: 2437, Signal: -42, SeenAgo: time.Second, Capability: capabilityPrivacy, IEs: ies,
			RSN: &RSN{AKMs: []uint32{akmPSK.suite}, Pairwise: []uint32{cipherCCMP}, Group: cipherCCMP},
		},
		{BSSID: otherAP, SSID: []byte("café"), FreqMHz: 5180},
		{BSSID: otherAP, Signal: -30, Capability: capabilityPrivacy | capabilityIBSS},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("scanResultsFrom() mismatch (-want +got):\n%s", diff)
	}
	if !got[0].Privacy() || got[1].Privacy() {
		t.Errorf("Privacy() = %v, %v, want true, false", got[0].Privacy(), got[1].Privacy())
	}
	if got[0].IBSS() || !got[2].IBSS() {
		t.Errorf("IBSS() = %v, %v, want false, true", got[0].IBSS(), got[2].IBSS())
	}
}

// exchangeSocket is a netlink socket that answers every request,
// and notes a request that comes before the answer to the last one was read.
type exchangeSocket struct {
	mu          sync.Mutex
	answer      func(req netlink.Message) []netlink.Message
	answers     []netlink.Message // to the last request, until read
	unread      bool
	interleaved bool
}

func (s *exchangeSocket) Close() error                         { return nil }
func (s *exchangeSocket) SendMessages([]netlink.Message) error { return errors.ErrUnsupported }

func (s *exchangeSocket) Send(m netlink.Message) error {
	s.mu.Lock()
	s.interleaved = s.interleaved || s.unread
	s.answers, s.unread = s.answer(m), true
	s.mu.Unlock()
	// Time for the next request to come before this one's answer is read.
	time.Sleep(50 * time.Microsecond)
	return nil
}

func (s *exchangeSocket) Receive() ([]netlink.Message, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unread = false
	return s.answers, nil
}

func (s *exchangeSocket) ReceiveIter() iter.Seq2[netlink.Message, error] {
	return func(yield func(netlink.Message, error) bool) {
		msgs, _ := s.Receive()
		for _, m := range msgs {
			if !yield(m, nil) {
				return
			}
		}
	}
}

// Programs that list networks read the scan results from several goroutines,
// and while a scan starts (internal/wpasdbus does):
// each request must get its own answer.
func TestScannerConcurrent(t *testing.T) {
	result := func(last byte) []byte {
		return encodeAttrs(t, func(ae *netlink.AttributeEncoder) {
			ae.Nested(unix.NL80211_ATTR_BSS, func(ae *netlink.AttributeEncoder) error {
				ae.Bytes(unix.NL80211_BSS_BSSID, []byte{2, 0, 0, 0, 0, last})
				return nil
			})
		})
	}
	sock := &exchangeSocket{answer: func(req netlink.Message) []netlink.Message {
		var greq genetlink.Message
		if err := greq.UnmarshalBinary(req.Data); err != nil || greq.Header.Command != unix.NL80211_CMD_GET_SCAN {
			return nil // a command: nothing to say
		}
		var answers []netlink.Message
		for _, data := range [][]byte{result(1), result(2)} {
			b, err := genetlink.Message{Data: data}.MarshalBinary()
			if err != nil {
				t.Error(err)
			}
			answers = append(answers, netlink.Message{Header: netlink.Header{Sequence: req.Header.Sequence, PID: req.Header.PID}, Data: b})
		}
		return answers
	}}
	s := &Scanner{nl: &nl80211{commands: genetlink.NewConn(netlink.NewConn(sock, 1))}}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for range 5 {
				if got, err := s.Results(); err != nil || len(got) != 2 {
					t.Errorf("Results() = %d results, %v, want 2", len(got), err)
				}
			}
		})
	}
	// What Scan sends on the same socket.
	wg.Go(func() {
		for range 5 {
			if err := s.nl.command(unix.NL80211_CMD_TRIGGER_SCAN, nil); err != nil {
				t.Errorf("starting a scan: %v", err)
			}
		}
	})
	wg.Wait()
	if sock.interleaved {
		t.Error("a request was sent before the answer to the last one was read")
	}
}

// groupSocket is the events socket of a test: it joins and leaves groups,
// and receives nothing (the test hands the Scanner its events).
type groupSocket struct{}

func (groupSocket) Close() error                         { return nil }
func (groupSocket) Send(netlink.Message) error           { return errors.ErrUnsupported }
func (groupSocket) SendMessages([]netlink.Message) error { return errors.ErrUnsupported }
func (groupSocket) Receive() ([]netlink.Message, error)  { return nil, errors.ErrUnsupported }
func (groupSocket) ReceiveIter() iter.Seq2[netlink.Message, error] {
	return func(func(netlink.Message, error) bool) {}
}
func (groupSocket) JoinGroup(uint32) error  { return nil }
func (groupSocket) LeaveGroup(uint32) error { return nil }

// Scan waits for its own scan:
// the events of an earlier one (one whose context ended, say) do not end it.
// When its context ends, it aborts its scan in the kernel,
// which would otherwise keep the next one waiting,
// but not another program's scan that it found running.
func TestScannerScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var cmds []uint8
		busy := false // another program scans: the kernel refuses ours
		sock := &exchangeSocket{answer: func(req netlink.Message) []netlink.Message {
			var greq genetlink.Message
			if err := greq.UnmarshalBinary(req.Data); err != nil {
				return nil
			}
			mu.Lock()
			defer mu.Unlock()
			cmds = append(cmds, greq.Header.Command)
			if !busy || greq.Header.Command != unix.NL80211_CMD_TRIGGER_SCAN {
				return nil
			}
			// An error message: the negated errno, and the request's header.
			data := make([]byte, 4+16)
			errno := -int32(unix.EBUSY)
			binary.NativeEndian.PutUint32(data, uint32(errno))
			return []netlink.Message{{Header: netlink.Header{Type: netlink.Error, Sequence: req.Header.Sequence, PID: req.Header.PID}, Data: data}}
		}}
		s := &Scanner{
			nl: &nl80211{
				family:   genetlink.Family{Groups: []genetlink.MulticastGroup{{Name: "scan", ID: 1}}},
				commands: genetlink.NewConn(netlink.NewConn(sock, 1)),
				events:   genetlink.NewConn(netlink.NewConn(groupSocket{}, 2)),
			},
			maxSSIDs: 4,
			events:   make(chan event, 16),
		}
		lastCmd := func() uint8 {
			mu.Lock()
			defer mu.Unlock()
			if len(cmds) == 0 {
				return 0
			}
			return cmds[len(cmds)-1]
		}
		ended := func() {
			s.events <- event{cmd: unix.NL80211_CMD_TRIGGER_SCAN}
			s.events <- event{cmd: unix.NL80211_CMD_NEW_SCAN_RESULTS}
		}

		ended() // what is left of an earlier scan
		done := make(chan error, 1)
		go func() { _, err := s.Scan(t.Context(), nil, nil); done <- err }()
		time.Sleep(time.Second) // past the socket's pauses, not to the scan's timeout
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("Scan returned (%v) on the events of an earlier scan", err)
		default:
		}
		if got := lastCmd(); got != unix.NL80211_CMD_TRIGGER_SCAN {
			t.Fatalf("last command %d, want NL80211_CMD_TRIGGER_SCAN", got)
		}
		ended()
		if err := <-done; err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		go func() { _, err := s.Scan(ctx, nil, nil); done <- err }()
		time.Sleep(time.Second)
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Scan with its context ended = %v, want context.Canceled", err)
		}
		if got := lastCmd(); got != unix.NL80211_CMD_ABORT_SCAN {
			t.Errorf("last command %d, want NL80211_CMD_ABORT_SCAN", got)
		}

		mu.Lock()
		busy = true
		mu.Unlock()
		ctx, cancel = context.WithCancel(t.Context())
		go func() { _, err := s.Scan(ctx, nil, nil); done <- err }()
		time.Sleep(time.Second)
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Scan of a busy interface with its context ended = %v, want context.Canceled", err)
		}
		if got := lastCmd(); got != unix.NL80211_CMD_TRIGGER_SCAN {
			t.Errorf("last command %d, want NL80211_CMD_TRIGGER_SCAN: the scan that runs is another program's", got)
		}
	})
}

// triggerScan asks for a random address only when told to,
// and when the kernel refuses it because we are connected,
// scans from our own address rather than not at all.
func TestTriggerScanRandomAddr(t *testing.T) {
	for _, tt := range []struct {
		name       string
		randomAddr bool
		connected  bool
		want       []bool // per NL80211_CMD_TRIGGER_SCAN sent: with a random address
	}{
		{"own address", false, false, []bool{false}},
		{"random address", true, false, []bool{true}},
		{"random address, connected", true, true, []bool{true, false}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var got []bool
			// As nl80211_check_scan_flags: no random address while connected.
			sock := &exchangeSocket{answer: func(req netlink.Message) []netlink.Message {
				var greq genetlink.Message
				if err := greq.UnmarshalBinary(req.Data); err != nil || greq.Header.Command != unix.NL80211_CMD_TRIGGER_SCAN {
					return nil
				}
				a, err := parseAttrs(greq.Data)
				if err != nil {
					t.Error(err)
					return nil
				}
				flags, _ := a.uint32(unix.NL80211_ATTR_SCAN_FLAGS)
				random := flags&unix.NL80211_SCAN_FLAG_RANDOM_ADDR != 0
				got = append(got, random)
				if !random || !tt.connected {
					return nil
				}
				// An error message: the negated errno, and the request's header.
				data := make([]byte, 4+16)
				errno := -int32(unix.EOPNOTSUPP)
				binary.NativeEndian.PutUint32(data, uint32(errno))
				return []netlink.Message{{Header: netlink.Header{Type: netlink.Error, Sequence: req.Header.Sequence, PID: req.Header.PID}, Data: data}}
			}}
			nl := &nl80211{
				family:   genetlink.Family{Groups: []genetlink.MulticastGroup{{Name: "scan", ID: 1}}},
				commands: genetlink.NewConn(netlink.NewConn(sock, 1)),
				events:   genetlink.NewConn(netlink.NewConn(groupSocket{}, 2)),
			}
			busy, err := nl.triggerScan([][]byte{{}}, nil, tt.randomAddr)
			if err != nil || busy {
				t.Fatalf("triggerScan() = busy %v, %v, want a scan of ours", busy, err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("scans sent mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func encodeAttrs(t testing.TB, fn func(ae *netlink.AttributeEncoder)) []byte {
	ae := netlink.NewAttributeEncoder()
	fn(ae)
	b, err := ae.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// others tells whether there is another AP to try right away.
func TestChooseAPOthers(t *testing.T) {
	ap := func(last byte, signal int32) *bss {
		return &bss{bssid: net.HardwareAddr{2, 0, 0, 0, 0, last}, signal: signal, ssid: []byte("vibe"), rsnes: [][]byte{apRSNE}}
	}
	for _, tt := range []struct {
		name  string
		bsses []*bss
		avoid byte
		want  bool
	}{
		{name: "the only one", bsses: []*bss{ap(1, -4000)}},
		{name: "two", bsses: []*bss{ap(1, -4000), ap(2, -5000)}, want: true},
		{name: "the other one failed recently", bsses: []*bss{ap(1, -4000), ap(2, -5000)}, avoid: 2},
		{name: "the chosen one failed recently", bsses: []*bss{ap(1, -4000)}, avoid: 1},
		{name: "the same AP, where it was before", bsses: []*bss{ap(1, -4000), {bssid: net.HardwareAddr{2, 0, 0, 0, 0, 1}, signal: -4000, ssid: []byte("vibe"), rsnes: [][]byte{apRSNE}, freqMHz: 2462, seenAgo: time.Second}}},
		{name: "two others, one failed recently", bsses: []*bss{ap(1, -4000), ap(2, -5000), ap(3, -6000)}, avoid: 2, want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &conn{
				logf:   t.Logf,
				avoids: map[string]time.Time{string(net.HardwareAddr{2, 0, 0, 0, 0, tt.avoid}): time.Now().Add(time.Minute)},
			}
			got, err := c.chooseAP(&network{ssid: []byte("vibe")}, tt.bsses, 10*time.Second, capabilities{ciphers: withBIP, psk: true, noSAE: "the driver does not support it"})
			if err != nil {
				t.Fatal(err)
			}
			if got.others != tt.want {
				t.Errorf("chooseAP() chose %v with others %v, want %v", got.bssid, got.others, tt.want)
			}
		})
	}
}
