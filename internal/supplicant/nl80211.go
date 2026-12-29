package supplicant

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"

	"github.com/gokrazy/vibe-supplicant/internal/sae"
	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// nl80211 talks to the kernel's WiFi configuration interface
// (generic netlink family "nl80211") for one network interface.
// It uses two sockets:
//
//   - events receives notifications (scan done, connected, disconnected)
//     and, if the driver can do that, the EAPOL frames from the AP.
//     It sends the commands to connect and to disconnect,
//     which makes it the owner of the connection (NL80211_ATTR_SOCKET_OWNER):
//     the kernel delivers EAPOL frames only to the owner,
//     and disconnects when the owner's socket is closed,
//     e.g. because our process died.
//     A connection without a supplicant would go on with keys that nobody renews.
//   - commands is for everything else.
//     With two sockets, the answers to commands cannot get mixed up with events.
type nl80211 struct {
	family   genetlink.Family
	ifindex  uint32
	events   *genetlink.Conn
	commands *genetlink.Conn
	// mu is held for a request on commands until its answer is read:
	// several goroutines use a Scanner,
	// and one that read another one's answer would fail both.
	mu sync.Mutex

	// Why the kernel does not pass us SA Query responses (nil: it does),
	// the AP's SAE frames where we do SAE for the firmware,
	// and the AP's BTM requests (see btm.go).
	saQueryErr   error
	saeFramesErr error
	btmErr       error
}

func dialNL80211(ifindex int) (*nl80211, error) {
	nl := &nl80211{ifindex: uint32(ifindex)}
	var err error
	if nl.events, err = genetlink.Dial(nil); err != nil {
		return nil, err
	}
	if nl.commands, err = genetlink.Dial(nil); err != nil {
		nl.events.Close()
		return nil, err
	}
	if nl.family, err = nl.commands.GetFamily("nl80211"); err != nil {
		nl.close()
		return nil, err
	}
	// The mlme group carries the events of all interfaces,
	// and what does not fit into the socket's buffer is lost
	// (see forwardEvents): like wpa_supplicant, ask for more than the default.
	// With extended acknowledgements,
	// the kernel says what it does not like about a command, not just EINVAL.
	// Both are nice to have.
	nl.events.SetReadBuffer(256 << 10)
	nl.events.SetOption(netlink.ExtendedAcknowledge, true)
	nl.commands.SetOption(netlink.ExtendedAcknowledge, true)
	return nl, nil
}

// listen makes the events socket receive the events of connections.
// Until then, it is silent:
// the kernel's acknowledgement is all it receives after a command,
// which registering for frames relies on.
func (nl *nl80211) listen(w *wiphyInfo) error {
	nl.saQueryErr = nl.registerFrames(frameControlAction, []byte{categorySAQuery, saQueryActionResponse})
	// Without it, mac80211 returns the AP's BTM requests as unknown.
	nl.btmErr = nl.registerFrames(frameControlAction, []byte{categoryWNM, wnmActionBTMRequest})
	// Only where needed: a mac80211 driver lets us register
	// for authentication frames too, and then passes them to us,
	// not to its own authentication (ieee80211_rx_h_userspace_mgmt).
	if w.canSAEForFirmware() {
		nl.saeFramesErr = nl.registerFrames(frameControlAuth, binary.LittleEndian.AppendUint16(nil, authAlgSAE))
	}
	return nl.joinGroup("mlme") // connected, disconnected
}

func (nl *nl80211) group(name string) (uint32, error) {
	for _, g := range nl.family.Groups {
		if g.Name == name {
			return g.ID, nil
		}
	}
	return 0, fmt.Errorf("nl80211 multicast group %q not found", name)
}

func (nl *nl80211) joinGroup(name string) error {
	id, err := nl.group(name)
	if err != nil {
		return err
	}
	return nl.events.JoinGroup(id)
}

func (nl *nl80211) leaveGroup(name string) error {
	id, err := nl.group(name)
	if err != nil {
		return err
	}
	return nl.events.LeaveGroup(id)
}

// close makes forwardEvents return.
func (nl *nl80211) close() {
	nl.events.Close()
	nl.commands.Close()
}

func (nl *nl80211) message(cmd uint8, encode func(ae *netlink.AttributeEncoder)) (genetlink.Message, error) {
	ae := netlink.NewAttributeEncoder()
	ae.Uint32(unix.NL80211_ATTR_IFINDEX, nl.ifindex)
	if encode != nil {
		encode(ae)
	}
	data, err := ae.Encode()
	return genetlink.Message{
		Header: genetlink.Header{Command: cmd, Version: nl.family.Version},
		Data:   data,
	}, err
}

// command executes cmd for our interface
// and waits for the kernel's acknowledgement.
func (nl *nl80211) command(cmd uint8, encode func(ae *netlink.AttributeEncoder)) error {
	msg, err := nl.message(cmd, encode)
	if err != nil {
		return err
	}
	_, err = nl.execute(msg, netlink.Request|netlink.Acknowledge)
	return err
}

// execute sends msg on the commands socket and returns the kernel's answer.
func (nl *nl80211) execute(msg genetlink.Message, flags netlink.HeaderFlags) ([]genetlink.Message, error) {
	nl.mu.Lock()
	defer nl.mu.Unlock()
	return nl.commands.Execute(msg, nl.family.ID, flags)
}

// ownerCommand sends cmd from the events socket,
// which owns the connection (see nl80211).
// It does not ask for an acknowledgement,
// which we would have to pick out of the events.
// The kernel then answers only if the command fails,
// and forwardEvents reports that answer as an error: the session ends.
func (nl *nl80211) ownerCommand(cmd uint8, encode func(ae *netlink.AttributeEncoder)) error {
	msg, err := nl.message(cmd, encode)
	if err != nil {
		return err
	}
	_, err = nl.events.Send(msg, nl.family.ID, netlink.Request)
	return err
}

// dump executes cmd for our interface and returns all the kernel's answers.
func (nl *nl80211) dump(cmd uint8, encode func(ae *netlink.AttributeEncoder)) ([]genetlink.Message, error) {
	msg, err := nl.message(cmd, encode)
	if err != nil {
		return nil, err
	}
	return completeDump(func() ([]genetlink.Message, []netlink.Message, error) {
		nl.mu.Lock()
		defer nl.mu.Unlock()
		req, err := nl.commands.Send(msg, nl.family.ID, netlink.Request|netlink.Dump)
		if err != nil {
			return nil, nil, err
		}
		msgs, replies, err := nl.commands.Receive()
		if err != nil {
			return nil, nil, err
		}
		return msgs, replies, netlink.Validate(req, replies)
	})
}

const maxDumpTries = 3

// completeDump asks for a dump again
// when the kernel says that what it dumped changed meanwhile
// (NLM_F_DUMP_INTR: the result can miss or repeat entries),
// like wpa_supplicant.
// Scan results change whenever a beacon arrives:
// a dump without the AP we are looking for is a failed attempt.
func completeDump(dump func() ([]genetlink.Message, []netlink.Message, error)) ([]genetlink.Message, error) {
	for try := 1; ; try++ {
		msgs, replies, err := dump()
		if err != nil {
			return nil, err
		}
		interrupted := slices.ContainsFunc(replies, func(m netlink.Message) bool {
			return m.Header.Flags&netlink.DumpInterrupted != 0
		})
		if !interrupted || try == maxDumpTries {
			return msgs, nil // an inconsistent result beats none
		}
	}
}

// wiphyInfo is what we need to know about a WiFi device.
type wiphyInfo struct {
	features extFeatures // NL80211_EXT_FEATURE_*
	flags    uint32      // NL80211_FEATURE_*
	ciphers  []uint32    // the cipher suites the driver supports
	commands []uint32    // NL80211_CMD_* the driver implements
	// maxScanSSIDs is the most SSIDs one scan can probe for (see scanBatches).
	maxScanSSIDs int
	// extCapa is the body of the Extended Capabilities element
	// that the kernel would send for the driver (see extCapaElement).
	extCapa []byte
	mlo     bool // the driver can do MLO (see mlo.go)
}

// canSAE reports whether we can authenticate with SAE:
// frame by frame with NL80211_CMD_AUTHENTICATE, then associate.
func (w *wiphyInfo) canSAE() bool { return w.flags&unix.NL80211_FEATURE_SAE != 0 && w.softMAC() }

// canSAEForFirmware reports whether a FullMAC driver lets us do SAE
// for its firmware (external authentication):
// the driver asks for it with an NL80211_CMD_EXTERNAL_AUTH event
// when we connect, we exchange the SAE frames through the driver
// (NL80211_CMD_FRAME), report the result with NL80211_CMD_EXTERNAL_AUTH,
// and the firmware associates.
// nl80211 does not list that command among the supported ones:
// a FullMAC driver says it with NL80211_FEATURE_SAE,
// which is how wpa_supplicant reads it.
// brcmfmac sets it with the firmware feature "extsae"
// (the Pi Zero 2 W's 43430b0, firmware 9.88.4.77).
func (w *wiphyInfo) canSAEForFirmware() bool {
	return !w.softMAC() && w.flags&unix.NL80211_FEATURE_SAE != 0 && w.canMFP()
}

// canSAEOffload reports whether the firmware of a FullMAC driver does SAE,
// and the 4-way handshake after it, given the password
// with NL80211_CMD_CONNECT (NL80211_ATTR_SAE_PASSWORD).
// brcmfmac offers it if the firmware has the feature "sae"
// (the Pi 4B's BCM43455, firmware 7.45.234).
func (w *wiphyInfo) canSAEOffload() bool {
	return !w.softMAC() && w.features.has(unix.NL80211_EXT_FEATURE_SAE_OFFLOAD) && w.canMFP()
}

// softMAC reports whether the kernel (mac80211) authenticates and associates
// for this driver, rather than the WiFi chip's firmware.
// Like iwd, we go by the commands the driver implements.
func (w *wiphyInfo) softMAC() bool {
	return slices.Contains(w.commands, unix.NL80211_CMD_AUTHENTICATE) &&
		slices.Contains(w.commands, unix.NL80211_CMD_ASSOCIATE)
}

// canRandomizeScanAddr reports whether the driver can scan
// from a random address (see triggerScan).
// rtw88, iwlwifi and mac80211_hwsim can; brcmfmac cannot.
func (w *wiphyInfo) canRandomizeScanAddr() bool {
	return w.flags&unix.NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR != 0
}

// checksBeacons reports whether the kernel checks the AP's beacons
// with a BIGTK that we install (see handshake.beaconProt).
// Either feature lets a station install one (cfg80211_valid_key_idx),
// and wpa_supplicant reads them the same way.
// iwlwifi (unless the kernel runs in FIPS mode),
// ath12k and mac80211_hwsim can; rtw88 and brcmfmac cannot.
func (w *wiphyInfo) checksBeacons() bool {
	return w.features.has(unix.NL80211_EXT_FEATURE_BEACON_PROTECTION_CLIENT) ||
		w.features.has(unix.NL80211_EXT_FEATURE_BEACON_PROTECTION)
}

// canMFP reports whether the driver can do management frame protection.
func (w *wiphyInfo) canMFP() bool { return slices.Contains(w.ciphers, cipherBIPCMAC) }

type extFeatures []byte

func (f extFeatures) has(feature int) bool {
	return feature/8 < len(f) && f[feature/8]&(1<<(feature%8)) != 0
}

// wiphy asks what the WiFi device of our interface can do.
func (nl *nl80211) wiphy() (*wiphyInfo, error) {
	msgs, err := nl.dump(unix.NL80211_CMD_GET_WIPHY, func(ae *netlink.AttributeEncoder) {
		// The extended features are only in split dumps,
		// which spread the attributes over several messages.
		ae.Flag(unix.NL80211_ATTR_SPLIT_WIPHY_DUMP, true)
	})
	if err != nil {
		return nil, err
	}
	var w wiphyInfo
	for _, m := range msgs {
		a, err := parseAttrs(m.Data)
		if err != nil {
			return nil, err
		}
		if err := w.add(a); err != nil {
			return nil, err
		}
	}
	return &w, nil
}

// add adds the attributes of one message of a split wiphy dump.
func (w *wiphyInfo) add(a attrs) error {
	if b, ok := a[unix.NL80211_ATTR_EXT_FEATURES]; ok {
		w.features = b
	}
	if flags, ok := a.uint32(unix.NL80211_ATTR_FEATURE_FLAGS); ok {
		w.flags = flags
	}
	if b, ok := a[unix.NL80211_ATTR_EXT_CAPA]; ok {
		w.extCapa = b
	}
	if _, ok := a[unix.NL80211_ATTR_MLO_SUPPORT]; ok {
		w.mlo = true
	}
	if b := a[unix.NL80211_ATTR_MAX_NUM_SCAN_SSIDS]; len(b) == 1 {
		w.maxScanSSIDs = int(b[0])
	}
	for b := a[unix.NL80211_ATTR_CIPHER_SUITES]; len(b) >= 4; b = b[4:] {
		w.ciphers = append(w.ciphers, binary.NativeEndian.Uint32(b))
	}
	cmds, err := netlink.UnmarshalAttributes(a[unix.NL80211_ATTR_SUPPORTED_COMMANDS])
	if err != nil {
		return err
	}
	for _, c := range cmds {
		if len(c.Data) == 4 {
			w.commands = append(w.commands, binary.NativeEndian.Uint32(c.Data))
		}
	}
	return nil
}

// attrs holds the top-level attributes of a netlink message, by type.
// The values are copies.
type attrs map[uint16][]byte

func parseAttrs(b []byte) (attrs, error) {
	list, err := netlink.UnmarshalAttributes(b)
	if err != nil {
		return nil, err
	}
	m := make(attrs)
	for _, a := range list {
		m[a.Type&^(unix.NLA_F_NESTED|unix.NLA_F_NET_BYTEORDER)] = a.Data
	}
	return m, nil
}

func (a attrs) uint16(typ uint16) (uint16, bool) {
	if v, ok := a[typ]; ok && len(v) == 2 {
		return binary.NativeEndian.Uint16(v), true
	}
	return 0, false
}

func (a attrs) uint32(typ uint16) (uint32, bool) {
	if v, ok := a[typ]; ok && len(v) == 4 {
		return binary.NativeEndian.Uint32(v), true
	}
	return 0, false
}

// event is something that happened on the connection:
// an nl80211 notification (cmd and attrs),
// or an EAPOL frame (frame, from and enc), whichever way it came.
type event struct {
	cmd   uint8
	attrs attrs
	frame []byte
	from  net.HardwareAddr
	enc   frameEncryption
	err   error // no more events will follow
}

// frameEncryption says whether an EAPOL frame reached us encrypted.
type frameEncryption int

const (
	encryptionUnknown frameEncryption = iota // packet socket: the kernel does not tell
	frameUnencrypted
	frameEncrypted
)

// forwardEvents sends the notifications for our interface to ch
// until done is closed or reading fails.
//
// Any error ends the session, also the one for lost events (ENOBUFS):
// we cannot know what we missed, e.g. that the AP disconnected us.
func (nl *nl80211) forwardEvents(ch chan<- event, done <-chan struct{}) {
	send := func(ev event) bool {
		select {
		case ch <- ev:
			return true
		case <-done:
			return false
		}
	}
	for {
		msgs, _, err := nl.events.Receive()
		if errors.Is(err, unix.ENOBUFS) {
			err = fmt.Errorf("lost events from the kernel: %w", err)
		}
		if err != nil {
			send(event{err: err})
			return
		}
		for _, m := range msgs {
			if ev, ok := eventFromMessage(m, nl.ifindex); ok && !send(ev) {
				return
			}
		}
	}
}

// eventFromMessage returns the event for a notification,
// and false if it is not for interface ifindex.
func eventFromMessage(m genetlink.Message, ifindex uint32) (event, bool) {
	a, err := parseAttrs(m.Data)
	if err != nil {
		return event{}, false
	}
	if i, ok := a.uint32(unix.NL80211_ATTR_IFINDEX); !ok || i != ifindex {
		return event{}, false
	}
	ethertype, _ := a.uint16(unix.NL80211_ATTR_CONTROL_PORT_ETHERTYPE)
	if m.Header.Command != unix.NL80211_CMD_CONTROL_PORT_FRAME || ethertype != etherTypeEAPOL {
		return event{cmd: m.Header.Command, attrs: a}, true
	}
	ev := event{
		frame: a[unix.NL80211_ATTR_FRAME],
		from:  a[unix.NL80211_ATTR_MAC],
		enc:   frameEncrypted,
	}
	if _, ok := a[unix.NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT]; ok {
		ev.enc = frameUnencrypted
	}
	return ev, true
}

// joining is what the kernel needs to know to join an AP.
type joining struct {
	*candidate
	own         net.HardwareAddr
	overNL80211 bool   // exchange EAPOL frames via nl80211
	extCapa     []byte // our Extended Capabilities element (nil: the kernel's)
	saePassword []byte // for the firmware, with SAE in firmware (negotiation.offload)
}

// connect asks the kernel (or the WiFi chip's firmware)
// to authenticate ("open system": a formality) and associate with the AP.
// The result is an NL80211_CMD_CONNECT event.
//
// With SAE in firmware (negotiation.offload),
// the firmware authenticates with SAE and does the 4-way handshake.
// brcmfmac reports the association once both are done,
// then NL80211_CMD_PORT_AUTHORIZED (brcmf_bss_connect_done).
// No EAPOL frame reaches us.
//
// With SAE by us for the firmware (negotiation.external),
// we give no password: the driver asks us to do SAE
// (see session.joinWithSAEForFirmware).
// The kernel sends that request only to the socket that owns the connection
// (cfg80211_external_auth_request).
func (nl *nl80211) connect(j *joining) error {
	return nl.ownerCommand(unix.NL80211_CMD_CONNECT, func(ae *netlink.AttributeEncoder) {
		switch {
		case j.n.akm == akmOpen:
			ae.Uint32(unix.NL80211_ATTR_AUTH_TYPE, unix.NL80211_AUTHTYPE_OPEN_SYSTEM)
			ae.Flag(unix.NL80211_ATTR_SOCKET_OWNER, true)
			ae.Bytes(unix.NL80211_ATTR_SSID, j.ssid)
			ae.Bytes(unix.NL80211_ATTR_MAC, j.bssid)
			ae.Uint32(unix.NL80211_ATTR_WIPHY_FREQ, j.freqMHz)
			if j.extCapa != nil {
				ae.Bytes(unix.NL80211_ATTR_IE, j.extCapa)
			}
			return
		case j.n.offload:
			ae.Uint32(unix.NL80211_ATTR_AUTH_TYPE, unix.NL80211_AUTHTYPE_SAE)
			ae.Bytes(unix.NL80211_ATTR_SAE_PASSWORD, j.saePassword)
		case j.n.external:
			ae.Uint32(unix.NL80211_ATTR_AUTH_TYPE, unix.NL80211_AUTHTYPE_SAE)
			ae.Flag(unix.NL80211_ATTR_EXTERNAL_AUTH_SUPPORT, true)
		default:
			ae.Uint32(unix.NL80211_ATTR_AUTH_TYPE, unix.NL80211_AUTHTYPE_OPEN_SYSTEM)
		}
		ae.Flag(unix.NL80211_ATTR_PRIVACY, true)
		j.encodeAssociation(ae)
	})
}

// encodeAssociation adds what describes the association,
// for NL80211_CMD_CONNECT and NL80211_CMD_ASSOCIATE.
// With overNL80211, the EAPOL frames of the connection
// arrive as NL80211_CMD_CONTROL_PORT_FRAME events,
// on the network interface otherwise.
func (j *joining) encodeAssociation(ae *netlink.AttributeEncoder) {
	ae.Flag(unix.NL80211_ATTR_SOCKET_OWNER, true)
	ae.Bytes(unix.NL80211_ATTR_SSID, j.ssid)
	if j.links == nil {
		ae.Bytes(unix.NL80211_ATTR_MAC, j.bssid)
		ae.Uint32(unix.NL80211_ATTR_WIPHY_FREQ, j.freqMHz)
	} else {
		j.encodeMLD(ae)
		ae.Nested(unix.NL80211_ATTR_MLO_LINKS, func(ae *netlink.AttributeEncoder) error {
			for i, b := range j.links {
				ae.Nested(uint16(i+1), func(ae *netlink.AttributeEncoder) error {
					ae.Uint8(unix.NL80211_ATTR_MLO_LINK_ID, b.mld.link)
					ae.Bytes(unix.NL80211_ATTR_MAC, b.bssid)
					ae.Uint32(unix.NL80211_ATTR_WIPHY_FREQ, b.freqMHz)
					return nil
				})
			}
			return nil
		})
	}
	// With SAE in firmware or by us for the firmware,
	// WPA version 3, like wpa_supplicant (nl80211_connect_common):
	// with version 2, brcmfmac sets the firmware of some chips up for WPA2
	// (brcmf_set_wpa_version), which then refuses the SAE AKM.
	version := uint32(unix.NL80211_WPA_VERSION_2)
	if j.n.offload || j.n.external {
		version = unix.NL80211_WPA_VERSION_3
	}
	ae.Uint32(unix.NL80211_ATTR_WPA_VERSIONS, version)
	ae.Uint32(unix.NL80211_ATTR_CIPHER_SUITES_PAIRWISE, j.n.ciphers.pairwise)
	ae.Uint32(unix.NL80211_ATTR_CIPHER_SUITE_GROUP, j.n.ciphers.group)
	ae.Uint32(unix.NL80211_ATTR_AKM_SUITES, j.n.akm.suite)
	ae.Bytes(unix.NL80211_ATTR_IE, slices.Concat(j.n.own, j.extCapa))
	if j.n.mfp {
		ae.Uint32(unix.NL80211_ATTR_USE_MFP, unix.NL80211_MFP_REQUIRED)
	}
	// Until we say otherwise (authorize), let only EAPOL frames pass.
	ae.Flag(unix.NL80211_ATTR_CONTROL_PORT, true)
	ae.Flag(unix.NL80211_ATTR_CONTROL_PORT_OVER_NL80211, j.overNL80211)
}

// encodeMLD names the AP MLD and the link on which we join it.
func (j *joining) encodeMLD(ae *netlink.AttributeEncoder) {
	ae.Bytes(unix.NL80211_ATTR_MLD_ADDR, j.mld.addr)
	ae.Uint8(unix.NL80211_ATTR_MLO_LINK_ID, j.mld.link)
}

// authenticate sends an SAE authentication frame to the AP;
// body is what follows the algorithm number.
// The kernel reports the AP's frames as NL80211_CMD_AUTHENTICATE events,
// also that none came (NL80211_ATTR_TIMED_OUT).
// Meanwhile, mac80211 retransmits our frame.
//
// An authentication has no owner:
// closing our socket does not end it (see session.authenticateSAE).
func (nl *nl80211) authenticate(j *joining, body []byte) error {
	return nl.command(unix.NL80211_CMD_AUTHENTICATE, func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.NL80211_ATTR_SSID, j.ssid)
		ae.Bytes(unix.NL80211_ATTR_MAC, j.bssid)
		ae.Uint32(unix.NL80211_ATTR_WIPHY_FREQ, j.freqMHz)
		if j.links != nil {
			j.encodeMLD(ae)
		}
		ae.Uint32(unix.NL80211_ATTR_AUTH_TYPE, unix.NL80211_AUTHTYPE_SAE)
		ae.Bytes(unix.NL80211_ATTR_AUTH_DATA, body)
	})
}

// associate asks the kernel to associate with the AP we authenticated with.
// The kernel reports the AP's answer as NL80211_CMD_CONNECT,
// no answer as NL80211_CMD_ASSOCIATE with NL80211_ATTR_TIMED_OUT,
// and a deauthentication by the AP as NL80211_CMD_DEAUTHENTICATE.
func (nl *nl80211) associate(j *joining) error {
	return nl.ownerCommand(unix.NL80211_CMD_ASSOCIATE, j.encodeAssociation)
}

// deauthenticate ends an authentication or association in progress,
// which NL80211_CMD_DISCONNECT does not: to the kernel, we are not connected.
// From any socket but the owner's, the kernel refuses it once there is one.
func (nl *nl80211) deauthenticate(ap net.HardwareAddr, reason uint16) error {
	return nl.ownerCommand(unix.NL80211_CMD_DEAUTHENTICATE, func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.NL80211_ATTR_MAC, ap)
		ae.Uint16(unix.NL80211_ATTR_REASON_CODE, reason)
	})
}

// sendEAPOL sends an EAPOL frame to the AP.
// With inClear, unencrypted even if a pairwise key is installed.
//
// Sending only queues the frame,
// but mac80211 picks the key (or none) when it queues:
// a key that we install afterwards does not affect the frame.
func (nl *nl80211) sendEAPOL(ap net.HardwareAddr, frame []byte, inClear bool) error {
	return nl.command(unix.NL80211_CMD_CONTROL_PORT_FRAME, func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.NL80211_ATTR_MAC, ap)
		ae.Uint16(unix.NL80211_ATTR_CONTROL_PORT_ETHERTYPE, etherTypeEAPOL)
		ae.Bytes(unix.NL80211_ATTR_FRAME, frame)
		ae.Flag(unix.NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT, inClear)
		// The AP retransmits its message if our reply got lost:
		// we do not need the transmit status.
		ae.Flag(unix.NL80211_ATTR_DONT_WAIT_FOR_ACK, true)
	})
}

// disconnect deauthenticates from the AP.
// The kernel confirms with an NL80211_CMD_DISCONNECT event.
func (nl *nl80211) disconnect(reason uint16) error {
	return nl.ownerCommand(unix.NL80211_CMD_DISCONNECT, func(ae *netlink.AttributeEncoder) {
		ae.Uint16(unix.NL80211_ATTR_REASON_CODE, reason)
	})
}

// installPairwiseKey hands the kernel the key
// with which it encrypts and decrypts the frames between us and the AP
// (or has the WiFi chip do it).
func (nl *nl80211) installPairwiseKey(ap net.HardwareAddr, cipher uint32, tk []byte) error {
	return nl.command(unix.NL80211_CMD_NEW_KEY, func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.NL80211_ATTR_MAC, ap)
		ae.Nested(unix.NL80211_ATTR_KEY, func(ae *netlink.AttributeEncoder) error {
			ae.Uint32(unix.NL80211_KEY_TYPE, unix.NL80211_KEYTYPE_PAIRWISE)
			ae.Uint32(unix.NL80211_KEY_CIPHER, cipher)
			ae.Uint8(unix.NL80211_KEY_IDX, 0)
			ae.Bytes(unix.NL80211_KEY_DATA, tk)
			return nil
		})
	})
}

// installGroupKey hands the kernel a key
// with which the AP protects broadcast frames:
// data frames (GTK) or management frames (IGTK).
// Stations only receive with them:
// our own broadcast frames go to the AP, under the pairwise key.
func (nl *nl80211) installGroupKey(cipher uint32, g *groupKey) error {
	return nl.command(unix.NL80211_CMD_NEW_KEY, func(ae *netlink.AttributeEncoder) {
		if g.link != nil {
			ae.Uint8(unix.NL80211_ATTR_MLO_LINK_ID, *g.link)
		}
		ae.Nested(unix.NL80211_ATTR_KEY, func(ae *netlink.AttributeEncoder) error {
			ae.Uint32(unix.NL80211_KEY_TYPE, unix.NL80211_KEYTYPE_GROUP)
			ae.Uint32(unix.NL80211_KEY_CIPHER, cipher)
			ae.Uint8(unix.NL80211_KEY_IDX, g.index)
			ae.Bytes(unix.NL80211_KEY_DATA, g.key)
			// Frames with a lower packet number are replays.
			ae.Bytes(unix.NL80211_KEY_SEQ, g.rsc[:])
			return nil
		})
	})
}

// associated reports whether the driver still has us associated with ap
// (see session.checkStation).
func (nl *nl80211) associated(ap net.HardwareAddr) (bool, error) {
	msg, err := nl.message(unix.NL80211_CMD_GET_STATION, func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.NL80211_ATTR_MAC, ap)
	})
	if err != nil {
		return false, err
	}
	var msgs []genetlink.Message
	for try := 1; ; try++ {
		msgs, err = nl.execute(msg, netlink.Request)
		// brcmfmac waits for the firmware's answer interruptibly,
		// and if a signal is pending, returns ERESTARTSYS,
		// which the kernel cannot restart inside a netlink request
		// (brcmf_sdio_dcmd_resp_wait): on the Pi Zero 2 W,
		// the first check of a connection failed like this, twice.
		// Asking again is safe for a query.
		if try == 3 || !errors.Is(err, erestartsys) && !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if errors.Is(err, unix.ENOENT) {
		return false, nil // the driver does not know the AP (any more)
	}
	if err != nil {
		return false, err
	}
	if len(msgs) != 1 {
		return false, fmt.Errorf("NL80211_CMD_GET_STATION: %d replies, want 1", len(msgs))
	}
	return stationAssociated(msgs[0].Data)
}

// erestartsys is internal to the kernel, and escapes it here.
const erestartsys = unix.Errno(512)

// stationAssociated returns the associated flag of a station
// in the reply to NL80211_CMD_GET_STATION,
// or true if the driver does not report it.
func stationAssociated(reply []byte) (bool, error) {
	a, err := parseAttrs(reply)
	if err != nil {
		return false, err
	}
	info, err := parseAttrs(a[unix.NL80211_ATTR_STA_INFO])
	if err != nil {
		return false, err
	}
	// struct nl80211_sta_flag_update { __u32 mask; __u32 set; }
	flags := info[unix.NL80211_STA_INFO_STA_FLAGS]
	const associated = 1 << unix.NL80211_STA_FLAG_ASSOCIATED
	if len(flags) != 8 || binary.NativeEndian.Uint32(flags)&associated == 0 {
		return true, nil
	}
	return binary.NativeEndian.Uint32(flags[4:])&associated != 0, nil
}

// sendSAE sends an SAE message to the AP for the firmware of a FullMAC driver
// (see session.joinWithSAEForFirmware), as a whole authentication frame.
// Like wpa_supplicant (sme_external_auth_send_sae_commit),
// on the AP's channel, and without waiting for the transmit status:
// nobody retransmits but us.
func (nl *nl80211) sendSAE(j *joining, body []byte) error {
	return nl.command(unix.NL80211_CMD_FRAME, func(ae *netlink.AttributeEncoder) {
		ae.Uint32(unix.NL80211_ATTR_WIPHY_FREQ, j.freqMHz)
		ae.Bytes(unix.NL80211_ATTR_FRAME, sae.AuthFrame(j.bssid, j.own, body))
		ae.Flag(unix.NL80211_ATTR_DONT_WAIT_FOR_ACK, true)
	})
}

// externalAuthDone tells a FullMAC driver how SAE for its firmware ended
// (an IEEE 802.11 status code):
// brcmfmac then resumes the association it paused for SAE,
// or gives up (brcmf_cfg80211_external_auth).
func (nl *nl80211) externalAuthDone(j *joining, status uint16) error {
	return nl.command(unix.NL80211_CMD_EXTERNAL_AUTH, func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.NL80211_ATTR_BSSID, j.bssid)
		ae.Bytes(unix.NL80211_ATTR_SSID, j.ssid)
		ae.Uint16(unix.NL80211_ATTR_STATUS_CODE, status)
	})
}

// registerFrames asks the kernel to pass management frames of the type
// frameControl whose body starts with match to the events socket,
// as NL80211_CMD_FRAME events.
// The kernel refuses if the driver cannot send management frames.
func (nl *nl80211) registerFrames(frameControl uint16, match []byte) error {
	msg, err := nl.message(unix.NL80211_CMD_REGISTER_FRAME, func(ae *netlink.AttributeEncoder) {
		ae.Uint16(unix.NL80211_ATTR_FRAME_TYPE, frameControl)
		ae.Bytes(unix.NL80211_ATTR_FRAME_MATCH, match)
	})
	if err != nil {
		return err
	}
	_, err = nl.events.Execute(msg, nl.family.ID, netlink.Request|netlink.Acknowledge)
	return err
}

// sendFrame sends a management frame on the channel of the connection.
// With management frame protection,
// the kernel protects the ones that need it, e.g. an SA Query.
func (nl *nl80211) sendFrame(frame []byte) error {
	return nl.command(unix.NL80211_CMD_FRAME, func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.NL80211_ATTR_FRAME, frame)
		ae.Flag(unix.NL80211_ATTR_DONT_WAIT_FOR_ACK, true)
	})
}

// authorize opens the connection for all frames, not just EAPOL.
func (nl *nl80211) authorize(ap net.HardwareAddr) error {
	// struct nl80211_sta_flag_update { __u32 mask; __u32 set; }
	const authorized = 1 << unix.NL80211_STA_FLAG_AUTHORIZED
	flags := binary.NativeEndian.AppendUint32(nil, authorized)
	flags = binary.NativeEndian.AppendUint32(flags, authorized)
	return nl.command(unix.NL80211_CMD_SET_STATION, func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.NL80211_ATTR_MAC, ap)
		ae.Bytes(unix.NL80211_ATTR_STA_FLAGS2, flags)
	})
}
