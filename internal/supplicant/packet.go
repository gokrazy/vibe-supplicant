package supplicant

import (
	"bytes"
	"encoding/binary"
	"net"

	"github.com/mdlayher/packet"
)

const etherTypeEAPOL = 0x888e

// packetEAPOL exchanges EAPOL frames on the network interface itself,
// like wpa_supplicant's l2_packet:
// to the kernel, they are Ethernet frames of type 0x888e.
// It is for drivers that cannot exchange them via nl80211:
// brcmfmac, the driver of all Raspberry Pi models.
//
// The kernel then tells us less.
// Not whether a frame was encrypted,
// and we cannot ask it to send one unencrypted (see handshake.handle).
// And nothing that tells a frame from the AP
// from one that a host on the AP's wired network sent to us
// with the AP's address as its source.
// Without the PTK, such a host gets no further than message 1/4
// and, with EAP, the start of a conversation.
// Neither ends a connection that is authorized by itself:
// an EAP conversation that fails is given up (see session.eapFailed).
// But while such a conversation runs,
// the peer does not answer the AP's own identity request,
// and a forged EAP-Failure ends the AP's conversation:
// whoever keeps that up through a reauthentication
// gets the AP to disconnect us.
//
// The socket works with whole Ethernet frames,
// so that we see where a frame was going:
// we only accept frames addressed to us.
// That also keeps our own frames, which a packet socket receives too,
// out of the handshake.
type packetEAPOL struct {
	conn *packet.Conn
	own  net.HardwareAddr
}

func listenEAPOL(ifi *net.Interface) (*packetEAPOL, error) {
	conn, err := packet.Listen(ifi, packet.Raw, etherTypeEAPOL, nil)
	if err != nil {
		return nil, err
	}
	return &packetEAPOL{conn: conn, own: ifi.HardwareAddr}, nil
}

// close makes forwardEvents return.
func (p *packetEAPOL) close() { p.conn.Close() }

// An Ethernet header: destination, source, type.
const ethernetHeaderLen = 6 + 6 + 2

// send sends an EAPOL frame to the AP.
// Message 4/4 of the first handshake still goes out unencrypted:
// we install the pairwise key only after sending it,
// and brcmfmac waits for queued EAPOL frames before it installs a key.
func (p *packetEAPOL) send(ap net.HardwareAddr, frame []byte) error {
	b := append(bytes.Clone(ap), p.own...)
	b = binary.BigEndian.AppendUint16(b, etherTypeEAPOL)
	_, err := p.conn.WriteTo(append(b, frame...), &packet.Addr{HardwareAddr: ap})
	return err
}

// etherTypeProbe is IEEE 802's Local Experimental Ethertype 1:
// a frame of this type for the AP itself, which no protocol handles,
// the AP drops.
const etherTypeProbe = 0x88b5

// apProbe sends the AP data frames that it drops,
// unless it no longer knows us: then it answers with a deauthentication
// (reason 7, a frame from a station that is not associated).
// See session.sendAPProbe.
//
// It has a socket of its own:
// with SAE in firmware, there is none for EAPOL frames.
// Nobody reads from it. All it receives are copies of our own probes,
// which the kernel drops once the socket's buffer is full.
type apProbe struct {
	conn *packet.Conn
	own  net.HardwareAddr
}

func dialAPProbe(ifi *net.Interface) (*apProbe, error) {
	conn, err := packet.Listen(ifi, packet.Raw, etherTypeProbe, nil)
	if err != nil {
		return nil, err
	}
	return &apProbe{conn: conn, own: ifi.HardwareAddr}, nil
}

func (p *apProbe) close() { p.conn.Close() }

func (p *apProbe) send(ap net.HardwareAddr) error {
	_, err := p.conn.WriteTo(probeFrame(ap, p.own), &packet.Addr{HardwareAddr: ap})
	return err
}

func probeFrame(ap, own net.HardwareAddr) []byte {
	b := append(bytes.Clone(ap), own...)
	b = binary.BigEndian.AppendUint16(b, etherTypeProbe)
	return append(b, "vibe-supplicant: still there?"...)
}

// received returns the source and payload of an Ethernet frame
// if it is addressed to own.
func received(frame []byte, own net.HardwareAddr) (from net.HardwareAddr, payload []byte, ok bool) {
	if len(frame) < ethernetHeaderLen || !bytes.Equal(frame[:6], own) {
		return nil, nil, false
	}
	return net.HardwareAddr(frame[6:12]), frame[ethernetHeaderLen:], true
}

// maxMSDU is the most that IEEE 802.11 carries in one data frame.
const maxMSDU = 2304

// forwardEvents sends received EAPOL frames to ch
// until done is closed or reading fails.
func (p *packetEAPOL) forwardEvents(ch chan<- event, done <-chan struct{}) {
	buf := make([]byte, ethernetHeaderLen+maxMSDU)
	for {
		n, _, err := p.conn.ReadFrom(buf)
		ev := event{err: err}
		if err == nil {
			from, payload, ok := received(buf[:n], p.own)
			if !ok {
				continue
			}
			ev = event{frame: bytes.Clone(payload), from: bytes.Clone(from)}
		}
		select {
		case ch <- ev:
		case <-done:
			return
		}
		if err != nil {
			return
		}
	}
}
