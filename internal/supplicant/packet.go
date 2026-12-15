package supplicant

import (
	"bytes"
	"net"

	"github.com/mdlayher/packet"
)

const etherTypeEAPOL = 0x888e

// packetEAPOL exchanges EAPOL frames on the network interface itself:
// to the kernel, they are Ethernet frames of type 0x888e.
// It is for drivers that cannot exchange them via nl80211.
// The kernel then does not say whether a frame was encrypted,
// and we cannot ask it to send one unencrypted.
type packetEAPOL struct {
	conn *packet.Conn
}

func listenEAPOL(ifi *net.Interface) (*packetEAPOL, error) {
	conn, err := packet.Listen(ifi, packet.Datagram, etherTypeEAPOL, nil)
	if err != nil {
		return nil, err
	}
	return &packetEAPOL{conn: conn}, nil
}

// close makes forwardEvents return.
func (p *packetEAPOL) close() { p.conn.Close() }

func (p *packetEAPOL) send(ap net.HardwareAddr, frame []byte) error {
	_, err := p.conn.WriteTo(frame, &packet.Addr{HardwareAddr: ap})
	return err
}

// maxMSDU is the most that IEEE 802.11 carries in one data frame.
const maxMSDU = 2304

// forwardEvents sends received EAPOL frames to ch
// until done is closed or reading fails.
func (p *packetEAPOL) forwardEvents(ch chan<- event, done <-chan struct{}) {
	buf := make([]byte, maxMSDU)
	for {
		n, from, err := p.conn.ReadFrom(buf)
		ev := event{err: err}
		if err == nil {
			ev = event{frame: bytes.Clone(buf[:n]), from: from.(*packet.Addr).HardwareAddr}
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
