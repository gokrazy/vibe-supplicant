package wpasdbus

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/prop"
	"github.com/gokrazy/vibe-supplicant/internal/supplicant"
	"github.com/google/go-cmp/cmp"
)

// testBus returns a connection to a bus that is only its other end:
// it grants every name, and drops what we emit.
// gone ends the connection, as when the bus goes away.
func testBus(t *testing.T) (conn *dbus.Conn, gone func()) {
	t.Helper()
	ours, theirs := net.Pipe()
	go func() {
		defer theirs.Close()
		r := bufio.NewReader(theirs)
		// The client's lines: a zero byte and AUTH, AUTH ANONYMOUS, BEGIN.
		for _, answer := range []string{"REJECTED ANONYMOUS\r\n", "OK 0123456789abcdef0123456789abcdef\r\n", ""} {
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			fmt.Fprint(theirs, answer)
		}
		for {
			msg, err := dbus.DecodeMessage(r)
			if err != nil {
				return
			}
			var body []any
			switch msg.Headers[dbus.FieldMember].Value() {
			case "Hello":
				body = []any{":1.1"}
			case "RequestName":
				body = []any{uint32(dbus.RequestNameReplyPrimaryOwner)}
			default:
				continue
			}
			reply := &dbus.Message{Type: dbus.TypeMethodReply, Body: body, Headers: map[dbus.HeaderField]dbus.Variant{
				dbus.FieldReplySerial: dbus.MakeVariant(msg.Serial()),
				dbus.FieldSignature:   dbus.MakeVariant(dbus.SignatureOf(body...)),
			}}
			if err := reply.EncodeTo(theirs, binary.LittleEndian); err != nil {
				return
			}
		}
	}()
	conn, err := dbus.NewConn(ours)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.Auth([]dbus.Auth{dbus.AuthAnonymous()}); err != nil {
		t.Fatal(err)
	}
	if err := conn.Hello(); err != nil {
		t.Fatal(err)
	}
	return conn, func() { theirs.Close() }
}

// busIface returns an interface on a testBus, with no WiFi device behind it:
// what does not scan and does not connect works.
func busIface(t *testing.T) (i *iface, gone func()) {
	t.Helper()
	conn, gone := testBus(t)
	i = &iface{
		s:    &server{cfg: Config{Logf: t.Logf}, conn: conn},
		name: "wlan0", path: rootPath + "/Interfaces/0",
	}
	if err := i.export(&supplicant.Driver{SAE: true, MFP: true}); err != nil {
		t.Fatal(err)
	}
	return i, gone
}

func TestServeBusGone(t *testing.T) {
	conn, gone := testBus(t)
	serving := make(chan struct{})
	logf := func(format string, v ...any) {
		t.Logf(format, v...)
		if strings.HasPrefix(format, "serving ") {
			close(serving)
		}
	}
	done := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Errorf("panic: %v", r)
			}
		}()
		done <- Serve(context.Background(), conn, Config{Logf: logf})
	}()
	select {
	case <-serving:
	case err := <-done:
		t.Fatalf("Serve: %v", err)
	}
	gone()
	select {
	case err := <-done:
		if want := "the connection to D-Bus is gone"; err == nil || err.Error() != want {
			t.Errorf("Serve: %v, want %q", err, want)
		}
	case <-time.After(5 * time.Second):
		t.Error("Serve did not return when the connection to the bus ended")
	}
}

func TestSetBusGone(t *testing.T) {
	i, gone := busIface(t)
	gone()
	// godbus notices on its own goroutine.
	for i.s.conn.Connected() {
		time.Sleep(time.Millisecond)
	}
	i.s.set(i.props, ifaceIface, "Scanning", true) // must not panic
	if got := i.props.GetMust(ifaceIface, "Scanning"); got != true {
		t.Errorf("Scanning = %v after set, want true", got)
	}
}

// busServer returns the server of an interface on a testBus,
// with the interface in it, as after CreateInterface.
func busServer(t *testing.T) (*server, *iface) {
	t.Helper()
	i, _ := busIface(t)
	s := i.s
	s.ifaces = map[string]*iface{i.name: i}
	var err error
	s.props, err = s.exportProps(rootPath, prop.Map{rootIface: {
		"Interfaces": {Value: []dbus.ObjectPath{i.path}, Emit: prop.EmitTrue},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return s, i
}

// NetworkManager removes an interface and creates it again
// when the device comes back, or when it is restarted.
func TestRemoveInterfaceKeepsName(t *testing.T) {
	s, i := busServer(t)
	// The interface is being closed, which can take a moment.
	closing, closed := make(chan struct{}), make(chan struct{})
	go i.closed.Do(func() {
		close(closing)
		<-closed
	})
	<-closing
	removed := make(chan *dbus.Error, 2)
	for range 2 {
		go func() { removed <- s.removeInterface(i.path) }()
	}
	select {
	case err := <-removed:
		t.Fatalf("RemoveInterface returned (%v) before the interface was closed", err)
	case <-time.After(50 * time.Millisecond):
	}
	// Not yet: the device is still ours.
	_, err := s.createInterface(map[string]dbus.Variant{"Ifname": dbus.MakeVariant(i.name)})
	if err == nil || err.Name != errExists {
		t.Errorf("CreateInterface while the interface is being removed: %v, want %s", err, errExists)
	}
	close(closed)
	var names []string
	for range 2 {
		name := ""
		if err := <-removed; err != nil {
			name = err.Name
		}
		names = append(names, name)
	}
	slices.Sort(names)
	if diff := cmp.Diff([]string{"", errUnknownIface}, names); diff != "" {
		t.Errorf("errors of two RemoveInterface at once: mismatch (-want +got):\n%s", diff)
	}
	if _, err := s.getInterface(i.name); err == nil || err.Name != errUnknownIface {
		t.Errorf("GetInterface after RemoveInterface: %v, want %s", err, errUnknownIface)
	}
	if diff := cmp.Diff([]dbus.ObjectPath{}, s.props.GetMust(rootIface, "Interfaces")); diff != "" {
		t.Errorf("Interfaces mismatch (-want +got):\n%s", diff)
	}
}
