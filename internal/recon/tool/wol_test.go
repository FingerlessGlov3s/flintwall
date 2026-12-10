package tool

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

type wolSent struct {
	udp []struct {
		iface string
		dst   netip.AddrPort
		pkt   []byte
	}
	eth []struct {
		iface string
		dst   net.HardwareAddr
		pkt   []byte
	}
	err error
}

func wolBox(info ifaceInfo, sent *wolSent) *Subsystem {
	return New(Options{
		Iface: func(name string) (ifaceInfo, error) {
			if name != info.Name {
				return ifaceInfo{}, fmt.Errorf("no such interface")
			}
			return info, nil
		},
		WolSend: wolSenders{
			udp: func(iface string, dst netip.AddrPort, pkt []byte) error {
				sent.udp = append(sent.udp, struct {
					iface string
					dst   netip.AddrPort
					pkt   []byte
				}{iface, dst, pkt})
				return sent.err
			},
			eth: func(iface string, dst net.HardwareAddr, pkt []byte) error {
				sent.eth = append(sent.eth, struct {
					iface string
					dst   net.HardwareAddr
					pkt   []byte
				}{iface, dst, pkt})
				return sent.err
			},
		},
	})
}

var lan0 = ifaceInfo{Name: "lan0", Up: true, MAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}, Has4: true, Has6: true, Has6LL: true}

// The magic packet is read back the way a NIC reads it: six 0xff, then the MAC sixteen times, then the
// password. The expected bytes are written out by hand, not built by the code that is tested.
func TestWolPacketLayout(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	want := "ffffffffffff" + strings.Repeat("021122334455", 16)
	if got := hex.EncodeToString(wolPacket(mac, nil)); got != want {
		t.Errorf("without a password:\n got %s\nwant %s", got, want)
	}
	if got := hex.EncodeToString(wolPacket(mac, []byte{1, 2, 3, 4})); got != want+"01020304" {
		t.Errorf("with a 4 byte password: %s", got)
	}
	if got := wolPacket(mac, []byte{1, 2, 3, 4, 5, 6}); len(got) != 108 || len(wolPacket(mac, nil)) != 102 {
		t.Errorf("lengths %d and %d", len(got), len(wolPacket(mac, nil)))
	}
	// The frame: destination, source, ethertype 0x0842, then the packet.
	f := wolFrame(net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, lan0.MAC, wolPacket(mac, nil))
	if hex.EncodeToString(f[:14]) != "ffffffffffff"+"020000000001"+"0842" || len(f) != 14+102 {
		t.Errorf("frame header %x len %d", f[:14], len(f))
	}
}

func TestWolUDPOnBothFamilies(t *testing.T) {
	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{"default IPv4 broadcast", map[string]any{}, "255.255.255.255:9"},
		{"IPv6 all nodes", map[string]any{"ipv6": true}, "[ff02::1]:9"},
		{"directed broadcast and port", map[string]any{"address": "192.0.2.255", "port": 7.0}, "192.0.2.255:7"},
		{"IPv6 unicast", map[string]any{"address": "2001:db8::10"}, "[2001:db8::10]:9"},
	}
	for _, c := range cases {
		var sent wolSent
		s := wolBox(lan0, &sent)
		args := map[string]any{"mac": "02:11:22:33:44:55", "interface": "lan0"}
		for k, v := range c.args {
			args[k] = v
		}
		out, err := s.wol(context.Background(), nil, args)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(sent.udp) != 1 || sent.udp[0].dst.String() != c.want || sent.udp[0].iface != "lan0" || len(sent.eth) != 0 {
			t.Errorf("%s: sent %+v", c.name, sent)
		}
		if out["destination"] != c.want || out["packets"] != 1 || out["method"] != "udp" {
			t.Errorf("%s: result %v", c.name, out)
		}
		if got := hex.EncodeToString(sent.udp[0].pkt); got != "ffffffffffff"+strings.Repeat("021122334455", 16) {
			t.Errorf("%s: packet %s", c.name, got)
		}
	}
}

func TestWolEthernetAndCountAndPassword(t *testing.T) {
	var sent wolSent
	s := wolBox(lan0, &sent)
	args := map[string]any{"mac": "02:11:22:33:44:55", "interface": "lan0", "method": "ethernet", "count": 3.0, "password": "0a0b0c0d"}
	out, err := s.wol(context.Background(), nil, args)
	if err != nil || len(sent.eth) != 3 || out["packets"] != 3 {
		t.Fatalf("%v %+v %v", err, len(sent.eth), out)
	}
	if sent.eth[0].dst.String() != "ff:ff:ff:ff:ff:ff" || !bytes.HasPrefix(sent.eth[0].pkt, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0, 0, 0, 0, 0x01, 0x08, 0x42}) {
		t.Errorf("frame %x to %v", sent.eth[0].pkt[:14], sent.eth[0].dst)
	}
	if !bytes.HasSuffix(sent.eth[0].pkt, []byte{0x0a, 0x0b, 0x0c, 0x0d}) {
		t.Error("the password is not at the end of the packet")
	}
	// The password is never in the result, which becomes the status.
	if strings.Contains(fmt.Sprint(out), "0a0b0c0d") {
		t.Errorf("the password is in the result: %v", out)
	}
	// To the target's own MAC.
	sent = wolSent{}
	args["destination-mac"], args["count"] = "target", 1.0
	if _, err = s.wol(context.Background(), nil, args); err != nil || sent.eth[0].dst.String() != "02:11:22:33:44:55" {
		t.Errorf("%v %v", err, sent.eth)
	}
}

// Every refusal has its control: the same call without the fault sends.
func TestWolRefusals(t *testing.T) {
	good := func() map[string]any { return map[string]any{"mac": "02:11:22:33:44:55", "interface": "lan0"} }
	var sent wolSent
	if _, err := wolBox(lan0, &sent).wol(context.Background(), nil, good()); err != nil || len(sent.udp) != 1 {
		t.Fatalf("control: %v", err)
	}
	down := lan0
	down.Up = false
	noMAC := lan0
	noMAC.MAC = nil
	no4 := lan0
	no4.Has4 = false
	no6 := lan0
	no6.Has6, no6.Has6LL = false, false
	for _, c := range []struct {
		name, code string
		info       ifaceInfo
		edit       func(map[string]any)
	}{
		{"multicast MAC", "E-WOL-1", lan0, func(a map[string]any) { a["mac"] = "01:00:5e:00:00:01" }},
		{"zero MAC", "E-WOL-1", lan0, func(a map[string]any) { a["mac"] = "00:00:00:00:00:00" }},
		{"no such interface", "E-WOL-2", lan0, func(a map[string]any) { a["interface"] = "nope0" }},
		{"interface down", "E-WOL-2", down, func(a map[string]any) {}},
		{"ethernet from an interface with no hardware address", "E-WOL-2", noMAC, func(a map[string]any) { a["method"] = "ethernet" }},
		{"password of 3 bytes", "E-WOL-3", lan0, func(a map[string]any) { a["password"] = "010203" }},
		{"IPv4 on an interface without one", "E-WOL-4", no4, func(a map[string]any) {}},
		{"IPv6 on an interface without one", "E-WOL-4", no6, func(a map[string]any) { a["ipv6"] = true }},
		{"unicast address of a missing family", "E-WOL-4", no6, func(a map[string]any) { a["address"] = "2001:db8::1" }},
		{"loopback", "", lan0, func(a map[string]any) { a["address"] = "127.0.0.1" }},
		{"address with ethernet", "", lan0, func(a map[string]any) { a["method"] = "ethernet"; a["address"] = "192.0.2.1" }},
		{"destination-mac with udp", "", lan0, func(a map[string]any) { a["destination-mac"] = "target" }},
		{"count 6", "", lan0, func(a map[string]any) { a["count"] = 6.0 }},
	} {
		var sent wolSent
		a := good()
		c.edit(a)
		_, err := wolBox(c.info, &sent).wol(context.Background(), nil, a)
		if err == nil || !strings.Contains(err.Error(), c.code) {
			t.Errorf("%s: %v", c.name, err)
		}
		if len(sent.udp)+len(sent.eth) != 0 {
			t.Errorf("%s: a packet was sent", c.name)
		}
	}
}

// A send the output policy refuses names the firewall; an error is not a success (A-1538).
func TestWolSendFailures(t *testing.T) {
	var sent wolSent
	sent.err = fmt.Errorf("sendto: operation not permitted")
	_, err := wolBox(lan0, &sent).wol(context.Background(), nil, map[string]any{"mac": "02:11:22:33:44:55", "interface": "lan0"})
	if err == nil || !strings.Contains(err.Error(), "can't be sent") {
		t.Errorf("%v", err)
	}
}

// The notice names a wan or vpn zone and says nothing for an internal one.
func TestWolZoneNotice(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	cfg := func(role string) *schema.Effective {
		o := reg.Object(fwschema.ZonePath)
		rw := schema.NewRow("00000000000000000000000001", "Z")
		for k, v := range map[string]any{"name": "Z", "interfaces": []any{"lan0"}, "role": role} {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatal(k, err)
			}
			rw = rw.With(k, val)
		}
		b := schema.EmptyConfig().Edit()
		b.Put(fwschema.ZonePath, rw)
		return &schema.Effective{Registry: reg, Config: b.Done()}
	}
	for role, want := range map[string]bool{"wan": true, "vpn": true, "internal": false} {
		var sent wolSent
		out, err := wolBox(lan0, &sent).wol(context.Background(), cfg(role), map[string]any{"mac": "02:11:22:33:44:55", "interface": "lan0"})
		if err != nil {
			t.Fatal(err)
		}
		if _, got := out["notice"]; got != want {
			t.Errorf("role %s: notice %v", role, out["notice"])
		}
		if len(sent.udp) != 1 {
			t.Errorf("role %s: the packet was not sent", role)
		}
	}
}

// An interface with no hardware address sends udp as before (the control) and no frame.
func TestWolUDPFromAnInterfaceWithNoHardwareAddress(t *testing.T) {
	noMAC := lan0
	noMAC.MAC = nil
	var sent wolSent
	if _, err := wolBox(noMAC, &sent).wol(context.Background(), nil, map[string]any{"mac": "02:11:22:33:44:55", "interface": "lan0"}); err != nil || len(sent.udp) != 1 {
		t.Fatalf("control: %v", err)
	}
	if _, err := wolBox(noMAC, &sent).wol(context.Background(), nil, map[string]any{"mac": "02:11:22:33:44:55", "interface": "lan0", "method": "ethernet"}); err == nil || len(sent.eth) != 0 {
		t.Errorf("a frame with no source: %v, %d sent", err, len(sent.eth))
	}
}
