package tool

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// Wake-on-LAN (A-1538). The packet is 6 bytes of 0xff, the MAC 16 times, then the password if there
// is one. It goes by UDP, bound to the interface, or as a raw Ethernet frame with ethertype 0x0842.

const (
	wolDefaultPort = 9
	wolEtherType   = 0x0842
	wolGap         = 100 * time.Millisecond
)

// wolPacket builds the magic packet.
func wolPacket(mac net.HardwareAddr, password []byte) []byte {
	b := bytes.Repeat([]byte{0xff}, 6)
	for i := 0; i < 16; i++ {
		b = append(b, mac...)
	}
	return append(b, password...)
}

// wolFrame wraps the packet in an Ethernet frame for method=ethernet.
func wolFrame(dst, src net.HardwareAddr, pkt []byte) []byte {
	f := make([]byte, 0, 14+len(pkt))
	f = append(f, dst...)
	f = append(f, src...)
	f = append(f, byte(wolEtherType>>8), byte(wolEtherType&0xff))
	return append(f, pkt...)
}

// wolSenders are the two ways out. They are variables so the unit tests can read what would be sent.
type wolSenders struct {
	udp func(iface string, dst netip.AddrPort, pkt []byte) error
	eth func(iface string, dst net.HardwareAddr, pkt []byte) error
}

func (s *Subsystem) wolSenders() wolSenders {
	if s.o.WolSend.udp != nil || s.o.WolSend.eth != nil {
		return s.o.WolSend
	}
	return wolSenders{udp: wolSendUDP, eth: wolSendEthernet}
}

// ifaceInfo is what the wake needs to know of the interface.
type ifaceInfo struct {
	Name   string
	Up     bool
	MAC    net.HardwareAddr
	Has4   bool
	Has6LL bool
	Has6   bool
}

func lookupIface(name string) (ifaceInfo, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return ifaceInfo{}, err
	}
	out := ifaceInfo{Name: name, Up: ifc.Flags&net.FlagUp != 0, MAC: ifc.HardwareAddr}
	addrs, _ := ifc.Addrs()
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ip := p.Addr().Unmap()
		switch {
		case ip.Is4():
			out.Has4 = true
		case ip.IsLinkLocalUnicast():
			out.Has6LL = true
			out.Has6 = true
		default:
			out.Has6 = true
		}
	}
	return out, nil
}

// wol sends the packets.
func (s *Subsystem) wol(ctx context.Context, e *schema.Effective, args map[string]any) (map[string]any, error) {
	mac, err := net.ParseMAC(str(args, "mac"))
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || bytes.Equal(mac, make([]byte, 6)) {
		return nil, recon.BadArg("mac", "E-WOL-1", "E-WOL-1: mac must be a unicast MAC address, such as 02:00:00:00:00:01")
	}
	var password []byte
	if pw := str(args, "password"); pw != "" {
		password, err = hex.DecodeString(pw)
		if err != nil || (len(password) != 4 && len(password) != 6) {
			return nil, recon.BadArg("password", "E-WOL-3", "E-WOL-3: password must be 4 or 6 bytes in hex (8 or 12 digits)")
		}
	}
	ifname := str(args, "interface")
	info, err := s.lookupIface(ifname)
	if err != nil {
		return nil, recon.BadArg("interface", "E-WOL-2", "E-WOL-2: interface %s doesn't exist", ifname)
	}
	if !info.Up {
		return nil, recon.Refused("E-WOL-2", "E-WOL-2: interface %s is down", ifname)
	}
	method := str(args, "method")
	// A frame's source is the interface's own hardware address: a PPP link or a tunnel has none, and a frame
	// built without one is eight bytes short.
	if method == "ethernet" && len(info.MAC) != 6 {
		return nil, recon.Refused("E-WOL-2", "E-WOL-2: interface %s has no hardware address, so an ethernet frame can't be sent from it: send a udp packet instead", ifname)
	}
	if method == "" {
		method = "udp"
	}
	count := num(args, "count", 1)
	if count < 1 || count > 5 {
		return nil, recon.BadArg("count", "E-TOOL-3", "count is 1 to 5")
	}
	if method == "ethernet" && (has(args, "address") || has(args, "port") || has(args, "ipv6")) {
		return nil, recon.BadArg("method", "E-TOOL-2", "address, port and ipv6 are for udp: an ethernet frame has no address or port")
	}
	if method == "udp" && has(args, "destination-mac") {
		return nil, recon.BadArg("destination-mac", "E-TOOL-2", "destination-mac is for ethernet: a UDP packet is addressed by address")
	}
	pkt := wolPacket(mac, password)
	out := map[string]any{"method": method, "packets": 0}
	send := s.wolSenders()
	var dest string
	var sendOne func() error
	switch method {
	case "ethernet":
		dst := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
		dest = "ff:ff:ff:ff:ff:ff"
		if str(args, "destination-mac") == "target" {
			dst, dest = mac, mac.String()
		}
		frame := wolFrame(dst, info.MAC, pkt)
		sendOne = func() error { return send.eth(ifname, dst, frame) }
	default:
		port := num(args, "port", wolDefaultPort)
		var ip netip.Addr
		if has(args, "address") {
			ip, err = netip.ParseAddr(str(args, "address"))
			if err != nil {
				return nil, recon.BadArg("address", "E-TOOL-3", "address must be an IP address")
			}
			ip = ip.Unmap()
		} else if flag(args, "ipv6") {
			ip = netip.MustParseAddr("ff02::1")
		} else {
			ip = netip.MustParseAddr("255.255.255.255")
		}
		if ip.Is4() && !info.Has4 {
			return nil, recon.Refused("E-WOL-4", "E-WOL-4: %s has no IPv4 address, so a packet to %s can't leave it", ifname, ip)
		}
		if ip.Is6() && !info.Has6 {
			return nil, recon.Refused("E-WOL-4", "E-WOL-4: %s has no IPv6 address, so a packet to %s can't leave it", ifname, ip)
		}
		if ip.IsLoopback() || ip.IsUnspecified() {
			return nil, recon.BadArg("address", "E-TOOL-3", "address must not be the loopback or unspecified address")
		}
		ap := netip.AddrPortFrom(ip, uint16(port))
		dest = ap.String()
		sendOne = func() error { return send.udp(ifname, ap, pkt) }
	}
	for i := 0; i < count; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wolGap):
			}
		}
		if err := sendOne(); err != nil {
			return nil, wolError(err, ifname, i)
		}
		out["packets"] = i + 1
	}
	out["destination"] = dest
	out["sent-at"] = time.Now().UTC().Format(time.RFC3339)
	if n := wolZoneNotice(e, ifname); n != "" {
		out["notice"] = n
	}
	return out, nil
}

func (s *Subsystem) lookupIface(name string) (ifaceInfo, error) {
	if s.o.Iface != nil {
		return s.o.Iface(name)
	}
	return lookupIface(name)
}

// wolError says what stopped a send. A refusal from the output policy is the firewall's.
func wolError(err error, iface string, sent int) error {
	msg := err.Error()
	if isPerm(err) {
		return fmt.Errorf("the packet was refused leaving %s (%d sent): the firewall's output policy may drop it: %s", iface, sent, msg)
	}
	return fmt.Errorf("the packet can't be sent out of %s (%d sent): %s", iface, sent, msg)
}

// wolZoneNotice names an interface whose zones are all wan or vpn: a wake leaves it for the internet
// or a tunnel. It is a notice, not a refusal (A-720): an action has no commit warning.
func wolZoneNotice(e *schema.Effective, iface string) string {
	if e == nil || e.Config == nil {
		return ""
	}
	zone, ok := fwschema.ZoneOf(e.Config, iface)
	if !ok {
		return ""
	}
	if r := fwschema.ZoneRole(e.Config, zone); r == fwschema.RoleWAN || r == fwschema.RoleVPN {
		return fmt.Sprintf("%s is in zone %s, whose role is %s: the packet left for a network outside this box's own", iface, zone, r)
	}
	return ""
}
