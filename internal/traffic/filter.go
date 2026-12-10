package traffic

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Limits (A-1572).
const (
	DefaultMaxFlows = 1000
	MinInterval     = 1
	MaxInterval     = 10
	MaxDuration     = 3600
)

// AddrFilter is an address or prefix, optionally negated with a leading "!".
type AddrFilter struct {
	Prefix netip.Prefix
	Not    bool
	Set    bool
}

// ParseAddrFilter reads "192.0.2.0/24", "!2001:db8::1" and the like.
func ParseAddrFilter(s string) (AddrFilter, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return AddrFilter{}, nil
	}
	f := AddrFilter{Set: true}
	if strings.HasPrefix(s, "!") {
		f.Not, s = true, strings.TrimSpace(s[1:])
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() {
			// An IPv4-mapped prefix is the IPv4 prefix it maps. Shorter than /96 it is not one: it was an
			// invalid prefix that matched nothing, and negated, everything.
			if p.Bits() < 96 {
				return AddrFilter{}, fmt.Errorf("%q is an IPv4-mapped prefix shorter than /96, which maps no IPv4 prefix: write the IPv4 prefix, or the IPv6 prefix you mean", s)
			}
			f.Prefix = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
			return f, nil
		}
		f.Prefix = p.Masked()
		return f, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return AddrFilter{}, fmt.Errorf("%q is not an address or a prefix", s)
	}
	a = a.Unmap()
	f.Prefix = netip.PrefixFrom(a, a.BitLen())
	return f, nil
}

// Family is 4 or 6.
func (f AddrFilter) Family() int {
	if !f.Set {
		return 0
	}
	if f.Prefix.Addr().Is4() {
		return 4
	}
	return 6
}

func (f AddrFilter) match(a netip.Addr) bool {
	if !f.Set {
		return true
	}
	in := a.IsValid() && f.Prefix.Contains(a)
	return in != f.Not
}

// Spec is what a traffic run looks at, and how it groups it.
type Spec struct {
	Interface   string   `json:"interface"`
	Src         string   `json:"src-address,omitempty"`
	Dst         string   `json:"dst-address,omitempty"`
	Either      string   `json:"address,omitempty"`
	Family      string   `json:"family,omitempty"` // any, ipv4, ipv6
	Direction   string   `json:"direction,omitempty"`
	IPProtocol  string   `json:"ip-protocol,omitempty"`
	Port        int      `json:"port,omitempty"`
	MACProtocol string   `json:"mac-protocol,omitempty"`
	VLANID      int      `json:"vlan-id,omitempty"`
	HasVLAN     bool     `json:"has-vlan,omitempty"`
	DSCP        int      `json:"dscp,omitempty"`
	HasDSCP     bool     `json:"has-dscp,omitempty"`
	GroupBy     []string `json:"group-by,omitempty"`
	MaxFlows    int      `json:"max-flows,omitempty"`
	Interval    int      `json:"interval,omitempty"` // seconds
	Duration    int      `json:"duration,omitempty"` // seconds
}

var protoNames = map[string]uint8{"icmp": 1, "igmp": 2, "tcp": 6, "udp": 17, "gre": 47, "esp": 50, "ah": 51, "icmp6": 58, "ipv6-icmp": 58, "ospf": 89, "pim": 103, "vrrp": 112, "sctp": 132, "udplite": 136}

// ProtoNumber reads an IP protocol by name or number.
func ProtoNumber(s string) (uint8, error) {
	if n, ok := protoNames[strings.ToLower(s)]; ok {
		return n, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 255 {
		return 0, fmt.Errorf("%q is not a protocol's name or a number", s)
	}
	return uint8(n), nil
}

var etherNames = map[string]uint16{"ip": EtherIPv4, "ipv4": EtherIPv4, "ip6": EtherIPv6, "ipv6": EtherIPv6, "arp": EtherARP, "vlan": EtherVLAN, "lldp": 0x88cc, "pppoe": 0x8864}

// EtherNumber reads an ethertype by name or number (hex with 0x).
func EtherNumber(s string) (uint16, error) {
	if n, ok := etherNames[strings.ToLower(s)]; ok {
		return n, nil
	}
	n, err := strconv.ParseUint(s, 0, 16)
	if err != nil {
		return 0, fmt.Errorf("%q is not an ethertype's name or number", s)
	}
	return uint16(n), nil
}

// Filter is a Spec ready to test packets with.
type Filter struct {
	spec          Spec
	src, dst, any AddrFilter
	proto         uint8
	hasProto      bool
	ether         uint16
	hasEther      bool
}

var groupKeys = map[string]bool{"src-address": true, "dst-address": true, "port": true, "ip-protocol": true, "mac-protocol": true, "vlan-id": true, "dscp": true}

// NewFilter checks a Spec and compiles it. E-TRAFFIC-2 is an address filter that no packet can match:
// a source of one family with a destination of the other, or either with a family it contradicts.
func NewFilter(sp Spec) (*Filter, error) {
	f := &Filter{spec: sp}
	var err error
	for _, c := range []struct {
		in  string
		out *AddrFilter
		k   string
	}{{sp.Src, &f.src, "src-address"}, {sp.Dst, &f.dst, "dst-address"}, {sp.Either, &f.any, "address"}} {
		if *c.out, err = ParseAddrFilter(c.in); err != nil {
			return nil, fmt.Errorf("%s: %v", c.k, err)
		}
	}
	// Negated filters don't pin a family: "everything but this prefix" holds for both.
	fam := func(a AddrFilter) int {
		if a.Not {
			return 0
		}
		return a.Family()
	}
	fams := map[int]bool{}
	for _, a := range []AddrFilter{f.src, f.dst, f.any} {
		if fam(a) != 0 {
			fams[fam(a)] = true
		}
	}
	if len(fams) > 1 {
		return nil, errors.New("E-TRAFFIC-2: the address filters are of different families, and no packet has addresses of both")
	}
	switch sp.Family {
	case "", "any":
	case "ipv4", "ipv6":
		want := map[string]int{"ipv4": 4, "ipv6": 6}[sp.Family]
		for f2 := range fams {
			if f2 != want {
				return nil, fmt.Errorf("E-TRAFFIC-2: family=%s, and an address filter is of the other family", sp.Family)
			}
		}
	default:
		return nil, errors.New("family is any, ipv4 or ipv6")
	}
	switch sp.Direction {
	case "", "any", DirRX, DirTX:
	default:
		return nil, errors.New("direction is any, rx or tx")
	}
	if sp.IPProtocol != "" && sp.IPProtocol != "any" {
		if f.proto, err = ProtoNumber(sp.IPProtocol); err != nil {
			return nil, fmt.Errorf("ip-protocol: %v", err)
		}
		f.hasProto = true
	}
	if sp.MACProtocol != "" && sp.MACProtocol != "any" {
		if f.ether, err = EtherNumber(sp.MACProtocol); err != nil {
			return nil, fmt.Errorf("mac-protocol: %v", err)
		}
		f.hasEther = true
	}
	if sp.Port < 0 || sp.Port > 65535 || sp.VLANID < 0 || sp.VLANID > 4095 || sp.DSCP < 0 || sp.DSCP > 63 {
		return nil, errors.New("port, vlan-id or dscp is out of range")
	}
	for _, g := range sp.GroupBy {
		if !groupKeys[g] {
			return nil, fmt.Errorf("group-by: %q is not one of src-address, dst-address, port, ip-protocol, mac-protocol, vlan-id, dscp", g)
		}
	}
	return f, nil
}

// Match says whether a packet is in the view.
func (f *Filter) Match(p Packet) bool {
	switch f.spec.Family {
	case "ipv4":
		if p.Family != 4 {
			return false
		}
	case "ipv6":
		if p.Family != 6 {
			return false
		}
	}
	if d := f.spec.Direction; d == DirRX || d == DirTX {
		if p.Dir != d {
			return false
		}
	}
	if f.hasEther && p.EtherType != f.ether {
		return false
	}
	if f.hasProto && (!p.HasProto || p.IPProto != f.proto) {
		return false
	}
	if f.spec.Port != 0 && (!p.HasPorts || (int(p.SPort) != f.spec.Port && int(p.DPort) != f.spec.Port)) {
		return false
	}
	if f.spec.HasVLAN && p.VLAN != f.spec.VLANID {
		return false
	}
	if f.spec.HasDSCP && (p.Family == 0 || int(p.DSCP) != f.spec.DSCP) {
		return false
	}
	// A negated address filter is true of a packet with no addresses; a plain one is not.
	if !f.src.match(p.Src) || !f.dst.match(p.Dst) {
		return false
	}
	if f.any.Set {
		hit := f.any.Prefix.Contains(p.Src) && p.Src.IsValid() || f.any.Prefix.Contains(p.Dst) && p.Dst.IsValid()
		if f.any.Not {
			// Not at either end: neither address is in the prefix.
			hit = !hit
		}
		if !hit {
			return false
		}
	}
	return true
}
