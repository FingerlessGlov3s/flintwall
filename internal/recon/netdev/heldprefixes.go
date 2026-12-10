package netdev

import (
	"net/netip"
	"strconv"
)

// HeldPrefix is an IPv6 prefix the kernel holds: an address's prefix, or a route's destination.
type HeldPrefix struct {
	Prefix netip.Prefix
	Iface  string
	// Origin is where it came from, in words: an address, a connected route, a router advertisement,
	// PPP, a routing protocol, a static route, or another program's, with the table when it is not
	// the main one.
	Origin string
	// Unreach is a route that reaches nothing (unreachable, blackhole, prohibit).
	Unreach bool
}

// heldFrom is the IPv6 prefixes in a read of the kernel's routes and addresses that a delegation
// could overlap: every destination but the default route, from every table the read covers (the
// local table is left out of it, and the addresses stand in for it), and every address's own prefix.
// A route's interface is its first hop's. Pure.
func heldFrom(routes []KernelRoute, addrs []AddrInfo) []HeldPrefix {
	var out []HeldPrefix
	for i := range routes {
		r := &routes[i]
		if !r.Dst.IsValid() || !r.Dst.Addr().Is6() || r.Dst.Bits() == 0 {
			continue
		}
		switch r.Type {
		case "unicast", "blackhole", "unreachable", "prohibit":
		default:
			continue
		}
		h := HeldPrefix{Prefix: r.Dst.Masked(), Origin: originOf(r.Proto, r.Metric), Unreach: r.Type != "unicast"}
		if len(r.Hops) > 0 {
			h.Iface = r.Hops[0].Dev
		}
		// The kernel makes the on-link route of an advertised prefix itself, as proto kernel, and gives it the
		// prefix's lifetime to expire by: a connected route that expires is a router advertisement's, as the
		// lab showed (the box had no proto ra route for an on-link prefix).
		if r.Proto == protoKernel && r.ExpiresLeft > 0 && !h.Unreach {
			h.Origin = "slaac"
		}
		if h.Unreach {
			h.Origin = r.Type + " " + h.Origin
		}
		if r.Table != tableMain {
			h.Origin += ", table " + strconv.FormatUint(uint64(r.Table), 10)
		}
		out = append(out, h)
	}
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.Addr)
		if err != nil || !p.Addr().Is6() || a.Flags&ifaDadFailed != 0 {
			continue
		}
		out = append(out, HeldPrefix{Prefix: p.Masked(), Iface: a.Iface, Origin: "an address"})
	}
	return out
}

func originOf(p uint8, metric uint32) string {
	switch p {
	case protoKernel:
		return "connected"
	case protoStatic:
		return "static"
	case protoPPP:
		return "ppp"
	case protoManaged:
		return "managed"
	case protoRA:
		return "slaac"
	case protoDHCP:
		return "dhcp"
	case protoAddon:
		return "addon"
	case protoBootMgmt:
		return "boot"
	case protoBird:
		return BirdOrigin(metric)
	}
	return "external"
}
