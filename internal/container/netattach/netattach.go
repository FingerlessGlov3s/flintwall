// Package netattach attaches a container to its network through rtnetlink, and nothing else: a
// network namespace, a veth pair whose host end joins the network's bridge, and the container end
// as eth0 with its addresses and default routes. It never touches the firewall: a container's
// traffic crosses the host's forward path like any other host's, and the core's own firewall
// compiles the container-source row for the host end (A-404).
//
// The plan is pure, so what a container gets is a unit test. Carrying it out is Linux's.
package netattach

import (
	"fmt"
	"net/netip"
	"slices"

	"flintwall.org/flintwall/internal/container/spec"
	ct "flintwall.org/flintwall/internal/schema/container"
)

// NSDir is where containers' network namespaces are bound, as `ip netns` keeps them.
var NSDir = "/run/netns"

// NSName is a container's namespace's name.
func NSName(id string) string { return "fw-" + id }

// NSPath is its path, as crun is given it.
func NSPath(id string) string { return NSDir + "/" + NSName(id) }

// PeerName is the container end's name until it's moved and renamed eth0. Kept short and never a
// name the schema allows for a row, as ct<n> isn't either.
func PeerName(hostEnd string) string { return hostEnd + "p" }

// Bridge is what the kernel says about the network's bridge at start.
type Bridge struct {
	MTU       int
	LinkLocal netip.Addr     // the IPv6 default route's next hop
	Prefixes6 []netip.Prefix // global IPv6 prefixes on it, for a host part
	Filtering bool           // VLAN filtering
}

// Step is one change.
type Step struct {
	Op   string // ns, veth, alias, master, isolated, vlan, move, rename, mac, sysctl, up, addr, route, flush-neigh
	Link string // eth0, lo or the host end
	In   bool   // inside the container's namespace
	Arg  string
	Addr netip.Prefix
	Via  netip.Addr
	N    int
}

func (s Step) String() string {
	where := "host"
	if s.In {
		where = "ns"
	}
	out := fmt.Sprintf("%s %s %s", where, s.Op, s.Link)
	if s.Arg != "" {
		out += " " + s.Arg
	}
	if s.Addr.IsValid() {
		out += " " + s.Addr.String()
	}
	if s.Via.IsValid() {
		out += " via " + s.Via.String()
	}
	if s.N != 0 {
		out += fmt.Sprint(" ", s.N)
	}
	return out
}

// Addresses6 are the container's IPv6 addresses with their prefix lengths: a literal in whichever
// of the bridge's prefixes holds it, or a host part in each of them.
func Addresses6(n spec.Net, br Bridge) []netip.Prefix {
	if !n.Address6.IsValid() {
		return nil
	}
	var out []netip.Prefix
	for _, p := range br.Prefixes6 {
		switch {
		case n.Follows && p.Bits() <= 64:
			out = append(out, netip.PrefixFrom(ct.WithPrefix(n.Address6, netip.PrefixFrom(p.Addr(), 64)), 64))
		case !n.Follows && p.Masked().Contains(n.Address6):
			out = append(out, netip.PrefixFrom(n.Address6, p.Bits()))
		}
	}
	if len(out) == 0 && !n.Follows {
		out = append(out, netip.PrefixFrom(n.Address6, 64))
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return slices.Compact(out)
}

// UserNSDir is where the user namespaces that own containers' network namespaces are bound.
var UserNSDir = "/run/flintwall/userns"

// UserNSPath is the user namespace crun joins for a container with its own ids.
func UserNSPath(id string) string { return UserNSDir + "/" + NSName(id) }

// Plan is everything that makes a container's attachment, in order: the host end is up last, once
// the container end has its addresses, so nothing reaches the bridge half made.
//
// With idBase, the container's own id range, the network namespace is made inside a user
// namespace with that range's mapping, which crun then joins: a namespace's sysctls and the
// network capabilities (raw sockets, ports below 1024) are checked against the user namespace
// that owns the network namespace, and on the lab one the host's made, owned by the host, refused
// every namespaced sysctl at start and made CAP_NET_RAW do nothing.
func Plan(id string, idBase uint32, name string, n *spec.Net, br Bridge) ([]Step, error) {
	if n == nil {
		// Loopback only: crun makes a namespace with nothing in it but lo.
		return nil, nil
	}
	if n.HostEnd == "" {
		return nil, fmt.Errorf("container %s has no host end allocated", name)
	}
	if n.VLAN > 0 && !br.Filtering {
		return nil, fmt.Errorf("vlan %d on %s, which doesn't filter VLANs", n.VLAN, n.Bridge)
	}
	peer := PeerName(n.HostEnd)
	// Whatever a manager that went left of this attachment goes first: on the lab, a namespace left
	// bound by the one before refused every start after ("file exists").
	s := append(removeLinks(id, n),
		Step{Op: "ns", Arg: NSName(id), N: int(idBase)},
		Step{Op: "veth", Link: n.HostEnd, Arg: peer, N: br.MTU},
		Step{Op: "alias", Link: n.HostEnd, Arg: "container/" + name},
		Step{Op: "master", Link: n.HostEnd, Arg: n.Bridge},
		Step{Op: "isolated", Link: n.HostEnd, Arg: fmt.Sprint(n.Isolate)},
	)
	if n.VLAN > 0 {
		s = append(s, Step{Op: "vlan", Link: n.HostEnd, N: n.VLAN, Arg: "pvid untagged"})
	}
	s = append(s,
		Step{Op: "move", Link: peer, Arg: NSName(id)},
		Step{Op: "rename", Link: peer, In: true, Arg: "eth0"},
		Step{Op: "mac", Link: "eth0", In: true, Arg: n.MAC},
		// RAs are never taken inside, so no address appears that no rule names.
		Step{Op: "sysctl", In: true, Arg: "net.ipv6.conf.eth0.accept_ra=0"},
		Step{Op: "sysctl", In: true, Arg: "net.ipv6.conf.eth0.autoconf=0"},
		// The link-local is EUI-64 from the MAC, the one container-source lets through.
		Step{Op: "sysctl", In: true, Arg: "net.ipv6.conf.eth0.addr_gen_mode=0"},
	)
	v6 := Addresses6(*n, br)
	if !n.Address6.IsValid() {
		s = append(s, Step{Op: "sysctl", In: true, Arg: "net.ipv6.conf.eth0.disable_ipv6=1"})
	}
	s = append(s, Step{Op: "up", Link: "lo", In: true}, Step{Op: "up", Link: "eth0", In: true})
	if n.Address.IsValid() {
		s = append(s, Step{Op: "addr", Link: "eth0", In: true, Addr: netip.PrefixFrom(n.Address, n.Prefix4)})
		if n.Gateway4.IsValid() {
			s = append(s, Step{Op: "route", Link: "eth0", In: true, Addr: netip.MustParsePrefix("0.0.0.0/0"), Via: n.Gateway4})
		}
	}
	for _, a := range v6 {
		s = append(s, Step{Op: "addr", Link: "eth0", In: true, Addr: a})
	}
	if len(v6) > 0 && br.LinkLocal.IsValid() {
		s = append(s, Step{Op: "route", Link: "eth0", In: true, Addr: netip.MustParsePrefix("::/0"), Via: br.LinkLocal})
	}
	s = append(s, Step{Op: "up", Link: n.HostEnd})
	return s, nil
}

// LateDefault6 is the IPv6 default route, added once the host end is up. A bridge with no port up
// has no carrier and so no link-local address, and the first container on it reads the bridge before
// its own host end gives it one: Plan then has no next hop to give. The route is the same
// replace as Plan's, so one that was made already is left as it is.
func LateDefault6(id string, via netip.Addr) []Step {
	return []Step{{Op: "ns-open", Arg: NSName(id)},
		{Op: "route", Link: "eth0", In: true, Addr: netip.MustParsePrefix("::/0"), Via: via}}
}

// Follow is what a delegated prefix moving does to a following address: the addresses to add and
// remove on eth0, with no restart.
func Follow(n spec.Net, before, after Bridge) (add, remove []netip.Prefix) {
	if !n.Follows {
		return nil, nil
	}
	was, now := Addresses6(n, before), Addresses6(n, after)
	for _, a := range now {
		if !slices.Contains(was, a) {
			add = append(add, a)
		}
	}
	for _, a := range was {
		if !slices.Contains(now, a) {
			remove = append(remove, a)
		}
	}
	return add, remove
}

// Teardown undoes an attachment: deleting the host end deletes its peer, the namespace's binding
// goes, and the bridge's neighbour table forgets the container: every entry with its MAC, which is
// its link-local and any other address it held, and its addresses. The bridge's own table keeps a
// departed container's entries for minutes, and a stale one for an address that moves to another
// container or another network sends to a MAC that is gone (A-1651).
func Teardown(id string, n *spec.Net) []Step {
	if n == nil {
		return nil
	}
	s := removeLinks(id, n)
	if n.Bridge == "" {
		return s
	}
	if n.MAC != "" {
		s = append(s, Step{Op: "flush-neigh", Link: n.Bridge, Arg: n.MAC})
	}
	if n.Address.IsValid() {
		s = append(s, Step{Op: "flush-neigh", Link: n.Bridge, Addr: netip.PrefixFrom(n.Address, n.Address.BitLen())})
	}
	if n.Address6.IsValid() && !n.Follows {
		s = append(s, Step{Op: "flush-neigh", Link: n.Bridge, Addr: netip.PrefixFrom(n.Address6, n.Address6.BitLen())})
	}
	return s
}

// removeLinks is the part of Teardown that Plan runs before it makes an attachment, for what a manager
// that went left: the host end and the namespace's binding.
func removeLinks(id string, n *spec.Net) []Step {
	return []Step{{Op: "delete", Link: n.HostEnd}, {Op: "delete-ns", Arg: NSName(id)}}
}
