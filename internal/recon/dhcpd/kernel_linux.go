//go:build linux

package dhcpd

import (
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/compile/kea"
	"flintwall.org/flintwall/internal/recon/kroute"
	"flintwall.org/flintwall/internal/recon/linkread"
)

// addrKeeper holds the last read of the links that worked: a failed read is not an empty
// answer (it would make every server wait for its interface and the plan stop the server).
var addrKeeper linkread.Keeper[map[string][]kea.Addr]

// readAddrs reads every interface's addresses, with what's left of their lifetimes.
func readAddrs() map[string][]kea.Addr {
	out, _ := addrKeeper.Read("links and addresses", nil, readAddrsDump)
	return out
}

// readAddrsDump is a variable so a test can make the kernel read fail.
var readAddrsDump = readAddrsOnce

func readAddrsOnce() (map[string][]kea.Addr, error) {
	out := map[string][]kea.Addr{}
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	names := map[int]string{}
	for _, l := range links {
		names[l.Attrs().Index] = l.Attrs().Name
		out[l.Attrs().Name] = nil
	}
	addrs, err := netlink.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		name := names[a.LinkIndex]
		if name == "" || a.IPNet == nil {
			continue
		}
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		ones, _ := a.Mask.Size()
		ka := kea.Addr{Prefix: netip.PrefixFrom(ip, ones), Deprecated: a.Flags&unix.IFA_F_DEPRECATED != 0}
		ka.Static = a.Flags&unix.IFA_F_PERMANENT != 0 || a.ValidLft == 0 || a.ValidLft >= 0xffffffff
		if !ka.Static {
			ka.Valid = time.Duration(a.ValidLft) * time.Second
			ka.Preferred = time.Duration(a.PreferedLft) * time.Second
		}
		out[name] = append(out[name], ka)
	}
	return out, nil
}

// pdRoutes keeps a route to each prefix delegated to a router on the LAN, by that router's
// link-local address, with the kernel's dhcp protocol, so the routes subsystem leaves them be.
// Only routes it made are ever removed.
type pdRoutes struct {
	mu   sync.Mutex
	made map[string]route // prefix to what was installed
	log  *slog.Logger
	// state is each delegation's route, for status.
	state map[string]string
	// told is the withdrawn delegations already logged.
	told map[string]bool
	// failed are the delegations whose last install failed, tried again on the next pass.
	failed map[string]bool
	// verified is when the kernel's routes were last compared with made.
	verified time.Time
	// verifyEvery is how often they are: between those times a route that was made, and has not
	// changed, is left alone.
	verifyEvery time.Duration
	// swept says the routes a stopped core left were looked for once.
	swept bool
}

// defaultVerifyEvery is how long a route made and unchanged goes without being looked for in the
// kernel. The look is one dump of the main table's IPv6 routes, so a route taken away behind the
// core's back (a link that went down, an administrator) is back within this, with no notification
// on the passes between.
const defaultVerifyEvery = 5 * time.Minute

type route struct {
	dst   netip.Prefix
	via   netip.Addr
	iface string
}

func newPDRoutes(log *slog.Logger) *pdRoutes {
	return &pdRoutes{made: map[string]route{}, state: map[string]string{}, told: map[string]bool{}, failed: map[string]bool{}, verifyEvery: defaultVerifyEvery, log: log}
}

func (p *pdRoutes) follow(leases []Lease) {
	p.mu.Lock()
	defer p.mu.Unlock()
	want := map[string]route{}
	for _, l := range leases {
		if l.Family != 6 || l.Type != "prefix" || l.State != "bound" {
			continue
		}
		dst, err := netip.ParsePrefix(l.Address)
		if err != nil {
			continue
		}
		via, err := netip.ParseAddr(l.Router)
		if err != nil || l.Iface == "" {
			p.state[l.Address] = "waiting: the router it went to isn't known until it renews"
			continue
		}
		want[l.Address] = route{dst: dst, via: via, iface: l.Iface}
	}
	// A route already made and unchanged is not made again: replacing it sends the same notification
	// as a new one to everything that watches the table. Once in a while the kernel is looked at.
	var inKernel func(route) bool
	if now := time.Now(); now.Sub(p.verified) >= p.verifyEvery {
		inKernel = kernelRoutes()
		p.verified = now
	}
	for k, r := range want {
		if made, ok := p.made[k]; ok && made == r && !p.failed[k] && (inKernel == nil || inKernel(r)) {
			continue
		}
		if err := installRoute(r, true); err != nil {
			p.state[k] = "failed: " + err.Error()
			p.failed[k] = true
			continue
		}
		delete(p.failed, k)
		p.made[k] = r
		p.state[k] = "installed via " + r.via.String() + " on " + r.iface
	}
	for k, r := range p.made {
		if _, ok := want[k]; !ok {
			installRoute(r, false)
			delete(p.made, k)
			delete(p.state, k)
		}
	}
	for k := range p.failed {
		if _, ok := want[k]; !ok {
			delete(p.failed, k)
		}
	}
	for k := range p.state {
		if _, ok := want[k]; !ok {
			if _, ok := p.made[k]; !ok && !leaseHas(leases, k) {
				delete(p.state, k)
			}
		}
	}
}

// kernelRoutes lists the main table's IPv6 routes of the DHCP protocol, and returns a test for one
// of ours. If the table can't be read it says every route is missing, so each is made again.
func kernelRoutes() func(route) bool {
	// The kernel is asked for the main table and the protocol, so the rest of a full table is never sent (ROUTE-DUMPS-1).
	rs, err := kroute.Dump(unix.AF_INET6, unix.RT_TABLE_MAIN, protoDHCP, func(m []byte) bool { return m[1] != 0 })
	if err != nil {
		return func(route) bool { return false }
	}
	type key struct {
		dst netip.Prefix
		via netip.Addr
		idx int
	}
	have := map[key]bool{}
	for _, m := range rs {
		hops := kroute.Hops(m)
		if len(hops) == 0 {
			continue
		}
		have[key{kroute.Dst(m, unix.AF_INET6), hops[0].Gw, hops[0].Index}] = true
	}
	idx := map[string]int{}
	return func(r route) bool {
		i, ok := idx[r.iface]
		if !ok {
			if l, err := netlink.LinkByName(r.iface); err == nil {
				i = l.Attrs().Index
			}
			idx[r.iface] = i
		}
		return have[key{r.dst, r.via, i}]
	}
}

// sweepOnce removes, once after a start, the routes of the DHCP protocol that a delegation left in the
// main table while the core was not running: on a served interface, by a link-local next hop, and
// not a route this core has made or wants. The record of routes made is in memory, so a delegation
// that ended while the core was down would otherwise keep its route until the box reboots. Call it
// after follow, with the lease table read from Kea, so every bound delegation's route is in made.
func (p *pdRoutes) sweepOnce(served map[string]bool, leases []Lease) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.swept || len(served) == 0 {
		return
	}
	have, err := kernelDHCPRoutes()
	if err != nil {
		return // looked again at the next pass
	}
	p.swept = true
	// A bound delegation whose router is not known yet keeps the route it had: it is not stale.
	keep := map[netip.Prefix]bool{}
	for _, l := range leases {
		if l.Family == 6 && l.Type == "prefix" && l.State == "bound" {
			if dst, err := netip.ParsePrefix(l.Address); err == nil {
				keep[dst] = true
			}
		}
	}
	for _, r := range staleRoutes(have, p.made, served, keep) {
		if err := installRoute(r, false); err != nil {
			if p.log != nil {
				p.log.Warn("removing a delegated prefix's route left from before the core started", "prefix", r.dst.String(), "error", err)
			}
			continue
		}
		if p.log != nil {
			p.log.Info("removed a delegated prefix's route left from before the core started", "prefix", r.dst.String(), "via", r.via.String(), "interface", r.iface)
		}
	}
}

// kernelDHCPRoutes are the main table's IPv6 routes of the DHCP protocol, with their interface names.
func kernelDHCPRoutes() ([]route, error) {
	rs, err := kroute.Dump(unix.AF_INET6, unix.RT_TABLE_MAIN, protoDHCP, func(m []byte) bool { return m[1] != 0 })
	if err != nil {
		return nil, err
	}
	names := map[int]string{}
	var out []route
	for _, m := range rs {
		hops := kroute.Hops(m)
		if len(hops) != 1 || !hops[0].Gw.IsValid() {
			continue
		}
		name, ok := names[hops[0].Index]
		if !ok {
			if l, err := netlink.LinkByIndex(hops[0].Index); err == nil {
				name = l.Attrs().Name
			}
			names[hops[0].Index] = name
		}
		out = append(out, route{dst: kroute.Dst(m, unix.AF_INET6), via: hops[0].Gw, iface: name})
	}
	return out, nil
}

func leaseHas(ls []Lease, addr string) bool {
	for _, l := range ls {
		if l.Address == addr {
			return true
		}
	}
	return false
}

// note gives the delegations kept from a route their reason, after follow has taken their routes
// away, and logs each once as it's withdrawn.
func (p *pdRoutes) note(why map[string]string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, w := range why {
		if !p.told[k] && p.log != nil {
			p.log.Warn("a delegated prefix's route is withdrawn", "prefix", k, "why", w)
		}
		p.state[k] = w
	}
	p.told = map[string]bool{}
	for k := range why {
		p.told[k] = true
	}
}

func (p *pdRoutes) stateOf(prefix string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state[prefix]
}

// protoDHCP is the kernel's RTPROT_DHCP, which the routes subsystem leaves alone.
const protoDHCP = 16

func installRoute(r route, add bool) error {
	link, err := netlink.LinkByName(r.iface)
	if err != nil {
		return err
	}
	rt := &netlink.Route{LinkIndex: link.Attrs().Index, Dst: &net.IPNet{IP: r.dst.Addr().AsSlice(), Mask: net.CIDRMask(r.dst.Bits(), 128)},
		Gw: r.via.AsSlice(), Protocol: protoDHCP, Family: unix.AF_INET6}
	if add {
		return netlink.RouteReplace(rt)
	}
	return netlink.RouteDel(rt)
}
