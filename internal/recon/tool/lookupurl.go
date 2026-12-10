package tool

import (
	"context"
	"errors"
	"flintwall.org/flintwall/internal/netguard"
	"flintwall.org/flintwall/internal/recon"
	"net"
	"net/netip"
	"strings"
)

// checkLookupURL refuses a DNS-over-HTTPS URL whose host is this box: loopback, an unspecified
// address, or one of its own addresses, either family, and a name that resolves to any of them.
// The tool needs the tools permission, but the answer to a request to an address on the box is a
// probe of what listens there, which the permission was not asked to give (A-2027). It does not
// apply when server is given: the caller then names where the request goes, and the URL is only the
// name, path and port the server is asked for, which is how the box's own resolver is tested over
// HTTPS (`url=https://fw.example.net/dns-query server=192.0.2.1`).
//
// A name is resolved here, every address of it is checked, and the connection is then made to the
// address that was checked, so the name cannot answer differently the second time.
func (s *Subsystem) checkLookupURL(ctx context.Context, sp *lookupSpec, serverGiven bool, args map[string]any) error {
	if serverGiven || sp.Proto != "https" || sp.URL == "" {
		return nil
	}
	host := sp.Host
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		var lerr error
		if addrs, lerr = s.lookupHost(ctx, host); lerr != nil || len(addrs) == 0 {
			if lerr == nil {
				lerr = errors.New("no addresses")
			}
			return recon.BadArg("url", "E-TOOL-4", "%s can't be resolved: %v", host, lerr)
		}
	}
	own, oerr := s.ownAddrs()
	if oerr != nil {
		// Fail closed: with the box's own addresses unknown, any host might be one.
		return recon.BadArg("url", "E-LOOKUP-5", "E-LOOKUP-5: whether the url's host %s is an address of this box can't be told (%v), so the request isn't made. Give server= to name the server to ask", host, oerr)
	}
	for _, a := range addrs {
		a = a.Unmap().WithZone("")
		if a.IsLoopback() || a.IsUnspecified() || own[a] {
			return recon.BadArg("url", "E-LOOKUP-5", "E-LOOKUP-5: the url's host %s is %s, an address of this box: a request to it would probe what listens here. Give server= to say that is meant, such as server=%s", host, a, a)
		}
	}
	// Pinned: the request goes to an address that was checked.
	if _, err := netip.ParseAddr(host); err != nil {
		pick := addrs[0]
		if has(args, "ipv6") {
			found := false
			for _, a := range addrs {
				if a.Unmap().Is6() == flag(args, "ipv6") {
					pick, found = a, true
					break
				}
			}
			if !found {
				return recon.BadArg("ipv6", "E-TOOL-4", "%s has no IPv%d address", host, map[bool]int{true: 6, false: 4}[flag(args, "ipv6")])
			}
		}
		sp.Addr = pick.Unmap()
	}
	return nil
}

// lookupHost resolves a name to every address it has.
func (s *Subsystem) lookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if s.o.LookupHost != nil {
		return s.o.LookupHost(ctx, host)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", strings.TrimSuffix(host, "."))
	return ips, err
}

// ownAddrs is the set of addresses on this box's interfaces now, or why it can't be read.
func (s *Subsystem) ownAddrs() (map[netip.Addr]bool, error) {
	read := netguard.OwnAddrs
	if s.o.OwnAddrs != nil {
		read = s.o.OwnAddrs
	}
	list, err := read()
	if err != nil {
		return nil, err
	}
	out := make(map[netip.Addr]bool, len(list))
	for _, a := range list {
		out[a.Unmap().WithZone("")] = true
	}
	return out, nil
}
