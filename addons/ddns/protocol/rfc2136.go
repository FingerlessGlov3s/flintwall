package protocol

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"flintwall.org/flintwall/addons/ddns/engine"
	"flintwall.org/flintwall/internal/certs/dnsupdate"
)

// RFC2136 replaces the name's A and AAAA sets in one signed update, through the same client ACME's
// dns-01 uses (A-478).
type RFC2136 struct {
	Server dnsupdate.Server
	TTL    int
}

// Send sends one update, leaving from the local address of the family the server is reached on.
func (r RFC2136) Send(ctx context.Context, u engine.Update) engine.Result {
	var sets []dnsupdate.AddrSet
	if u.Touch4 {
		sets = append(sets, dnsupdate.AddrSet{Addrs: u.V4})
	}
	if u.Touch6 {
		sets = append(sets, dnsupdate.AddrSet{IPv6: true, Addrs: u.V6})
	}
	s := r.Server
	if s.Addr.Addr().Unmap().Is4() {
		s.Local = u.Local4
	} else {
		s.Local = u.Local6
	}
	err := s.SetAddrs(ctx, u.Hostname, r.TTL, sets...)
	if err == nil {
		return engine.Result{Outcome: engine.OK, Message: "NOERROR"}
	}
	var e *dnsupdate.Error
	if !errors.As(err, &e) {
		if strings.Contains(err.Error(), "didn't answer") {
			return retry("%v", err)
		}
		// A reply that doesn't verify, or a name outside the zone: neither gets better by sending
		// again.
		return fatal("%v", err)
	}
	switch {
	case e.TSIGError == 18 || e.Rcode == 2: // BADTIME (the clock may be set yet), SERVFAIL
		return retry("%v", err)
	}
	return fatal("%v", err)
}

// Authoritative asks a name's authoritative servers what they answer: Server when it's set (RFC
// 2136's own server, or the record's check-server), otherwise the name's NS, found through the
// box's resolver from the name up.
type Authoritative struct {
	Server   netip.AddrPort
	Resolver interface {
		LookupNS(ctx context.Context, name string) ([]*net.NS, error)
		LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	}
	// Port is the NS servers' port, 53 when unset; tests set another.
	Port uint16
	// Local4 and Local6, when set, are where queries leave from.
	Local4, Local6 netip.Addr
}

// Lookup asks for the name's A and AAAA records.
func (a Authoritative) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	ask := func(srv netip.AddrPort) ([]netip.Addr, error) {
		s := dnsupdate.Server{Addr: srv, Local: a.Local6}
		if srv.Addr().Unmap().Is4() {
			s.Local = a.Local4
		}
		return s.LookupAddrs(ctx, host)
	}
	if a.Server.IsValid() {
		return ask(a.Server)
	}
	if a.Resolver == nil {
		return nil, errors.New("no resolver to find the authoritative servers")
	}
	name := strings.TrimSuffix(host, ".")
	var ns []*net.NS
	for {
		got, err := a.Resolver.LookupNS(ctx, name)
		if err == nil && len(got) > 0 {
			ns = got
			break
		}
		_, parent, ok := strings.Cut(name, ".")
		if !ok || !strings.Contains(parent, ".") {
			return nil, fmt.Errorf("no NS found for %s or a zone above it", host)
		}
		name = parent
	}
	var last error
	for _, n := range ns {
		ips, err := a.Resolver.LookupNetIP(ctx, "ip", strings.TrimSuffix(n.Host, "."))
		if err != nil {
			last = err
			continue
		}
		for _, ip := range ips {
			port := a.Port
			if port == 0 {
				port = 53
			}
			got, err := ask(netip.AddrPortFrom(ip.Unmap(), port))
			if err == nil {
				return got, nil
			}
			last = err
		}
	}
	if last == nil {
		last = errors.New("its servers have no address")
	}
	return nil, fmt.Errorf("asking %s's servers: %w", name, last)
}
