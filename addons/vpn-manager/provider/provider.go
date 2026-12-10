// Package provider is what vpn-manager needs from a VPN provider (A-329): a server list, a client
// key registered on a server, and a forwarded port. A real provider is a driver of its own, kept in
// its own repository and built into its own package of the addon; this repository has the interface
// and a fake (provider/fake) that does both styles of port forwarding.
package provider

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"
)

// Feature is something a server offers.
const (
	PortForward = "port-forward"
	IPv6        = "ipv6"
)

// Server is one of the provider's WireGuard servers.
type Server struct {
	ID       string
	Name     string
	Region   string
	Country  string
	Features []string
	// Load is how busy the provider says it is, 0 to 100.
	Load int
}

// Has says the server offers every one of these features.
func (s Server) Has(features []string) bool {
	for _, f := range features {
		if !slices.Contains(s.Features, f) {
			return false
		}
	}
	return true
}

// Registration is what registering the client's public key on a server gives: the peer to put on
// the tunnel, and the tunnel's own addresses and resolvers.
type Registration struct {
	ServerKey string // the server's public key
	Endpoint  netip.AddrPort
	Addresses []netip.Prefix // the tunnel's own, on each family the server has
	DNS       []netip.Addr   // in-tunnel resolvers
	Gateway   netip.Addr     // the server's in-tunnel address, for a probe and NAT-PMP
	// MTU is the provider's advice, or 0 for none. The tunnel's MTU stays the operator's.
	MTU int
}

// Forward is a forwarded port on a server.
type Forward struct {
	Port    int
	Expires time.Time
	// Token is what a refresh hands back, for a provider whose forward is a signed token.
	Token string
}

// Provider is one provider's API. Each call may fail with the provider down, which vpn-manager
// takes as "keep what's working": the current server and port stay (T-VPN-3).
type Provider interface {
	Servers(ctx context.Context) ([]Server, error)
	Register(ctx context.Context, s Server, publicKey string) (Registration, error)
	// Forward asks for a port, or with prev, refreshes it. A provider may give another port on a
	// refresh, and vpn-manager publishes whichever it gets.
	Forward(ctx context.Context, s Server, reg Registration, prev *Forward) (Forward, error)
}

// ErrNotOffered is a server that doesn't offer what was asked of it, such as a forwarded port.
var ErrNotOffered = errors.New("the server doesn't offer this")
