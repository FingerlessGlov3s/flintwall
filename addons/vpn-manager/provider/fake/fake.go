// Package fake is a VPN provider for tests (A-329): servers, key registration, and forwarded ports
// in both styles providers use, a signed token refreshed over HTTPS or a NAT-PMP mapping with a
// short lifetime. Everything is in memory, and a test can take the API down.
package fake

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"flintwall.org/flintwall/addons/vpn-manager/provider"
)

// Style is how a server forwards a port.
type Style int

const (
	// Token: a port with a signed token that a refresh hands back, and that keeps its port.
	Token Style = iota
	// NATPMP: a mapping with a lifetime, renewed by asking again, which may give another port.
	NATPMP
)

// Provider is the fake.
type Provider struct {
	mu sync.Mutex
	// List is the server list.
	List []provider.Server
	// Down makes every call fail, as an API that doesn't answer.
	Down bool
	// Style is how ports are forwarded.
	Style Style
	// Lifetime is a forward's.
	Lifetime time.Duration
	// Now is the provider's clock.
	Now func() time.Time
	// NextPort is the port the next new forward gets.
	NextPort int
	// ChangePort makes the next NAT-PMP renewal give another port.
	ChangePort bool

	// What was asked of it.
	Registered map[string][]string // server id: public keys, in order
	Forwards   int
	// Listed counts the server lists asked for: a box that holds no connection asks for none.
	Listed int
}

// New makes a fake with three servers: two in one region, one offering port forwarding.
func New(now func() time.Time) *Provider {
	return &Provider{
		List: []provider.Server{
			{ID: "s1", Name: "north-1", Region: "north", Country: "AA", Features: []string{provider.PortForward}, Load: 40},
			{ID: "s2", Name: "north-2", Region: "north", Country: "AA", Features: []string{provider.PortForward, provider.IPv6}, Load: 10},
			{ID: "s3", Name: "south-1", Region: "south", Country: "BB", Load: 5},
		},
		Lifetime: 15 * time.Minute, Now: now, NextPort: 40000, Registered: map[string][]string{},
	}
}

var errDown = errors.New("the provider's API isn't answering")

// Servers implements provider.Provider.
func (p *Provider) Servers(ctx context.Context) ([]provider.Server, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Listed++
	if p.Down {
		return nil, errDown
	}
	return append([]provider.Server(nil), p.List...), nil
}

func (p *Provider) index(id string) int {
	for i, s := range p.List {
		if s.ID == id {
			return i
		}
	}
	return -1
}

// Register implements provider.Provider. Each server gets its own documentation-range addresses.
func (p *Provider) Register(ctx context.Context, s provider.Server, publicKey string) (provider.Registration, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Down {
		return provider.Registration{}, errDown
	}
	i := p.index(s.ID)
	if i < 0 {
		return provider.Registration{}, fmt.Errorf("no server %s", s.ID)
	}
	p.Registered[s.ID] = append(p.Registered[s.ID], publicKey)
	n := i + 1
	reg := provider.Registration{
		ServerKey: fmt.Sprintf("server-key-%s", s.ID),
		Endpoint:  netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(n)}), 51820),
		Addresses: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(n * 10)}), 32)},
		DNS:       []netip.Addr{netip.AddrFrom4([4]byte{198, 51, 100, 1})},
		Gateway:   netip.AddrFrom4([4]byte{198, 51, 100, 1}),
		MTU:       1400,
	}
	if s.Has([]string{provider.IPv6}) {
		reg.Addresses = append(reg.Addresses, netip.MustParsePrefix(fmt.Sprintf("2001:db8:%d::10/128", n)))
	}
	return reg, nil
}

// Forward implements provider.Provider.
func (p *Provider) Forward(ctx context.Context, s provider.Server, reg provider.Registration, prev *provider.Forward) (provider.Forward, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Down {
		return provider.Forward{}, errDown
	}
	if !s.Has([]string{provider.PortForward}) {
		return provider.Forward{}, provider.ErrNotOffered
	}
	p.Forwards++
	exp := p.Now().Add(p.Lifetime)
	if prev != nil && prev.Port != 0 && !(p.Style == NATPMP && p.ChangePort) {
		return provider.Forward{Port: prev.Port, Expires: exp, Token: prev.Token}, nil
	}
	p.ChangePort = false
	port := p.NextPort
	p.NextPort++
	f := provider.Forward{Port: port, Expires: exp}
	if p.Style == Token {
		f.Token = fmt.Sprintf("signed-%s-%d", s.ID, port)
	}
	return f, nil
}
