package relay

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime/debug"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/dhcpwire"
	"flintwall.org/flintwall/internal/recon/dhcpd"
	"flintwall.org/flintwall/internal/store"
)

// What a Relay-Reply on the upstream socket may do, and what it has to be first (A-804).
//
// The upstream socket isn't bound to a device, and a source address is whatever the sender
// writes, so a reply proves nothing by arriving. One is acted on only when it comes from a server
// where that server is: a unicast server's own address, on the interface the kernel's route to it
// leaves by; a link-local server's address, on upstream-interface; and with a multicast server,
// any unicast source, but only on upstream-interface. Then it has to be a reply to something this
// relay sent: a hop count under max-hops that agrees with the message inside, this relay's
// interface id or link address, a message only a server sends, and a peer address on the clients'
// link. Only then does its message go to the peer, and only then are its delegations read, each
// refused unless it's a global unicast prefix of a length the relay allows, clear of every prefix
// the box has, and within max-delegations.

// arrival is where a reply came from: its source, without a zone, and the interface it came in on.
type arrival struct {
	From    netip.Addr
	Ifindex int
}

// replyEnv is what a reply is checked against, read from the kernel when it arrives.
type replyEnv struct {
	// Expect is the interface a reply from a unicast server has to arrive on, that of the kernel's
	// route to it: 0 when there's none, which refuses it.
	Expect func(netip.Addr) int
	// Upstream is upstream-interface's index, 0 when it isn't set or doesn't exist.
	Upstream int
	// Link is the clients' interface's addresses, which a global peer address has to be in.
	Link []netip.Prefix
}

// verdict is what's done with a reply.
type verdict int

const (
	accepted verdict = iota
	dropUnknown
	dropWrongIface
	dropMalformed
	dropHops
)

// reply6Out is an accepted reply: the message to send, and where.
type reply6Out struct {
	Peer  netip.Addr
	Inner []byte
	Port  uint16
}

// fromServer says whether a reply came from a server where that server is.
func fromServer(m Model, a arrival, env replyEnv) verdict {
	from := a.From.WithZone("")
	if !from.IsValid() || from.IsMulticast() || from.IsUnspecified() {
		return dropUnknown
	}
	result := dropUnknown
	for _, s := range m.Servers {
		switch {
		case s.IsMulticast():
			// Anyone may answer a multicast server, so where it comes in is all there is to check.
			if env.Upstream > 0 && a.Ifindex == env.Upstream {
				return accepted
			}
			result = dropWrongIface
		case s.IsLinkLocalUnicast():
			if from == s.WithZone("") {
				if env.Upstream > 0 && a.Ifindex == env.Upstream {
					return accepted
				}
				result = dropWrongIface
			}
		case from == s:
			if want := env.Expect(s); want > 0 && a.Ifindex == want {
				return accepted
			}
			result = dropWrongIface
		}
	}
	return result
}

// wrongInterface4 says whether a DHCPv4 reply from a server came in where it shouldn't: on an
// interface other than the one the route to the server leaves by. An unknown arrival interface
// (0), or no route, is wrong too: nothing can be said to be right (fail closed).
func wrongInterface4(in, want int) bool { return in <= 0 || want <= 0 || in != want }

// checkReply6 checks a Relay-Reply, and says what it is to be sent as, or why it's dropped.
func checkReply6(m Model, b []byte, a arrival, env replyEnv) (*reply6Out, verdict, string) {
	if v := fromServer(m, a, env); v != accepted {
		if v == dropWrongIface {
			return nil, v, fmt.Sprintf("a reply from %s came in on interface %d, where no server of this relay is", a.From, a.Ifindex)
		}
		return nil, v, fmt.Sprintf("a reply from %s, which isn't a server of this relay", a.From)
	}
	r, err := dhcpwire.ParseRelay6(b)
	if err != nil {
		return nil, dropMalformed, err.Error()
	}
	if r.Type != dhcpwire.RelayRepl6 {
		return nil, dropMalformed, fmt.Sprintf("message type %d, not a Relay-Reply", r.Type)
	}
	// This relay never sends a Relay-Forward with max-hops or more, and a server copies the count.
	if int(r.Hops) >= m.MaxHops {
		return nil, dropHops, fmt.Sprintf("hop count %d, and this relay sends under %d", r.Hops, m.MaxHops)
	}
	if m.InterfaceID != nil {
		if id, ok := r.Get(dhcpwire.OptInterfaceID); !ok || string(id) != string(m.InterfaceID) {
			// For another relay of the box.
			return nil, dropMalformed, "not this relay's interface id"
		}
	} else if r.LinkAddr != m.Local {
		return nil, dropMalformed, "not this relay's link address"
	}
	inner, ok := r.Get(dhcpwire.OptRelayMsg)
	if !ok || len(inner) == 0 {
		return nil, dropMalformed, "no relay message"
	}
	port := uint16(dhcpwire.ClientPort6)
	switch inner[0] {
	case dhcpwire.Advertise6, dhcpwire.Reply6, dhcpwire.Reconfigure6:
		// To a client: what this relay sent for it had hop count 0.
		if r.Hops != 0 {
			return nil, dropMalformed, fmt.Sprintf("a client's message with hop count %d, where this relay sent 0", r.Hops)
		}
		if len(inner) < 4 {
			return nil, dropMalformed, "a client's message under 4 bytes"
		}
	case dhcpwire.RelayRepl6:
		// To a relay below: this relay sent its Relay-Forward on with one more hop.
		in, err := dhcpwire.ParseRelay6(inner)
		if err != nil {
			return nil, dropMalformed, "the Relay-Reply inside: " + err.Error()
		}
		if int(in.Hops)+1 != int(r.Hops) {
			return nil, dropMalformed, fmt.Sprintf("hop count %d around a Relay-Reply with %d", r.Hops, in.Hops)
		}
		port = dhcpwire.ServerPort6
	default:
		return nil, dropMalformed, fmt.Sprintf("message type %d inside, which no server sends to a client", inner[0])
	}
	if !onLink(r.PeerAddr, env.Link) {
		return nil, dropMalformed, fmt.Sprintf("peer address %s isn't on %s", r.PeerAddr, m.Iface)
	}
	return &reply6Out{Peer: r.PeerAddr, Inner: inner, Port: port}, accepted, ""
}

// onLink says whether a peer address can be on the clients' link: link-local, or in one of its
// prefixes.
func onLink(a netip.Addr, link []netip.Prefix) bool {
	if !a.Is6() || a.Is4In6() || a.IsMulticast() || a.IsUnspecified() || a.IsLoopback() {
		return false
	}
	if a.IsLinkLocalUnicast() {
		return true
	}
	for _, p := range link {
		if p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() && p.Masked().Contains(a) {
			return true
		}
	}
	return false
}

var zeroSlash8 = netip.MustParsePrefix("::/8")

// checkDelegation says why a delegated prefix gets no route, or nil if it may. own is every
// address the box has, with its prefix length.
func checkDelegation(m Model, d dhcpwire.Delegated, own []netip.Prefix) error {
	p := d.Prefix
	if !p.IsValid() {
		return fmt.Errorf("a prefix of length %d isn't a prefix", d.Len)
	}
	if p.Bits() < m.DelegMin || p.Bits() > m.DelegMax {
		return fmt.Errorf("%s: its length isn't %d to %d", p, m.DelegMin, m.DelegMax)
	}
	a := p.Addr()
	if !a.Is6() || !a.IsGlobalUnicast() || zeroSlash8.Contains(a) {
		return fmt.Errorf("%s isn't a global unicast prefix", p)
	}
	for _, o := range own {
		if o.Addr().Is6() && o.Masked().Overlaps(p) {
			return fmt.Errorf("%s overlaps %s, which the box has", p, o)
		}
	}
	return nil
}

// applyDelegations gives each prefix a Reply delegates a route by peer, or refuses it, counted
// and raised. A valid lifetime of 0 takes its route away.
func applyDelegations(m Model, c *Counters, log *slog.Logger, inner []byte, peer netip.Addr, own []netip.Prefix, rt *routes) {
	for _, d := range dhcpwire.Delegations(inner) {
		err := checkDelegation(m, d, own)
		if err == nil {
			err = rt.setWith(m.Name, d.Prefix, peer, m.Iface, d.Valid, m.MaxDeleg, func(kept, claimant netip.Addr, moved bool, perr error) {
				// A Reply for a delegation another router holds: the route moves only when the
				// old router no longer answers neighbour discovery (A-2013, as A-1357).
				if moved {
					if log != nil {
						log.Warn("a relayed delegation's router did not answer; the route moved to the source of the new reply", "relay", m.Name,
							"prefix", d.Prefix.String(), "old-router", kept.String(), "router", claimant.String())
					}
					return
				}
				why := fmt.Sprintf("a Reply for %s was relayed to %s, but %s still answers; two hosts claim one client, and the route stays with %s", d.Prefix, claimant, kept, kept)
				if perr != nil {
					why = fmt.Sprintf("a Reply for %s was relayed to %s, but %s could not be checked (%v); the route stays with %s", d.Prefix, claimant, kept, perr, kept)
				}
				c.Deleg.Add(1)
				c.raise(log, "contested-delegation", "a DHCPv6 relay's delegation is claimed by a second host, and its route was kept", "relay", m.Name, "why", why)
			})
		}
		if err != nil {
			c.Deleg.Add(1)
			c.raise(log, "refused-delegation", "a DHCPv6 relay gave a delegated prefix no route", "relay", m.Name, "peer", peer.String(), "why", err.Error())
		}
	}
}

// Counters are what a relay has done.
type Counters struct {
	Requests, Replies, Hops, Malformed, Unknown, Send, AgentInfo atomic.Int64
	// WrongIface counts replies, of either family, from a server's address, or for a multicast server, that came in
	// where no server of the relay is; NoAddr replies a DHCPv4 relay couldn't send for want of an
	// address of its own; Deleg delegated prefixes refused a route; Fault messages whose handling
	// failed inside the relay.
	WrongIface, NoAddr, Deleg, Fault, Downstream atomic.Int64
	mu                                           sync.Mutex
	LastRequest, LastReply                       string
	Listening                                    []string
	// raised is when each kind of condition last happened, logged when it was last logged, and
	// what the last said.
	raised, logged map[string]time.Time
	said           map[string]string
	// kick asks the subsystem for a pass, when a condition is new; nil in tests.
	kick chan<- struct{}
}

func (c *Counters) note(req bool, what string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := time.Now().UTC().Format(time.RFC3339)
	if req {
		c.LastRequest = t
	} else {
		c.LastReply = t + " from " + what
	}
}

// raise records a condition an operator has to hear about: it's logged with its particulars, at
// most once a minute for each kind so a flood doesn't fill the log, and it's an alarm while it
// happened in the last ten minutes. The alarm's detail is the message alone, which doesn't change
// from one message to the next, so the alarm isn't cleared and raised again with each.
func (c *Counters) raise(log *slog.Logger, kind, msg string, args ...any) {
	c.mu.Lock()
	if c.raised == nil {
		c.raised, c.logged, c.said = map[string]time.Time{}, map[string]time.Time{}, map[string]string{}
	}
	now := time.Now()
	last, was := c.raised[kind]
	fresh := !was || now.Sub(last) >= 10*time.Minute
	c.raised[kind] = now
	c.said[kind] = msg
	quiet := now.Sub(c.logged[kind]) < time.Minute
	if !quiet {
		c.logged[kind] = now
	}
	c.mu.Unlock()
	if fresh && c.kick != nil {
		select {
		case c.kick <- struct{}{}:
		default:
		}
	}
	if !quiet && log != nil {
		log.Warn(msg, args...)
	}
}

// recent is each condition raised in the last ten minutes, with what it last said.
func (c *Counters) recent() map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]string{}
	for k, t := range c.raised {
		if time.Since(t) < 10*time.Minute {
			out[k] = c.said[k]
		}
	}
	return out
}

// guard runs one message's handling, and turns a panic in it into a dropped message, counted,
// logged with its stack and raised, so a bug in a parser loses that message and not the core.
func guard(c *Counters, log *slog.Logger, relay string, f func()) {
	defer func() {
		if r := recover(); r != nil {
			c.Fault.Add(1)
			c.raise(log, "fault", "a DHCP relay failed handling a message, and dropped it", "relay", relay, "panic", fmt.Sprint(r))
			if log != nil {
				log.Error("the DHCP relay's stack", "relay", relay, "stack", string(debug.Stack()))
			}
		}
	}()
	f()
}

// routes are the routes to prefixes delegated through a relay, each until its valid lifetime ends.
type routes struct {
	mu sync.Mutex
	m  map[netip.Prefix]pdRoute
	// install adds or takes away the kernel's route; conflict says why a prefix can't have one
	// beside the routes the kernel already has. The kernel's, or a test's.
	install  func(p netip.Prefix, via netip.Addr, iface string, add bool) error
	conflict func(p netip.Prefix) error
	// probe says whether the host at a held route's next hop still answers neighbour discovery;
	// nil means it can't be checked, which keeps the route. probing are the prefixes with a probe
	// running, and wg waits for them (tests).
	probe   func(router, iface string) (bool, error)
	probing map[netip.Prefix]bool
	wg      sync.WaitGroup
	// dir keeps the table on disk (held.go); nil in tests that don't.
	dir *store.Dir
	log *slog.Logger
	// saved is the table as last written, and saves how many writes were made (tests).
	saved   []heldRoute
	savedOK bool
	saves   int
}

type pdRoute struct {
	relay string
	via   netip.Addr
	iface string
	until time.Time
	state string
}

func newRoutes() *routes {
	return &routes{m: map[netip.Prefix]pdRoute{}, install: kernelInstall, conflict: kernelConflict, probe: dhcpd.ProbeRouter, probing: map[netip.Prefix]bool{}}
}

// set gives a delegated prefix its route, or takes it away with a valid lifetime of 0. It refuses
// a prefix that isn't one, one another relay holds, one the kernel has another route to, and a new
// one past max for the relay.
func (r *routes) set(relay string, p netip.Prefix, via netip.Addr, iface string, valid uint32, max int) error {
	return r.setWith(relay, p, via, iface, valid, max, nil)
}

// setWith is set, with a function told how a contest for a held prefix ended: kept is the router
// that holds it, claimant the one a Reply named, and moved whether the route went to the claimant.
// A prefix held by one router and named by a Reply to another keeps its route and is probed
// off the lock; the route moves only if the old router is gone (A-2013).
func (r *routes) setWith(relay string, p netip.Prefix, via netip.Addr, iface string, valid uint32, max int, done func(kept, claimant netip.Addr, moved bool, err error)) error {
	if !p.IsValid() || p.Bits() == 0 {
		return errors.New("not a prefix a route can be made to")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	old, had := r.m[p]
	if had && old.relay != relay {
		return fmt.Errorf("%s is delegated through relay %s", p, old.relay)
	}
	if had && valid != 0 && old.via.WithZone("") != via.WithZone("") {
		// The server answered whoever sent the message, as DHCPv6 does for a copied DUID: the
		// delegation lives on, and the route stays until the old router is shown gone.
		if !old.until.IsZero() {
			if u := time.Now().Add(time.Duration(valid) * time.Second); valid == 0xffffffff {
				old.until = time.Time{}
			} else if u.After(old.until) {
				old.until = u
			}
			r.m[p] = old
			r.persist()
		}
		if !r.probing[p] {
			r.probing[p] = true
			r.wg.Add(1)
			go r.contest(relay, p, old, via, iface, valid, done)
		}
		return nil
	}
	if valid == 0 {
		if had {
			r.install(p, old.via, old.iface, false)
			delete(r.m, p)
			r.persist()
		}
		return nil
	}
	if !had {
		n := 0
		for _, pr := range r.m {
			if pr.relay == relay {
				n++
			}
		}
		if n >= max {
			return fmt.Errorf("%s: the relay already has max-delegations, %d", p, max)
		}
		if err := r.conflict(p); err != nil {
			return err
		}
	}
	pr := pdRoute{relay: relay, via: via, iface: iface, until: time.Now().Add(time.Duration(valid) * time.Second), state: "installed"}
	if valid == 0xffffffff {
		pr.until = time.Time{}
	}
	if err := r.install(p, via, iface, true); err != nil {
		pr.state = "failed: " + err.Error()
	}
	r.m[p] = pr
	r.persist()
	return nil
}

// contest probes the router that holds p, and moves the route to claimant if it is gone. A probe
// that could not be made counts as an answer.
func (r *routes) contest(relay string, p netip.Prefix, old pdRoute, claimant netip.Addr, iface string, valid uint32, done func(kept, claimant netip.Addr, moved bool, err error)) {
	defer r.wg.Done()
	alive, err := true, errors.New("no way to check")
	if r.probe != nil {
		alive, err = r.probe(old.via.WithZone("").String(), old.iface)
	}
	r.mu.Lock()
	delete(r.probing, p)
	cur, ok := r.m[p]
	if !ok || cur.relay != relay || cur.via != old.via {
		r.mu.Unlock()
		return
	}
	moved := err == nil && !alive
	if moved {
		pr := pdRoute{relay: relay, via: claimant, iface: iface, until: cur.until, state: "installed"}
		if err := r.install(p, claimant, iface, true); err != nil {
			pr.state = "failed: " + err.Error()
		}
		r.m[p] = pr
		r.persist()
	}
	r.mu.Unlock()
	if done != nil {
		done(old.via, claimant, moved, err)
	}
}

func (r *routes) expire() {
	r.mu.Lock()
	defer r.mu.Unlock()
	gone := false
	for p, pr := range r.m {
		if !pr.until.IsZero() && time.Now().After(pr.until) {
			r.install(p, pr.via, pr.iface, false)
			delete(r.m, p)
			gone = true
		}
	}
	if gone {
		r.persist()
	}
}

func (r *routes) list(relay string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []string{}
	for p, pr := range r.m {
		if pr.relay == relay {
			until := "for ever"
			if !pr.until.IsZero() {
				until = "until " + pr.until.UTC().Format(time.RFC3339)
			}
			out = append(out, fmt.Sprintf("%s via %s on %s %s: %s", p, pr.via, pr.iface, until, pr.state))
		}
	}
	sort.Strings(out)
	return out
}

// clientMessage6 says whether a datagram on the upstream socket is a client's own message: one that
// came in on the clients' interface and is not a Relay-Reply. A relay whose server is a multicast
// address binds its upstream socket to no device, so the kernel hands it the clients' multicast
// messages as well; they are not replies at all, and are neither counted nor raised as refused ones
// A Relay-Reply on the clients' interface is still judged, and refused.
func clientMessage6(b []byte, a arrival, clientIf int) bool {
	return clientIf > 0 && a.Ifindex == clientIf && (len(b) == 0 || b[0] != dhcpwire.RelayRepl6)
}

// clientRequest4 says whether a datagram on the DHCPv4 upstream socket is a client's request that
// arrived on the clients' interface. With server-id-override and no link-selection the relay's own
// giaddr is the server identifier a client renews to, so its unicast renewals land on the upstream
// socket, which is bound to that exact address, and not on the clients' wildcard one.
func clientRequest4(b []byte, in, clientIf int) bool {
	return clientIf > 0 && in == clientIf && len(b) > 0 && b[0] == 1
}
