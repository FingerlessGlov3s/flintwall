package dhcpd

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// ProbeMAC is the client address the other-server probe sends from. Kea is told to drop it, so
// only other servers answer.
const ProbeMAC = "02:66:77:00:00:01"

// clientInfo is what a client last sent, from the requests themselves: Kea's lease store doesn't
// keep its vendor class, user class or what it asked for.
type clientInfo struct {
	VendorClass string
	UserClass   string
	Requested   []string
	Hostname    string
	Iface       string
	At          time.Time
}

type otherServer struct {
	Addr, MAC string
	// ServerID is option 54 when it names another address than the one the reply came from.
	ServerID string
	At       time.Time
	// Seen is how many replies named this address. A real server answers again and again, a forged
	// address usually once, so a full table drops the least-seen first (A-1092).
	Seen int
}

// idNote says a reply named another server identifier than its own address.
func (o otherServer) idNote() string {
	if o.ServerID == "" {
		return ""
	}
	return " naming " + o.ServerID + " as its server identifier"
}

// MaxOtherPerIface bounds the other servers kept per interface (A-1092). A host on a served segment
// chooses the server address in a reply freely, so the table must not grow with what it sends. Real
// segments have one to three; 64 leaves room for a site with many relays and costs a few KiB.
const MaxOtherPerIface = 64

// snoopCommon is the snooper's state, the same on every OS.
type snoopCommon struct {
	mu      sync.Mutex
	clients map[string]clientInfo
	other   map[string]map[string]otherServer // interface, server address
	// keep is how long another server stays listed after it was last seen.
	keep time.Duration
	// nets answers interface and own-address lookups from a snapshot.
	nets *netCache
}

func (n *snoopCommon) init() {
	n.clients = map[string]clientInfo{}
	n.other = map[string]map[string]otherServer{}
	n.nets = newNetCache(loadNet)
	if n.keep == 0 {
		n.keep = 2 * time.Hour
	}
}

func (n *snoopCommon) client(mac string) (clientInfo, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, ok := n.clients[strings.ToLower(mac)]
	return c, ok
}

func (n *snoopCommon) noteClient(mac string, c clientInfo) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.clients == nil {
		n.init()
	}
	if len(n.clients) > 8192 {
		// Forget the oldest half rather than grow without end.
		var ts []time.Time
		for _, x := range n.clients {
			ts = append(ts, x.At)
		}
		sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
		cut := ts[len(ts)/2]
		for k, x := range n.clients {
			if x.At.Before(cut) {
				delete(n.clients, k)
			}
		}
	}
	n.clients[strings.ToLower(mac)] = c
}

func (n *snoopCommon) noteOther(iface string, o otherServer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.other == nil {
		n.init()
	}
	m := n.other[iface]
	if m == nil {
		m = map[string]otherServer{}
		n.other[iface] = m
	}
	prev, known := m[o.Addr]
	o.Seen = prev.Seen + 1
	if !known && len(m) >= MaxOtherPerIface {
		// Make room: servers past keep go first, then the least seen, the oldest of those.
		for k, x := range m {
			if o.At.Sub(x.At) > n.keep {
				delete(m, k)
			}
		}
		if len(m) >= MaxOtherPerIface {
			var worst string
			var wx otherServer
			for k, x := range m {
				if worst == "" || x.Seen < wx.Seen || x.Seen == wx.Seen && x.At.Before(wx.At) {
					worst, wx = k, x
				}
			}
			delete(m, worst)
		}
	}
	m[o.Addr] = o
}

// others lists, per interface, the other servers seen lately.
func (n *snoopCommon) others() map[string]string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := map[string]string{}
	for iface, m := range n.other {
		var parts []string
		for _, o := range m {
			if time.Since(o.At) > n.keep {
				continue
			}
			parts = append(parts, fmt.Sprintf("%s (%s) at %s%s", o.Addr, o.MAC, o.At.UTC().Format(time.RFC3339), o.idNote()))
		}
		sort.Strings(parts)
		if len(parts) > 0 {
			out[iface] = strings.Join(parts, ", ")
		}
	}
	return out
}

func (n *snoopCommon) othersOn(iface string) []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	var parts []string
	for _, o := range n.other[iface] {
		if time.Since(o.At) <= n.keep {
			parts = append(parts, fmt.Sprintf("%s %s %s%s", o.Addr, o.MAC, o.At.UTC().Format(time.RFC3339), o.idNote()))
		}
	}
	sort.Strings(parts)
	return parts
}

func jsonString(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

// The snooper looks at every DHCP packet on the box. Resolving an interface index or asking whether
// an address is the box's own is a netlink dump each, so both come from one snapshot (A-1092).
const (
	// netMaxAge is how old the snapshot gets before the next packet reloads it.
	netMaxAge = 5 * time.Second
	// netMissGap is the soonest a lookup that misses may reload it. A miss inside the gap is not
	// judged: the packet is skipped, because the address or interface may be newer than the snapshot
	// and calling the box's own address another server's would raise the rogue alarm falsely. Servers
	// repeat, so a skipped packet costs nothing, and a flood costs one reload a second.
	netMissGap = time.Second
)

// netSnapshot is the box's own addresses, the hardware addresses of its interfaces (lower case,
// as net.HardwareAddr prints them) and its interface names by index. A reply is the box's own only
// when it carries one of the addresses and was sent from one of the hardware addresses: a second
// server can forge the address as its IP source, but not the box's MAC without being on the box.
type netSnapshot struct {
	own   map[netip.Addr]struct{}
	macs  map[string]struct{}
	names map[int]string
}

// netCache serves lookups from a snapshot that load refreshes.
type netCache struct {
	mu    sync.Mutex
	now   func() time.Time
	load  func() (netSnapshot, error)
	at    time.Time
	snap  netSnapshot
	loads int
}

func newNetCache(load func() (netSnapshot, error)) *netCache {
	return &netCache{now: time.Now, load: load}
}

// resolve names an interface by index and, when wantAddr, says whether a is one of the box's own
// addresses and, when hw is given, the frame came from one of the box's own hardware addresses
// (an own address from another MAC is a forgery, not the box). ok is false when the packet can't be
// judged: the interface is unknown, or a or hw isn't in a snapshot too new to reload on a miss (see
// netMissGap).
func (c *netCache) resolve(idx int, a netip.Addr, wantAddr bool, hw net.HardwareAddr) (name string, own, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	age := now.Sub(c.at)
	look := func() (nameHit, ownHit bool) {
		name, nameHit = c.snap.names[idx]
		_, ownHit = c.snap.own[a]
		if ownHit && len(hw) > 0 {
			_, ownHit = c.snap.macs[strings.ToLower(hw.String())]
		}
		return
	}
	nameHit, ownHit := look()
	miss := !nameHit || wantAddr && !ownHit
	reloaded := false
	if c.at.IsZero() || age >= netMaxAge || miss && age >= netMissGap {
		if s, err := c.load(); err == nil {
			c.snap = s
		}
		c.at = now // on failure too, so a broken load isn't retried on every packet
		c.loads++
		reloaded = true
		nameHit, ownHit = look()
	}
	if !nameHit {
		return "", false, false
	}
	if wantAddr && !ownHit && !reloaded && now.Sub(c.at) < netMissGap {
		return name, false, false
	}
	return name, ownHit, true
}

// loadNet reads the box's addresses and interfaces.
func loadNet() (netSnapshot, error) {
	s := netSnapshot{own: map[netip.Addr]struct{}{}, macs: map[string]struct{}{}, names: map[int]string{}}
	ifs, err := net.Interfaces()
	if err != nil {
		return s, err
	}
	for _, i := range ifs {
		s.names[i.Index] = i.Name
		if len(i.HardwareAddr) > 0 {
			s.macs[strings.ToLower(i.HardwareAddr.String())] = struct{}{}
		}
	}
	// own-addrs: a failed read is returned to the caller, never taken as no addresses
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return s, err
	}
	for _, x := range addrs {
		if ipn, ok := x.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
				s.own[ip.Unmap()] = struct{}{}
			}
		}
	}
	return s, nil
}
