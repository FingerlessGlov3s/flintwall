//go:build linux

package dhcpd

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/dhcpwire"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// snooper reads every DHCPv4 packet the box gets, through a packet socket with a filter for UDP
// ports 67 and 68: what clients send, which Kea's lease store doesn't keep, and replies from servers
// that aren't this one. It also probes for other servers.
type snooper struct {
	snoopCommon
	log *slog.Logger
}

func newSnooper(log *slog.Logger) *snooper {
	n := &snooper{log: log}
	n.init()
	return n
}

// filter is classic BPF on an IP packet: UDP, not a fragment after the first, from or to port 67.
var filter = []unix.SockFilter{
	{Code: 0x30, K: 9},                    // ldb [9]
	{Code: 0x15, Jt: 0, Jf: 8, K: 17},     // jeq #17
	{Code: 0x28, K: 6},                    // ldh [6]
	{Code: 0x45, Jt: 6, Jf: 0, K: 0x1fff}, // jset #0x1fff
	{Code: 0xb1, K: 0},                    // ldxb 4*([0]&0xf)
	{Code: 0x48, K: 0},                    // ldh [x+0]
	{Code: 0x15, Jt: 2, Jf: 0, K: 67},     // jeq #67
	{Code: 0x48, K: 2},                    // ldh [x+2]
	{Code: 0x15, Jt: 0, Jf: 1, K: 67},     // jeq #67
	{Code: 0x06, K: 0xffff},               // ret #65535
	{Code: 0x06, K: 0},                    // ret #0
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func (n *snooper) open(ifindex int) (int, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	// Bound to one interface before it is told its protocol, so no other interface's packet is handed to it
	// and none runs its filter.
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IP), Ifindex: ifindex}); err != nil {
		unix.Close(fd)
		return -1, err
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog); err != nil {
		unix.Close(fd)
		return -1, err
	}
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})
	return fd, nil
}

func (n *snooper) run(ctx context.Context, s *Subsystem) {
	go n.probeLoop(ctx, s)
	// One packet socket for each interface a DHCPv4 server serves, opened and closed as that set changes,
	// and none while it is empty: a socket bound to no interface made every IPv4 packet the box received
	// run its filter, forwarded traffic included.
	have := map[string]*snoopSock{}
	failed := map[string]int{}
	defer func() {
		for _, ss := range have {
			ss.stop.Store(true)
		}
	}()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		want, ok := snoopIndexes(net.Interfaces, s.interfaces4())
		if !ok {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			continue
		}
		haveIdx := map[string]int{}
		for name, ss := range have {
			haveIdx[name] = ss.ifindex
		}
		open, drop := snoopDiff(haveIdx, want)
		for _, name := range drop {
			have[name].stop.Store(true)
			delete(have, name)
		}
		for _, name := range open {
			fd, err := n.open(want[name])
			if err != nil {
				if failed[name] != want[name] { // said once for this interface, and tried again each second
					failed[name] = want[name]
					n.log.Warn("can't watch DHCP packets: classes, user classes and other servers won't be seen", "interface", name, "error", err)
				}
				continue
			}
			delete(failed, name)
			ss := &snoopSock{ifindex: want[name]}
			have[name] = ss
			go n.read(ctx, s, fd, ss)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// snoopIndexes are the link indexes of the named interfaces that exist, from one listing of the links:
// net.InterfaceByName lists every link on each call, and this runs every second for every served
// interface. Nothing is listed when no name is asked for. A listing that fails is false, and
// the caller keeps its sockets as they are for that tick.
func snoopIndexes(list func() ([]net.Interface, error), names []string) (map[string]int, bool) {
	out := map[string]int{}
	if len(names) == 0 {
		return out, true
	}
	all, err := list()
	if err != nil {
		return nil, false
	}
	idx := make(map[string]int, len(all))
	for _, i := range all {
		idx[i.Name] = i.Index
	}
	for _, n := range names {
		if i, ok := idx[n]; ok {
			out[n] = i
		}
	}
	return out, true
}

// snoopSock is one interface's packet socket: the reader ends, and closes it, when stop is set.
type snoopSock struct {
	ifindex int
	stop    atomic.Bool
}

// snoopDiff says which interfaces need a socket opened and which have one that is to go: an interface
// whose index changed is both.
func snoopDiff(have, want map[string]int) (open, drop []string) {
	for name, idx := range have {
		if w, ok := want[name]; !ok || w != idx {
			drop = append(drop, name)
		}
	}
	for name, idx := range want {
		if h, ok := have[name]; !ok || h != idx {
			open = append(open, name)
		}
	}
	sort.Strings(open)
	sort.Strings(drop)
	return
}

func (n *snooper) read(ctx context.Context, s *Subsystem, fd int, ss *snoopSock) {
	defer unix.Close(fd)
	buf := make([]byte, 4096)
	for ctx.Err() == nil && !ss.stop.Load() {
		nr, from, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			continue
		}
		ll, ok := from.(*unix.SockaddrLinklayer)
		if !ok || nr < 28 || ll.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		n.handle(s, buf[:nr], ll.Ifindex, net.HardwareAddr(ll.Addr[:ll.Halen]))
	}
}

// handle reads one IPv4 packet from the socket. Whatever a host on the wire sends, a panic here
// must end that packet only: the watch on every segment would stop with it.
func (n *snooper) handle(s *Subsystem, pkt []byte, ifindex int, hw net.HardwareAddr) {
	defer func() {
		if r := recover(); r != nil {
			n.log.Error("a DHCP packet panicked the snooper and was dropped", "panic", fmt.Sprint(r))
		}
	}()
	nr := len(pkt)
	ihl := int(pkt[0]&0xf) * 4
	if nr < ihl+8 {
		return
	}
	sport, dport := binary.BigEndian.Uint16(pkt[ihl:]), binary.BigEndian.Uint16(pkt[ihl+2:])
	m, err := dhcpwire.Parse(pkt[ihl+8 : nr])
	if err != nil {
		return
	}
	switch {
	case m.Op == 1 && dport == dhcpwire.ServerPort4:
		if name, _, ok := n.nets.resolve(ifindex, netip.Addr{}, false, nil); ok {
			n.noteRequest(m, name)
		}
	case m.Op == 2 && dport == dhcpwire.ClientPort4 && sport == dhcpwire.ServerPort4:
		// A server is told by the address the reply came from, which the wire shows. Option 54 is
		// what the sender wrote: a second server can write the box's address there, and would then
		// never be listed. It is kept beside the address when it differs. The box's own
		// reply is told by the address and the frame's source MAC together, so a second server that
		// forges the box's address as its IP source is still listed (R8-DNSDHCP-2).
		src := netip.AddrFrom4([4]byte(pkt[12:16]))
		var sid netip.Addr
		if v, ok := m.Get(54); ok && len(v) == 4 {
			sid = netip.AddrFrom4([4]byte(v))
		}
		name, own, ok := n.nets.resolve(ifindex, src, true, hw)
		if !ok || own || !s.serves4(name) {
			return
		}
		o := otherServer{Addr: src.String(), MAC: hw.String(), At: time.Now()}
		if sid.IsValid() && sid != src {
			o.ServerID = sid.String()
		}
		n.noteOther(name, o)
	}
}

func (n *snooper) noteRequest(m *dhcpwire.Message, iface string) {
	c := clientInfo{Iface: iface, At: time.Now()}
	if v, ok := m.Get(60); ok {
		c.VendorClass = printable(v)
	}
	if v, ok := m.Get(77); ok {
		c.UserClass = printable(v)
	}
	if v, ok := m.Get(12); ok {
		c.Hostname = printable(v)
	}
	if v, ok := m.Get(55); ok {
		for _, code := range v {
			name := dhcpsrv.Std4[int(code)]
			if name == "" {
				name = fmt.Sprint(code)
			}
			c.Requested = append(c.Requested, fmt.Sprintf("%d %s", code, name))
		}
	}
	n.noteClient(m.MAC(), c)
}

// printable keeps what a client sent readable: anything outside printable ASCII is escaped.
func printable(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 0x20 && c < 0x7f && c != '\\' {
			sb.WriteByte(c)
		} else {
			fmt.Fprintf(&sb, "\\x%02x", c)
		}
	}
	return sb.String()
}

// probeLoop probes each served interface when it's first served, and then as other-server-probe
// says.
func (n *snooper) probeLoop(ctx context.Context, s *Subsystem) {
	done := map[string]time.Time{}
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		every := s.probeEvery()
		for _, iface := range s.interfaces4() {
			if s.rogueOff(iface) {
				continue
			}
			last, ok := done[iface]
			if ok && (every == 0 || time.Since(last) < every) {
				continue
			}
			done[iface] = time.Now()
			if _, err := n.probe(ctx, iface, s); err != nil {
				n.log.Info("probing for other DHCP servers", "interface", iface, "error", err)
			}
		}
	}
}

// probe sends a DHCPDISCOVER from ProbeMAC, with the broadcast flag, and waits five seconds for
// offers, as some servers ping an address before they offer it. Kea drops ProbeMAC, so any offer is another server's, and the snooper records it.
func (n *snooper) probe(ctx context.Context, iface string, s *Subsystem) ([]string, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_IP)))
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var xb [4]byte
	rand.Read(xb[:])
	mac, _ := net.ParseMAC(ProbeMAC)
	payload := dhcpwire.Discover(binary.BigEndian.Uint32(xb[:]), [6]byte(mac))
	pkt, err := dhcpwire.IPv4UDP(netip.IPv4Unspecified(), netip.AddrFrom4([4]byte{255, 255, 255, 255}), dhcpwire.ClientPort4, dhcpwire.ServerPort4, payload)
	if err != nil {
		return nil, err
	}
	to := &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IP), Ifindex: ifi.Index, Halen: 6, Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}
	if err := unix.Sendto(fd, pkt, 0, to); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, errors.New("stopped")
	case <-time.After(5 * time.Second):
	}
	return n.othersOn(iface), nil
}
