package ha

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sort"
	"time"

	"flintwall.org/flintwall/internal/ha/role"
)

// HA-SPLIT-2. When a split ends with the lower box leaving the active role (split-brain-action
// fault-lower, or the witness), the box that stays active never changes state, so keepalived sends
// it nothing to announce, and a host whose neighbour entry for a virtual address last came from
// the lower box keeps that box's MAC until the entry times out. The active therefore announces its
// virtual addresses itself, once, when the peer stops being active.

// AnnounceStep is the step the record of an announcement carries.
const AnnounceStep role.Step = "announce-vips"

// announceSettle is how long a box has been active before it takes the peer for one that may have
// been answering for the virtual addresses. A box that has only just become active has sent
// keepalived's own announcements, and the peer's role is still catching up.
const announceSettle = 10 * time.Second

// AnnounceFunc sends gratuitous ARPs for the IPv4 addresses and unsolicited neighbour
// advertisements for the IPv6 addresses among addrs, out of iface. It sends only addresses the
// interface holds, and says how many it sent.
type AnnounceFunc func(ctx context.Context, iface string, addrs []netip.Addr) (int, error)

// peerLeft says whether this poll should announce. It is called with s.mu held, once per poll.
// While the box is active and has been for announceSettle, the peer being unreachable or active
// means it may be answering for the virtual addresses (a split looks like both). The first poll
// after that which shows the peer reachable and not active is the one to announce on, and clears
// the suspicion, so a quiet pair announces nothing.
func (s *Subsystem) peerLeft(peer role.Peer, now time.Time) bool {
	if s.machine.Role() != "active" {
		s.activeSince, s.peerMay = time.Time{}, false
		return false
	}
	if s.activeSince.IsZero() {
		s.activeSince = now
	}
	if now.Sub(s.activeSince) < announceSettle {
		return false
	}
	switch {
	case !peer.Reachable || peer.Role == "active":
		s.peerMay = true
	case s.peerMay && peer.Role != "":
		s.peerMay = false
		return true
	}
	return false
}

// takeoverWaitMax is the longest a box that just became active holds its active-only containers for the
// peer to stop its own: a container's stop timeout, and the heartbeat, with room.
const takeoverWaitMax = 60 * time.Second

// peerGate opens a waiting gate (HandleLine closed it when this box turned active) once the peer is
// out of the way: not heard from (a dead box, or a cut one, which this cannot tell apart; the split-brain
// settings are for that), or heard with a role that is not active and nothing of its own still running or
// stopping, or the longest wait is over. It is called with s.mu held, and says whether it just opened.
func (s *Subsystem) peerGate(peer role.Peer, now time.Time) bool {
	if s.machine.Role() != "active" {
		s.gateWait, s.gateSince = false, time.Time{}
		return false
	}
	if !s.gateWait {
		return false
	}
	if s.gateSince.IsZero() {
		s.gateSince = now
	}
	clear := !peer.Reachable || (peer.Role != "" && peer.Role != "active" && !peer.ActiveOnlyBusy) || now.Sub(s.gateSince) >= takeoverWaitMax
	if clear {
		s.gateWait = false
	}
	return clear
}

// announce sends the announcements for every virtual address, in a burst, and records it.
func (s *Subsystem) announce(ctx context.Context) {
	s.mu.Lock()
	if s.announcing || s.o.Announce == nil {
		s.mu.Unlock()
		return
	}
	s.announcing = true
	byIf := map[string][]netip.Addr{}
	for k, v := range s.vipIfs {
		byIf[k] = append([]netip.Addr(nil), v...)
	}
	s.mu.Unlock()
	go func() {
		t0 := s.o.Now()
		var sent int
		var first error
		names := make([]string, 0, len(byIf))
		for n := range byIf {
			names = append(names, n)
		}
		sort.Strings(names)
		// A few sends, spaced, as keepalived does: one lost frame is not the end of it.
		for i := 0; i < 3; i++ {
			sent = 0
			for _, n := range names {
				c, err := s.o.Announce(ctx, n, byIf[n])
				sent += c
				if err != nil && first == nil {
					first = err
				}
			}
			if i < 2 {
				select {
				case <-ctx.Done():
				case <-time.After(250 * time.Millisecond):
				}
			}
		}
		rec := stepRecord{At: t0, Step: AnnounceStep, Took: s.o.Now().Sub(t0)}
		if first != nil {
			rec.Err = first.Error()
			s.o.Log.Error("ha: the virtual addresses can't be announced", "err", first)
		} else {
			s.o.Log.Info("ha: the peer left the active role, so the virtual addresses were announced", "addresses", sent)
		}
		s.mu.Lock()
		s.announcing = false
		s.steps = append(s.steps, rec)
		if len(s.steps) > 100 {
			s.steps = s.steps[len(s.steps)-100:]
		}
		s.mu.Unlock()
	}()
}

// The frames. They are built here so a test reads the bytes without a socket.

var etherBroadcast = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// ARPFrame is a gratuitous ARP for ip from mac: a request (RFC 5227's form, sender and target both ip)
// or a reply to everyone, whichever a host's stack takes to update an entry.
func ARPFrame(mac net.HardwareAddr, ip netip.Addr, reply bool) []byte {
	f := make([]byte, 14+28)
	copy(f[0:6], etherBroadcast)
	copy(f[6:12], mac)
	binary.BigEndian.PutUint16(f[12:], 0x0806)
	a := f[14:]
	binary.BigEndian.PutUint16(a[0:], 1)      // Ethernet
	binary.BigEndian.PutUint16(a[2:], 0x0800) // IPv4
	a[4], a[5] = 6, 4
	op := uint16(1)
	if reply {
		op = 2
	}
	binary.BigEndian.PutUint16(a[6:], op)
	copy(a[8:14], mac)
	ip4 := ip.As4()
	copy(a[14:18], ip4[:])
	if reply {
		copy(a[18:24], etherBroadcast)
	}
	copy(a[24:28], ip4[:])
	return f
}

// NAFrame is an unsolicited neighbour advertisement for ip from mac, to all nodes: router and override
// set, solicited clear, with the target link-layer address option. The router flag matters: a host
// that sees it clear on its default router drops the router.
func NAFrame(mac net.HardwareAddr, ip netip.Addr) []byte {
	const icmp = 32 // type, code, checksum, flags, target (16), option (8)
	f := make([]byte, 14+40+icmp)
	copy(f[0:6], net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1})
	copy(f[6:12], mac)
	binary.BigEndian.PutUint16(f[12:], 0x86dd)
	h := f[14:]
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:], icmp)
	h[6], h[7] = 58, 255
	src := ip.As16()
	dst := netip.MustParseAddr("ff02::1").As16()
	copy(h[8:24], src[:])
	copy(h[24:40], dst[:])
	p := h[40:]
	p[0] = 136
	binary.BigEndian.PutUint32(p[4:], 0x80000000|0x20000000) // router, override
	copy(p[8:24], src[:])
	p[24], p[25] = 2, 1
	copy(p[26:32], mac)
	// The checksum over the pseudo header.
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
	}
	add(src[:])
	add(dst[:])
	sum += icmp + 58
	add(p)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(p[2:], ^uint16(sum))
	return f
}
