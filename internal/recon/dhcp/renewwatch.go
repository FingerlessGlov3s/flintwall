package dhcp

import (
	"bytes"
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"time"
)

// What a Renew says once it has an answer (A-5481). dhcpcd -N only starts RENEWING: the outcome comes
// later or never. A renewal the server refuses is not seen by dhcpcd at all while it is RENEWING: the
// server broadcasts its DHCPNAK (RFC 2131 4.1, giaddr zero), and dhcpcd's socket for a bound lease is
// bound to the lease's address, which takes no broadcast; it goes on retrying until T2. On the real box
// that was seven NAKs, the client still bound and nothing said. So the action watches for the answer
// itself, for renewWait: a renewal the hook reports, a NAK to this interface's hardware address, or
// nothing, and says which, and a refused or unanswered Renew counts in renew-failures and is logged.

// renewWait is how long a Renew waits for its answer. dhcpcd sends again after about 4 s and 8 s.
var renewWait = 10 * time.Second

// renewPoll is how often the wait reads the client's state.
var renewPoll = 200 * time.Millisecond

// ServerReply is a DHCPv4 server's answer seen on an interface while a Renew waits.
type ServerReply struct {
	Type    byte // the message type, option 53: 5 ACK, 6 NAK
	Server  string
	Message string
}

const (
	dhcpACK = 5
	dhcpNAK = 6
)

// ReplyWatcher is a Proc that can watch an interface for DHCPv4 servers' answers. The watch ends with
// ctx; the channel is closed then.
type ReplyWatcher interface {
	WatchReplies(ctx context.Context, iface string) (<-chan ServerReply, error)
}

// parseServerReply reads a BOOTP reply addressed to the hardware address mac. Anything else, or
// anything malformed, is not one. Pure.
func parseServerReply(b []byte, mac net.HardwareAddr, from netip.Addr) (ServerReply, bool) {
	const fixed = 236
	if len(b) < fixed+4 || b[0] != 2 || len(mac) == 0 || len(mac) > 16 {
		return ServerReply{}, false
	}
	if hlen := int(b[2]); hlen != len(mac) || !bytes.Equal(b[28:28+hlen], mac) {
		return ServerReply{}, false
	}
	if binary.BigEndian.Uint32(b[fixed:]) != 0x63825363 {
		return ServerReply{}, false
	}
	var r ServerReply
	opts := b[fixed+4:]
	for i := 0; i < len(opts); {
		code := opts[i]
		if code == 0 {
			i++
			continue
		}
		if code == 255 || i+1 >= len(opts) {
			break
		}
		n := int(opts[i+1])
		if i+2+n > len(opts) {
			return ServerReply{}, false
		}
		v := opts[i+2 : i+2+n]
		switch code {
		case 53:
			if n == 1 {
				r.Type = v[0]
			}
		case 54:
			if n == 4 {
				r.Server = netip.AddrFrom4([4]byte(v)).String()
			}
		case 56:
			r.Message = printable(v)
		}
		i += 2 + n
	}
	if r.Type == 0 {
		return ServerReply{}, false
	}
	if r.Server == "" && from.IsValid() {
		r.Server = from.Unmap().String()
	}
	return r, true
}

// printable keeps a server's message to printable ASCII, at most 128 characters.
func printable(v []byte) string {
	var out []byte
	for _, c := range v {
		if c >= 0x20 && c < 0x7f {
			out = append(out, c)
		}
		if len(out) == 128 {
			break
		}
	}
	return string(out)
}

// renewOutcome is what came of a Renew.
type renewOutcome int

const (
	renewRenewed renewOutcome = iota
	renewRefused
	renewDropped
	renewUnanswered
)

// awaitRenewal waits for a Renew's answer: the client's lease renewed (its LastRenew moved past
// before), the lease gone (dhcpcd saw a NAK, or the lease ended), a NAK seen by the watch, or nothing
// by the deadline. It records a refusal or no answer and returns what to say.
func (s *Subsystem) awaitRenewal(ctx context.Context, key string, before Client, replies <-chan ServerReply) (renewOutcome, Client, ServerReply) {
	deadline := time.NewTimer(renewWait)
	defer deadline.Stop()
	tick := time.NewTicker(renewPoll)
	defer tick.Stop()
	check := func() (renewOutcome, Client, bool) {
		cl, _ := s.Clients.Snapshot(key)
		switch {
		case cl.L4 == nil && before.L4 != nil, cl.L6 == nil && before.L6 != nil:
			return renewDropped, cl, true
		case cl.LastRenew.After(before.LastRenew):
			return renewRenewed, cl, true
		}
		return 0, cl, false
	}
	for {
		select {
		case r, ok := <-replies:
			if !ok {
				replies = nil
				continue
			}
			if r.Type != dhcpNAK {
				continue
			}
			// dhcpcd may yet see a NAK itself (when it rebinds): what it does then is its own. This one is
			// said now.
			cl := s.Clients.RenewRefused(key, r)
			return renewRefused, cl, r
		case <-tick.C:
			if o, cl, done := check(); done {
				return o, cl, ServerReply{}
			}
		case <-deadline.C:
			if o, cl, done := check(); done {
				return o, cl, ServerReply{}
			}
			return renewUnanswered, s.Clients.RenewUnanswered(key), ServerReply{}
		case <-ctx.Done():
			if o, cl, done := check(); done {
				return o, cl, ServerReply{}
			}
			return renewUnanswered, s.Clients.RenewUnanswered(key), ServerReply{}
		}
	}
}

// RenewRefused records a Renew the server refused with a NAK that dhcpcd did not act on: counted in
// renew-failures, the last failure said, and logged. The lease is dhcpcd's, and stays while it lasts.
func (c *Clients) RenewRefused(key string, r ServerReply) Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	cl := c.client(key)
	srv := r.Server
	if srv == "" {
		srv = nakServer(cl, nil)
	}
	cl.RenewFailures++
	cl.LastFailure = "the server " + srv + " refused the renewal"
	kv := []any{"server", srv, "failures", cl.RenewFailures}
	if cl.L4 != nil {
		kv = append(kv, "address", cl.L4.Address.Addr(), "expires-after", dur(cl.L4.End().Sub(c.now())))
	}
	if r.Message != "" {
		kv = append(kv, "message", r.Message)
	}
	c.event(cl, slog.LevelWarn, "renew-refused", kv...)
	c.save()
	return *cl
}

// RenewUnanswered records a Renew that had no answer in time: counted and logged.
func (c *Clients) RenewUnanswered(key string) Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	cl := c.client(key)
	cl.RenewFailures++
	cl.LastFailure = "no answer to the renewal"
	kv := []any{"waited", dur(renewWait), "failures", cl.RenewFailures}
	if cl.L4 != nil {
		kv = append(kv, "address", cl.L4.Address.Addr(), "expires-after", dur(cl.L4.End().Sub(c.now())))
	}
	c.event(cl, slog.LevelWarn, "renew-unanswered", kv...)
	c.save()
	return *cl
}
