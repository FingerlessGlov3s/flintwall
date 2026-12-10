package dhcp

import (
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/schema"
	dschema "flintwall.org/flintwall/internal/schema/dhcp"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/wan"
	"flintwall.org/flintwall/internal/wan/hook"
	"flintwall.org/flintwall/internal/wan/pool"
)

// HistoryLimit is how many rows each client keeps, as /system/logging/settings session-history
// says for PPP.
const HistoryLimit = 1000

// History4 is one lease.
type History4 struct {
	Interface  string        `json:"interface"`
	Acquired   time.Time     `json:"acquired"`
	Ended      time.Time     `json:"ended,omitzero"`
	DownBefore time.Duration `json:"down-before"`
	EndReason  string        `json:"end-reason,omitempty"`
	Address    string        `json:"address"`
	Gateway    string        `json:"gateway,omitempty"`
	Server     string        `json:"server,omitempty"`
	LeaseTime  int64         `json:"lease-time"`
	Renewals   int           `json:"renewals"`
}

// History6 is one delegated prefix.
type History6 struct {
	Interface  string    `json:"interface"`
	Prefix     string    `json:"prefix"`
	Pool       string    `json:"pool,omitempty"`
	Acquired   time.Time `json:"acquired"`
	Ended      time.Time `json:"ended,omitzero"`
	EndReason  string    `json:"end-reason,omitempty"`
	T1         int64     `json:"t1"`
	T2         int64     `json:"t2"`
	VL         int64     `json:"vl"`
	PL         int64     `json:"pl"`
	Renewals   int       `json:"renewals"`
	ServerDUID string    `json:"server-duid,omitempty"`
}

// Client is what's known of one instance, kept on the state dataset.
type Client struct {
	Key   string  `json:"key"`
	Iface string  `json:"iface"`
	Fam   int     `json:"fam"`
	L4    *Lease4 `json:"l4,omitempty"`
	L6    *Lease6 `json:"l6,omitempty"`
	// Previous are delegated prefixes this client's pool held before, still deprecating (A-104).
	Previous       []pool.Old `json:"previous,omitempty"`
	Status         string     `json:"status"`
	LastFailure    string     `json:"last-failure,omitempty"`
	LastStatusCode string     `json:"last-status-code,omitempty"`
	ServerAddr     string     `json:"server-addr,omitempty"`
	RenewFailures  int        `json:"renew-failures"`
	LastRenew      time.Time  `json:"last-renew,omitzero"`
	DownSince      time.Time  `json:"down-since,omitzero"`
	// FailedFor and RebindFor are the lease's Bound that renew-failed and rebinding were logged for.
	FailedFor  time.Time  `json:"failed-for,omitzero"`
	RebindFor  time.Time  `json:"rebind-for,omitzero"`
	LastSearch time.Time  `json:"last-search,omitzero"`
	Attempts   int        `json:"attempts"`
	History4   []History4 `json:"history4,omitempty"`
	History6   []History6 `json:"history6,omitempty"`
	LogOffset  int64      `json:"log-offset"`
	Releasing  bool       `json:"releasing,omitempty"`
}

// Record is everything kept.
type Record struct {
	Clients map[string]*Client `json:"clients"`
	// DUID is the box's, as dhcpcd made it first, written back before every start (RFC 7084 W-5).
	DUID string `json:"duid,omitempty"`
}

// Clients is the clients' shared state: what the hook said, the timers, and the histories.
type Clients struct {
	mu  sync.Mutex
	rec Record
	dir *store.Dir
	log *slog.Logger
	rt  *wan.Runtime
	now func() time.Time
	// hasDefault says whether an interface has an IPv6 default route now, for a pool's Usable.
	hasDefault map[string]bool
	// pools names the pool each DHCPv6 client feeds, from the config last compiled.
	pools map[string]string
	// refused says, for each client, what its lease offered that the policy left out (A-1160).
	refused map[string][]string
	// cfgIface is the interface each configured address prefix is on, for telling a prefix a WAN learns
	// from the box's own.
	cfgIface map[netip.Prefix]string
	// pieces are the addresses the box's pool rows really have, as the last build worked them out.
	pieces []netip.Prefix
	// refused6 is what a DHCPv6 reply offered that the policy refused when it came (A-2012), by client.
	refused6 map[string][]string
	// cfgLAN are the prefixes the config gives the box, and delegLen each v6 client's accepted
	// delegation lengths, both from the config last compiled.
	cfgLAN   []netip.Prefix
	delegLen map[string][2]int
	// kernel reads the prefixes the kernel holds, for a delegation that is new (A-2440). Nil: not checked.
	kernel func() ([]KernelPrefix, error)
	// links reads an interface's MTU and the most the kernel takes for it, for option 26.
	// ok is false while the kernel has no such interface. Nil: nothing is known, so option 26 is not used.
	links func(iface string) (mtu, max int, ok bool)
}

const recordFile = "dhcp.json"

// NewClients loads what's kept.
func NewClients(rt *wan.Runtime, dir *store.Dir, log *slog.Logger) (*Clients, error) {
	c := &Clients{dir: dir, log: log, rt: rt, now: rt.Now, hasDefault: map[string]bool{}, pools: map[string]string{}, refused: map[string][]string{}, refused6: map[string][]string{}, delegLen: map[string][2]int{}}
	if _, err := dir.Load(recordFile, &c.rec); err != nil {
		return nil, err
	}
	if c.rec.Clients == nil {
		c.rec.Clients = map[string]*Client{}
	}
	c.onClock(rt.Now())
	return c, nil
}

// onClock puts the times a lease is judged by on the clock that does not step: a lease read back from the
// record has only the wall clock, so a step of it while the core runs would end the lease in the record
// while dhcpcd still holds it.
func (c *Clients) onClock(now time.Time) {
	for _, cl := range c.rec.Clients {
		if l := cl.L4; l != nil {
			l.Bound, l.Start = store.OnClock(now, l.Bound), store.OnClock(now, l.Start)
		}
		if l := cl.L6; l != nil {
			l.Bound, l.Start = store.OnClock(now, l.Bound), store.OnClock(now, l.Start)
		}
		for i := range cl.Previous {
			cl.Previous[i].Until = store.OnClock(now, cl.Previous[i].Until)
		}
		cl.RebindFor, cl.FailedFor = store.OnClock(now, cl.RebindFor), store.OnClock(now, cl.FailedFor)
	}
}

func (c *Clients) save() {
	if err := c.dir.Save(recordFile, store.AtWall(c.now(), c.rec)); err != nil {
		c.log.Error("keeping the DHCP clients' state", "error", err)
	}
}

func (c *Clients) client(key string) *Client {
	cl := c.rec.Clients[key]
	if cl == nil {
		iface, fam := SplitKey(key)
		cl = &Client{Key: key, Iface: iface, Fam: fam, Status: "searching"}
		c.rec.Clients[key] = cl
	}
	return cl
}

// event logs one lease event to the dhcp-client topic and the bus.
func (c *Clients) event(cl *Client, level slog.Level, name string, kv ...any) {
	args := append([]any{"topic", "dhcp-client", "interface", cl.Iface, "event", name}, kv...)
	c.log.Log(nil, level, "dhcp-client "+name, args...)
	var parts []string
	for i := 0; i+1 < len(kv); i += 2 {
		parts = append(parts, fmt.Sprintf("%v=%v", kv[i], kv[i+1]))
	}
	c.rt.Publish("dhcp-client."+name, cl.Iface+" "+strings.Join(parts, " "))
}

func dur(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	return schema.FormatDuration(d.Truncate(time.Second))
}

// Hook takes one message from dhcpcd's script.
func (c *Clients) Hook(m hook.Message) {
	reason, proto := m.Env["reason"], m.Env["protocol"]
	key := m.Owner
	if key == "" {
		return
	}
	now := c.now()
	c.mu.Lock()
	cl := c.client(key)
	changed := false
	switch {
	case proto == "dhcp" || cl.Fam == 4 && proto != "link":
		changed = c.hook4(cl, reason, m.Env, now)
	case proto == "dhcp6" || cl.Fam == 6 && proto != "link":
		changed = c.hook6(cl, reason, m.Env, now)
	default:
		switch reason {
		case "STOPPED", "DEPARTED", "STOP":
			cl.Status = "stopped"
		case "NOCARRIER":
			cl.Status = "searching"
		case "PREINIT", "CARRIER":
			if cl.L4 == nil && cl.L6 == nil {
				cl.Status = "searching"
			}
		}
	}
	c.save()
	c.mu.Unlock()
	if changed {
		c.rt.Kick("dhcp-client " + key + " " + strings.ToLower(reason))
	}
}

func (c *Clients) hook4(cl *Client, reason string, env map[string]string, now time.Time) bool {
	switch reason {
	case "BOUND", "RENEW", "REBIND", "REBOOT", "TIMEOUT", "STATIC":
		l, err := ParseLease4(env, now)
		if err != nil {
			cl.LastFailure = err.Error()
			return false
		}
		old := cl.L4
		if old != nil && now.Before(old.End()) && old.Address == l.Address {
			l.Start, l.Renewals = old.Start, old.Renewals
			if reason == "RENEW" || reason == "REBIND" {
				l.Renewals++
				cl.LastRenew = now
				c.event(cl, slog.LevelDebug, "lease-renewed", "address", l.Address.Addr(), "lease-time", dur(time.Duration(l.LeaseTime)*time.Second))
			}
			if n := len(cl.History4); n > 0 && cl.History4[n-1].Ended.IsZero() {
				h := &cl.History4[n-1]
				h.Renewals, h.LeaseTime, h.Gateway, h.Server = l.Renewals, l.LeaseTime, joinAddrs(l.Routers), l.Server
			}
		} else {
			if old != nil && now.Before(old.End()) {
				c.end4(cl, now, "address changed")
				c.event(cl, slog.LevelWarn, "address-changed", "old", old.Address.Addr(), "new", l.Address.Addr())
			}
			down := time.Duration(0)
			if !cl.DownSince.IsZero() {
				down = now.Sub(cl.DownSince)
			}
			c.event(cl, slog.LevelInfo, "lease-acquired", "address", l.Address.Addr(), "gateway", joinAddrs(l.Routers), "server", l.Server,
				"lease-time", dur(time.Duration(l.LeaseTime)*time.Second), "down-for", dur(down))
			cl.History4 = appendLimited4(cl.History4, History4{Interface: cl.Iface, Acquired: now, DownBefore: down, Address: l.Address.String(),
				Gateway: joinAddrs(l.Routers), Server: l.Server, LeaseTime: l.LeaseTime})
		}
		cl.L4 = l
		cl.Status, cl.RenewFailures, cl.DownSince, cl.Attempts, cl.Releasing = "bound", 0, time.Time{}, 0, false
		return true
	case "EXPIRE":
		return c.expire4(cl, now, "no answer to renew or rebind")
	case "NAK":
		srv := nakServer(cl, env)
		cl.LastFailure = "NAK from " + srv
		c.event(cl, slog.LevelWarn, "lease-nak", "server", srv, "message", firstOf(env["new_dhcp_message"], env["old_dhcp_message"]))
		if cl.L4 != nil {
			c.end4(cl, now, "refused")
			cl.L4 = nil
			cl.DownSince = now
			cl.Status = "searching"
			return true
		}
	case "RELEASE":
		if cl.L4 != nil {
			c.event(cl, slog.LevelInfo, "lease-released", "address", cl.L4.Address.Addr())
			c.end4(cl, now, "released")
			cl.L4 = nil
			cl.DownSince = now
			cl.Status = "searching"
			return true
		}
	case "STOP", "STOPPED", "DEPARTED":
		// Stopping never releases, and the lease is kept: the address stays while it lasts.
		cl.Status = "stopped"
	case "FAIL":
		cl.LastFailure = "no offer"
		c.searching(cl, now)
	case "NOCARRIER":
		cl.Status = "searching"
	}
	return false
}

// nakServer is the server a NAK is put down to (A-5380). dhcpcd runs the hook for a NAK from
// dhcp_drop, which has already moved the lease to old_* and left no new_* behind, so the NAK's own
// server id is not in the environment: new_dhcp_server_identifier is used when a dhcpcd gives it,
// then the dropped lease's server (old_dhcp_server_identifier), then the lease the core held.
// Nothing found is said as unknown, not left empty.
func nakServer(cl *Client, env map[string]string) string {
	s := firstOf(env["new_dhcp_server_identifier"], env["old_dhcp_server_identifier"])
	if s == "" && cl.L4 != nil {
		s = cl.L4.Server
	}
	if s == "" {
		return "unknown"
	}
	return s
}

func firstOf(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

func (c *Clients) searching(cl *Client, now time.Time) {
	cl.Status = "searching"
	cl.Attempts++
	if now.Sub(cl.LastSearch) >= time.Minute {
		cl.LastSearch = now
		c.event(cl, slog.LevelInfo, "searching", "attempt", cl.Attempts)
	}
}

func (c *Clients) expire4(cl *Client, now time.Time, why string) bool {
	if cl.L4 == nil {
		return false
	}
	c.event(cl, slog.LevelError, "lease-expired", "address", cl.L4.Address.Addr(), "held-for", dur(now.Sub(cl.L4.Start)), "reason", why)
	c.end4(cl, now, "expired, couldn't renew")
	cl.L4 = nil
	cl.LastFailure = why
	cl.DownSince = now
	c.searching(cl, now)
	return true
}

func (c *Clients) end4(cl *Client, now time.Time, why string) {
	if n := len(cl.History4); n > 0 && cl.History4[n-1].Ended.IsZero() {
		cl.History4[n-1].Ended, cl.History4[n-1].EndReason = now, why
	}
}

func (c *Clients) end6(cl *Client, now time.Time, why string) {
	if n := len(cl.History6); n > 0 && cl.History6[n-1].Ended.IsZero() {
		cl.History6[n-1].Ended, cl.History6[n-1].EndReason = now, why
	}
}

func appendLimited4(h []History4, r History4) []History4 {
	h = append(h, r)
	if len(h) > HistoryLimit {
		h = h[len(h)-HistoryLimit:]
	}
	return h
}

func appendLimited6(h []History6, r History6) []History6 {
	h = append(h, r)
	if len(h) > HistoryLimit {
		h = h[len(h)-HistoryLimit:]
	}
	return h
}

func joinAddrs(a []netip.Addr) string {
	var s []string
	for _, x := range a {
		s = append(s, x.String())
	}
	return strings.Join(s, " ")
}

func (c *Clients) hook6(cl *Client, reason string, env map[string]string, now time.Time) bool {
	switch reason {
	case "BOUND6", "RENEW6", "REBIND6", "REBOOT6", "INFORM6", "TIMEOUT6":
		l, err := ParseLease6(env, now)
		if err == nil {
			// A server on the WAN segment is not trusted with the box's own prefixes (A-2012).
			var why []string
			minLen, maxLen := c.delegLimits(cl.Key)
			peers := Peers{Prefixes: c.peersFor(cl.Key, now)}
			c.kernelView(cl, l, now, &peers)
			l, why = Accepted6Among(l, minLen, maxLen, c.lanFor(cl.Key, now), c.lanFor(cl.Key, now), peers)
			c.refused6[cl.Key] = why
			if len(why) > 0 {
				c.event(cl, slog.LevelWarn, "reply-refused", "why", strings.Join(why, "; "))
			}
			if !l.Addr.IsValid() && !l.Prefix.IsValid() {
				err = fmt.Errorf("nothing in the reply could be used: %s", strings.Join(why, "; "))
			}
		}
		if err != nil {
			cl.LastFailure = err.Error()
			if reason != "INFORM6" {
				c.event(cl, slog.LevelWarn, "no-prefix-available", "code", cl.LastStatusCode, "message", err.Error())
			}
			return false
		}
		if d := colons(env["new_dhcp6_client_id"]); d != "" {
			c.rec.DUID = d
		}
		poolName := c.pools[cl.Key]
		old := cl.L6
		oldValid := old != nil && old.Prefix.IsValid() && now.Before(old.Bound.Add(time.Duration(old.VL)*time.Second))
		switch {
		case oldValid && l.Prefix == old.Prefix:
			l.Start, l.Renewals = old.Start, old.Renewals
			if reason == "RENEW6" || reason == "REBIND6" {
				l.Renewals++
				cl.LastRenew = now
				c.event(cl, slog.LevelDebug, "prefix-renewed", "prefix", l.Prefix, "valid-lifetime", dur(time.Duration(l.VL)*time.Second))
			}
			if n := len(cl.History6); n > 0 && cl.History6[n-1].Ended.IsZero() {
				h := &cl.History6[n-1]
				h.Renewals, h.T1, h.T2, h.VL, h.PL, h.ServerDUID = l.Renewals, l.T1, l.T2, l.VL, l.PL, l.ServerDUID
			}
		case oldValid && l.Prefix.IsValid():
			// The ISP replaced it: the old one is deprecated until its valid lifetime ends (A-104).
			_, until := old.PrefixEnds()
			cl.Previous = append(cl.Previous, pool.Old{Prefix: old.Prefix, Until: until})
			c.limitPrevious(cl, now)
			c.end6(cl, now, "replaced")
			c.event(cl, slog.LevelWarn, "prefix-changed", "old", old.Prefix, "new", l.Prefix, "pool", poolName)
			cl.History6 = appendLimited6(cl.History6, History6{Interface: cl.Iface, Prefix: l.Prefix.String(), Pool: poolName, Acquired: now,
				T1: l.T1, T2: l.T2, VL: l.VL, PL: l.PL, ServerDUID: l.ServerDUID})
		case l.Prefix.IsValid():
			c.event(cl, slog.LevelInfo, "prefix-delegated", "prefix", l.Prefix, "pool", poolName, "server", l.ServerDUID, "valid-lifetime", dur(time.Duration(l.VL)*time.Second))
			cl.History6 = appendLimited6(cl.History6, History6{Interface: cl.Iface, Prefix: l.Prefix.String(), Pool: poolName, Acquired: now,
				T1: l.T1, T2: l.T2, VL: l.VL, PL: l.PL, ServerDUID: l.ServerDUID})
		default:
			if oldValid {
				// A reply that brings no usable prefix leaves the held one as it is, with the lifetimes it
				// has: a failed read of the kernel's prefixes or a refusal must not take a delegation that
				// is still valid away at once, undeprecated.
				pEnd, vEnd := old.PrefixEnds()
				l.Prefix, l.PL, l.VL = old.Prefix, max(int64(pEnd.Sub(now)/time.Second), 0), int64(vEnd.Sub(now)/time.Second)
				c.event(cl, slog.LevelWarn, "prefix-kept", "prefix", old.Prefix, "why", "the reply brought no prefix that could be used")
			}
			if old != nil && old.Addr.IsValid() && old.Addr == l.Addr {
				l.Start, l.Renewals = old.Start, old.Renewals+1
				if reason == "RENEW6" || reason == "REBIND6" {
					c.event(cl, slog.LevelDebug, "lease-renewed", "address", l.Addr, "valid-lifetime", dur(time.Duration(l.AddrVL)*time.Second))
				}
			} else {
				c.event(cl, slog.LevelInfo, "lease-acquired", "address", l.Addr, "server", l.ServerDUID)
			}
		}
		// A Renew or Rebind the server answered with a usable reply is a renewal, whatever it held: an
		// address alone (IA_NA: only the delegation branch above said so, and an
		// address-only client's Renew was reported unanswered though its lifetimes were updated), a
		// delegation, or both; a replaced prefix too, which is said at warning above (A-5491).
		if (reason == "RENEW6" || reason == "REBIND6") && old != nil {
			cl.LastRenew = now
		}
		// A prefix that was here before, and has come back, isn't deprecated any more.
		cl.Previous = slicesDeleteFunc(cl.Previous, func(o pool.Old) bool { return o.Prefix == l.Prefix })
		cl.L6 = l
		cl.Status, cl.RenewFailures, cl.DownSince, cl.Attempts, cl.Releasing = "bound", 0, time.Time{}, 0, false
		return true
	case "EXPIRE6":
		if cl.L6 != nil && now.Before(cl.L6.End().Add(-5*time.Second)) {
			// dhcpcd drops a lease when its interface goes, as a PPP session's does on every
			// reconnect, with its lifetimes still running. It's kept, as across a cold start, until
			// it ends or the server says otherwise, so a reconnect doesn't renumber the LAN
			// (RFC 9096). Tick expires it at its own end.
			cl.Status, cl.LastFailure = "searching", "dhcpcd let the lease go as its interface went"
			c.event(cl, slog.LevelWarn, "lease-kept", "prefix", cl.L6.Prefix, "address", cl.L6.Addr, "expires-after", dur(cl.L6.End().Sub(now)))
			return true
		}
		return c.expire6(cl, now, "no answer to renew or rebind")
	case "RELEASE6":
		if cl.L6 != nil {
			c.event(cl, slog.LevelInfo, "lease-released", "address", cl.L6.Addr, "prefix", cl.L6.Prefix)
			c.end6(cl, now, "released")
			cl.L6 = nil
			cl.DownSince = now
			cl.Status = "searching"
			return true
		}
	case "STOP6", "STOPPED", "DEPARTED":
		cl.Status = "stopped"
	case "FAIL6":
		cl.LastFailure = "no reply"
		c.searching(cl, now)
	}
	return false
}

// MaxPreviousPrefixes is how many earlier delegations a client keeps deprecating, and MaxPreviousHold the
// longest each is kept, whatever valid lifetime the server gave it (A-2906). RFC 9096 expects one
// renumbering, perhaps two, and a deprecated prefix needs to stay only while hosts may still hold
// addresses in it. The server is not authenticated and sets both of the unbounded numbers.
const (
	MaxPreviousPrefixes = 4
	MaxPreviousHold     = 7 * 24 * time.Hour
)

// limitPrevious cuts a client's earlier delegations to the limits, the oldest first out, and says so.
func (c *Clients) limitPrevious(cl *Client, now time.Time) bool {
	changed := false
	for i := range cl.Previous {
		if ceil := now.Add(MaxPreviousHold); cl.Previous[i].Until.After(ceil) {
			cl.Previous[i].Until = ceil
			changed = true
		}
	}
	for len(cl.Previous) > MaxPreviousPrefixes {
		c.event(cl, slog.LevelWarn, "previous-prefix-dropped", "prefix", cl.Previous[0].Prefix, "kept", MaxPreviousPrefixes)
		cl.Previous = cl.Previous[1:]
		changed = true
	}
	return changed
}

func slicesDeleteFunc(s []pool.Old, del func(pool.Old) bool) []pool.Old {
	out := s[:0]
	for _, x := range s {
		if !del(x) {
			out = append(out, x)
		}
	}
	return out
}

func (c *Clients) expire6(cl *Client, now time.Time, why string) bool {
	if cl.L6 == nil {
		return false
	}
	if cl.L6.Prefix.IsValid() {
		c.event(cl, slog.LevelError, "prefix-expired", "prefix", cl.L6.Prefix, "held-for", dur(now.Sub(cl.L6.Start)))
	} else {
		c.event(cl, slog.LevelError, "lease-expired", "address", cl.L6.Addr, "held-for", dur(now.Sub(cl.L6.Start)), "reason", why)
	}
	c.end6(cl, now, "expired, couldn't renew")
	cl.L6 = nil
	cl.LastFailure = why
	cl.DownSince = now
	c.searching(cl, now)
	return true
}

// Tick runs the timers dhcpcd has no events for: a renewal time that passes with no renewal,
// rebinding, and a lease that runs out with nothing said. It reports whether anything the
// layer shows changed.
func (c *Clients) Tick(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	changed := false
	for _, cl := range c.rec.Clients {
		if l := cl.L4; l != nil {
			switch {
			case !now.Before(l.End()):
				changed = c.expire4(cl, now, "no answer to renew or rebind") || changed
			case !now.Before(l.RebindAt()) && !cl.RebindFor.Equal(l.Bound):
				cl.RebindFor, cl.Status = l.Bound, "rebinding"
				c.event(cl, slog.LevelWarn, "rebinding", "address", l.Address.Addr(), "expires-after", dur(l.End().Sub(now)))
				changed = true
			case !now.Before(l.RenewAt().Add(5*time.Second)) && !cl.FailedFor.Equal(l.Bound):
				cl.FailedFor, cl.Status = l.Bound, "renewing"
				cl.RenewFailures++
				cl.LastFailure = "no answer to renew"
				c.event(cl, slog.LevelWarn, "renew-failed", "address", l.Address.Addr(), "expires-after", dur(l.End().Sub(now)), "failures", cl.RenewFailures)
			}
		}
		if l := cl.L6; l != nil {
			switch {
			case !now.Before(l.End()):
				changed = c.expire6(cl, now, "no answer to renew or rebind") || changed
			case !now.Before(l.RebindAt()) && !cl.RebindFor.Equal(l.Bound):
				cl.RebindFor, cl.Status = l.Bound, "rebinding"
				c.event(cl, slog.LevelWarn, "rebinding", "prefix", l.Prefix, "address", l.Addr, "expires-after", dur(l.End().Sub(now)))
				changed = true // the pool isn't usable while rebinding
			case !now.Before(l.RenewAt().Add(5*time.Second)) && !cl.FailedFor.Equal(l.Bound):
				cl.FailedFor, cl.Status = l.Bound, "renewing"
				cl.RenewFailures++
				cl.LastFailure = "no answer to renew"
				c.event(cl, slog.LevelWarn, "renew-failed", "prefix", l.Prefix, "address", l.Addr, "expires-after", dur(l.End().Sub(now)), "failures", cl.RenewFailures)
			}
		}
		n := len(cl.Previous)
		cl.Previous = slicesDeleteFunc(cl.Previous, func(o pool.Old) bool { return !now.Before(o.Until) })
		if len(cl.Previous) != n {
			changed = true
		}
		if c.limitPrevious(cl, now) {
			changed = true
		}
	}
	if changed {
		c.save()
	}
	return changed
}

// SetHasDefault records whether interfaces have an IPv6 default route, and says if it changed.
func (c *Clients) SetHasDefault(m map[string]bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	same := len(m) == len(c.hasDefault)
	for k, v := range m {
		if c.hasDefault[k] != v {
			same = false
		}
	}
	c.hasDefault = m
	return !same
}

// LogLine takes one line of an instance's dhcpcd log, for what the hook doesn't carry.
var (
	replyFrom  = regexp.MustCompile(`(?:REPLY6|ADV|ADVERTISE) .*from (\S+)`)
	ackFrom    = regexp.MustCompile(`(?:acknowledged|offered) \S+ from (\S+)`)
	statusCode = regexp.MustCompile(`(NoAddrsAvail|NoBinding|NotOnLink|UseMulticast|NoPrefixAvail|UnspecFail|NoAddrsAvailable|NoPrefixAvailable)(.*)$`)
	nakLine    = regexp.MustCompile(`NAK:? (.*)`)
)

// LogLine reads one line of dhcpcd's log for its instance.
func (c *Clients) LogLine(key, line string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cl := c.client(key)
	switch {
	case replyFrom.MatchString(line):
		cl.ServerAddr = replyFrom.FindStringSubmatch(line)[1]
	case ackFrom.MatchString(line):
		cl.ServerAddr = ackFrom.FindStringSubmatch(line)[1]
	}
	if m := statusCode.FindStringSubmatch(line); m != nil {
		cl.LastStatusCode = strings.TrimSpace(m[1] + m[2])
		cl.LastFailure = "the server said " + cl.LastStatusCode
	}
	if m := nakLine.FindStringSubmatch(line); m != nil {
		cl.LastFailure = "NAK: " + m[1]
	}
}

// Offsets and SetOffset keep how far each instance's log has been read.
func (c *Clients) Offset(key string) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.client(key).LogOffset
}

// SetOffset records how far a log has been read.
func (c *Clients) SetOffset(key string, off int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.client(key).LogOffset = off
}

// DUID is the box's DUID as kept.
func (c *Clients) DUID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rec.DUID
}

// SetDUID records the DUID dhcpcd made, the first time.
func (c *Clients) SetDUID(d string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rec.DUID == "" && d != "" {
		c.rec.DUID = d
		c.save()
	}
}

// Releasing marks a client whose lease the release action is about to give up.
func (c *Clients) Releasing(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.client(key).Releasing = true
}

// Snapshot copies one client's state, for status.
func (c *Clients) Snapshot(key string) (Client, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cl, ok := c.rec.Clients[key]
	if !ok {
		return Client{}, false
	}
	out := *cl
	return out, true
}

// Histories copies every client's histories.
func (c *Clients) Histories() ([]History4, []History6) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var h4 []History4
	var h6 []History6
	for _, cl := range c.rec.Clients {
		h4 = append(h4, cl.History4...)
		h6 = append(h6, cl.History6...)
	}
	sort.Slice(h4, func(i, j int) bool { return h4[i].Acquired.Before(h4[j].Acquired) })
	sort.Slice(h6, func(i, j int) bool { return h6[i].Acquired.Before(h6[j].Acquired) })
	return h4, h6
}

// routingCheckPath is /routing/check, whose gateway=dhcp a lease fills in.
const routingCheckPath = "/routing/check"

// effective is a view of a config with its defaults, for the layer.
func (c *Clients) effective(cfg *schema.Config) *schema.Effective {
	return &schema.Effective{Registry: c.rt.Registry(), Config: cfg}
}

// The runtime finds a feeder by a type assertion, so a changed signature would leave the pools
// unfed with no error: these hold it at compile time.
var (
	_ wan.Contributor = (*Clients)(nil)
	_ wan.Feeder      = (*Clients)(nil)
)

// Contribute implements wan.Contributor: each client's lease as rows. It changes no lease, and keeps
// what it learns from the config (the facts a lease event is checked against, what was refused, the
// pools) only for the running config's build: a dry run, a lockout check or a view builds the layer
// too (A-3612). A lease of a client that went is dropped where its dhcpcd is stopped.
func (c *Clients) Contribute(b *wan.Build) {
	e := c.effective(b.Config)
	c.mu.Lock()
	defer c.mu.Unlock()
	var rows []LayerRow
	f := learnFacts(e, b.Config)
	pcs := wan.Pieces(b.Config, b.IDs, b.Pools)
	for _, pc := range pcs {
		if pc.Addr.IsValid() {
			f.pieces = append(f.pieces, pc.Addr)
		}
	}
	own := c.ownPrefixesWith(b.Config, b.Now, "", f.pieces)
	for _, pc := range pcs {
		if pc.Addr.IsValid() {
			f.cfgIface[pc.Addr.Masked()] = pc.Iface
		}
	}
	refused := map[string][]string{}
	for _, r := range e.Rows(dschema.DHCP4ClientPath) {
		if !r.Enabled() {
			continue
		}
		key := Key(r.Get("interface").Str(), 4)
		if cl := c.rec.Clients[key]; cl != nil {
			lr, why := Rows4(r, cl.L4, b.Now, c.staticPrefixes(b.Config, f.pieces), c.leasedPrefixes(b.Now, key, true), portPrefixes(b.Config, pcs, r.Get("interface").Str()))
			rows = append(rows, lr...)
			refused[key] = append(refused[key], why...)
			if cl.L4 != nil && b.Now.Before(cl.L4.End()) {
				pr, why := PeerRows(r, 4, cl.L4.DNS, cl.L4.NTP, own)
				rows = append(rows, pr...)
				refused[key] = append(refused[key], why...)
			}
		}
	}
	pools := map[string]string{}
	for _, r := range e.Rows(dschema.DHCP6ClientPath) {
		key := Key(r.Get("interface").Str(), 6)
		pools[key] = r.Get("pool-name").Str()
		if !r.Enabled() {
			continue
		}
		if cl := c.rec.Clients[key]; cl != nil {
			l6, why6 := c.resweep6(cl, b.Now, f, b.Running)
			if why6 == nil {
				why6 = c.refused6[key]
			}
			refused[key] = append(refused[key], why6...)
			rows = append(rows, Rows6(r, l6, b.Now)...)
			if l6 != nil && b.Now.Before(l6.End()) {
				pr, why := PeerRows(r, 6, l6.DNS, l6.NTP, own)
				rows = append(rows, pr...)
				refused[key] = append(refused[key], why...)
			}
		}
	}
	for _, lr := range rows {
		b.Row(lr.Path, lr.ID, lr.Owner, lr.Fields)
	}
	// A check with gateway=dhcp follows its interface's lease's router (A-1749). With no lease it keeps
	// the word, which netdev takes as a path with no way out, so the check is down, not probing by
	// the route it controls.
	for _, cr := range e.Rows(routingCheckPath) {
		if !cr.Get("gateway").IsWord("dhcp") {
			continue
		}
		iface := cr.Get("source-interface").Str()
		cl := c.rec.Clients[Key(iface, 4)]
		if iface == "" || cl == nil {
			continue
		}
		if gw, ok := LeaseRouter(cl.L4, b.Now, own); ok {
			b.Set(routingCheckPath, cr.ID, Owner(dschema.DHCP4ClientPath, iface), "gateway", gw.String())
		}
	}
	// use-peer-mtu: option 26 over the interface's own row's mtu, inside what the kernel will take
	// for the interface (A-2905). A value outside is left out and said in the client's refused list: it
	// came from the network, and must never be able to fail a commit's apply or take IPv6 away.
	for _, r := range e.Rows(dschema.DHCP4ClientPath) {
		if !r.Enabled() || !r.Get("use-peer-mtu").Bool() {
			continue
		}
		iface := r.Get("interface").Str()
		key := Key(iface, 4)
		cl := c.rec.Clients[key]
		if cl == nil || cl.L4 == nil || !b.Now.Before(cl.L4.End()) {
			continue
		}
		mtu := int(atoi(cl.L4.Options["interface_mtu"]))
		if mtu == 0 {
			continue // the server sent none
		}
		path, id, ok := InterfaceRow(b.Config, iface)
		if !ok {
			continue
		}
		if why := c.peerMTUFault(e, b.Config, path, id, iface, mtu); why != "" {
			refused[key] = append(refused[key], why)
			continue
		}
		b.Set(path, id, Owner(dschema.DHCP4ClientPath, iface), "mtu", mtu)
	}
	if b.Running {
		c.setFacts(f)
		c.pieces = f.pieces
		c.refused = refused
		c.pools = pools
	}
}

// Leased is the clients with a lease on record, for the plan: a client that went keeps none.
func (c *Clients) Leased() map[string]bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]bool{}
	for key, cl := range c.rec.Clients {
		if cl.L4 != nil || cl.L6 != nil {
			out[key] = true
		}
	}
	return out
}

// Drop drops the lease of a client that was removed or disabled, where the running config's apply
// stops its dhcpcd (or finds it stopped): the lease would otherwise count as an address the box has for
// ever, in every check that reads the box's own prefixes, and its history row would stay open. The row
// ends with the reason, and the history stays to be read (A-3612). It is never done while a layer is
// built, as that may be for a candidate (A-3612), nor for a client held by HA's active-only
// list or a trigger, whose lease stays until its own end (A-3612).
func (c *Clients) Drop(key string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cl := c.rec.Clients[key]
	if cl == nil || cl.L4 == nil && cl.L6 == nil {
		return
	}
	why := "the client was removed or disabled"
	if cl.L4 != nil {
		c.event(cl, slog.LevelInfo, "lease-dropped", "address", cl.L4.Address.Addr(), "reason", why)
		c.end4(cl, now, why)
		cl.L4 = nil
	}
	if cl.L6 != nil {
		c.event(cl, slog.LevelInfo, "lease-dropped", "prefix", cl.L6.Prefix, "reason", why)
		c.end6(cl, now, why)
		cl.L6 = nil
	}
	cl.Status, cl.RenewFailures, cl.DownSince = "stopped", 0, time.Time{}
	c.save()
}

// peerMTUFault says why option 26's MTU may not be put on an interface, or "". The bounds are the ones
// the kernel applies, so a value that passes here can be written: a port takes up to its driver's
// maximum, a VLAN up to its parent's MTU (the kernel reports 65535 for it and refuses the write), and
// an interface with IPv6 (every one, unless its settings turn it off) loses it under 1280.
func (c *Clients) peerMTUFault(e *schema.Effective, cfg *schema.Config, path, id, iface string, mtu int) string {
	if mtu < 576 {
		return fmt.Sprintf("option 26 gives an MTU of %d, under the 576 RFC 2132 allows", mtu)
	}
	max, known := 0, false
	if path == "/interface/vlan" {
		if row, ok := e.Row(path, id); ok {
			max, known = c.parentMTU(e, cfg, row.Get("parent").Str())
		}
	} else if c.links != nil {
		if _, m, ok := c.links(iface); ok {
			max, known = m, true
			if m == 0 {
				max = 65535 // the driver sets no maximum
			}
		}
	}
	if !known {
		return fmt.Sprintf("option 26 gives an MTU of %d, and what %s takes is not known yet", mtu, iface)
	}
	if mtu > max {
		return fmt.Sprintf("option 26 gives an MTU of %d, above the %d %s can take", mtu, max, iface)
	}
	if mtu < 1280 {
		// Every VLAN on the interface, at any depth, follows the clamp down, so each
		// would lose its IPv6 too.
		if on := c.ipv6On(cfg, iface, 0); on != "" {
			if on == iface {
				return fmt.Sprintf("option 26 gives an MTU of %d, under the 1280 IPv6 needs, and IPv6 is not turned off for %s", mtu, iface)
			}
			return fmt.Sprintf("option 26 gives an MTU of %d, under the 1280 IPv6 needs, and %s on %s follows it down with IPv6 not turned off", mtu, on, iface)
		}
	}
	return ""
}

// parentMTU is the MTU a VLAN's parent will have: the config's own, as it is what the pass applies, and
// the kernel's now where the row says auto or there is none.
func (c *Clients) parentMTU(e *schema.Effective, cfg *schema.Config, parent string) (int, bool) {
	if p, pid, ok := InterfaceRow(cfg, parent); ok {
		if row, ok := e.Row(p, pid); ok {
			m := row.Get("mtu")
			n := 0
			if !m.IsWord("auto") && !m.IsZero() {
				n = int(m.Int())
			}
			if l2 := row.Get("l2mtu"); p == "/interface/ethernet" && !l2.IsZero() && !l2.IsWord("auto") && int(l2.Int()) > n {
				n = int(l2.Int())
			}
			if n > 0 {
				return n, true
			}
		}
	}
	if c.links != nil {
		if m, _, ok := c.links(parent); ok {
			return m, true
		}
	}
	return 0, false
}

// ipv6Off says whether the interface's own settings turn IPv6 off. Anything else leaves IPv6 on it,
// if only the link-local address that routing adjacencies, router advertisements and neighbour
// discovery need, and the kernel takes that away from an interface whose MTU goes under 1280. So IPv6 is
// not inferred from addresses or clients: it is assumed unless the settings say it is off.
func (c *Clients) ipv6Off(cfg *schema.Config, iface string) bool {
	for _, r := range cfg.Rows(ipfam.SettingsIf6) {
		if !r.Get("disabled").Bool() && r.Get("interface").Str() == iface && r.Get("disable-ipv6").Bool() {
			return true
		}
	}
	return false
}

// ipv6On is the name of the first interface among iface and the VLANs stacked on it, at any depth, whose
// settings leave IPv6 on, or "".
func (c *Clients) ipv6On(cfg *schema.Config, iface string, depth int) string {
	if !c.ipv6Off(cfg, iface) {
		return iface
	}
	if depth > 8 {
		return ""
	}
	for _, r := range cfg.Rows("/interface/vlan") {
		if r.Get("parent").Str() != iface || r.Get("disabled").Bool() {
			continue
		}
		if on := c.ipv6On(cfg, r.Get("name").Str(), depth+1); on != "" {
			return on
		}
	}
	return ""
}

// SetLinkLimits gives the clients the reader of an interface's MTU and the most the kernel takes for it.
func (c *Clients) SetLinkLimits(f func(iface string) (mtu, max int, ok bool)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.links = f
}

// ownPrefixes are the addresses the box has apart from what one lease gives: the configured ones,
// and every client's leased address, so no lease can route over another's or a server stand in
// for the box.
func (c *Clients) ownPrefixes(cfg *schema.Config, now time.Time) []netip.Prefix {
	return c.ownPrefixesWith(cfg, now, "", c.pieces)
}

// ownPrefixesWith is ownPrefixes with the pool pieces of the build it is for, and without the lease
// of the client key.
func (c *Clients) ownPrefixesWith(cfg *schema.Config, now time.Time, skip string, pieces []netip.Prefix) []netip.Prefix {
	return append(c.staticPrefixes(cfg, pieces), c.leasedPrefixes(now, skip, false)...)
}

// staticPrefixes are the prefixes the box has whatever its leases are: the configured addresses and the
// pool pieces. A lease's own subnet is compared with these alone (A-1160).
func (c *Clients) staticPrefixes(cfg *schema.Config, pieces []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range ipfam.Addresses(cfg) {
		// A row taken from a prefix pool holds its host part in the config, which is not an address the
		// box has: the address its piece gives is (LIVEADDR-READERS-1).
		if a.Get("disabled").Bool() || a.Get("from-pool").Str() != "" {
			continue
		}
		if p, err := netip.ParsePrefix(a.Get("address").Str()); err == nil {
			out = append(out, p)
		}
	}
	return append(out, pieces...)
}

// portPrefixes are the static addresses and pool pieces on one interface, written as staticPrefixes
// writes them, for telling an overlap on a lease's own port from one elsewhere (A-3339).
func portPrefixes(cfg *schema.Config, pcs []wan.Piece, iface string) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range ipfam.Addresses(cfg) {
		if a.Get("disabled").Bool() || a.Get("from-pool").Str() != "" || a.Get("interface").Str() != iface {
			continue
		}
		if p, err := netip.ParsePrefix(a.Get("address").Str()); err == nil {
			out = append(out, p)
		}
	}
	for _, pc := range pcs {
		if pc.Addr.IsValid() && pc.Iface == iface {
			out = append(out, pc.Addr)
		}
	}
	return out
}

// leasedPrefixes are the addresses the clients other than skip hold, with their masks or, with host,
// as host prefixes. The caller holds c.mu.
func (c *Clients) leasedPrefixes(now time.Time, skip string, host bool) []netip.Prefix {
	var out []netip.Prefix
	for k, cl := range c.rec.Clients {
		if k == skip {
			continue
		}
		if cl.L4 != nil && now.Before(cl.L4.End()) {
			a := cl.L4.Address
			if host {
				a = netip.PrefixFrom(a.Addr(), 32)
			}
			out = append(out, a)
		}
		if cl.L6 != nil && cl.L6.Addr.IsValid() {
			out = append(out, netip.PrefixFrom(cl.L6.Addr, 128))
		}
	}
	return out
}

// facts are what the checks on a reply need from a config: the box's own prefixes, the interface each
// is on, each DHCPv6 client's accepted delegation lengths, and the pool pieces. A build works them out
// for its own config; only the running config's are kept, for the lease events between passes (A-3612).
type facts struct {
	cfgLAN   []netip.Prefix
	cfgIface map[netip.Prefix]string
	delegLen map[string][2]int
	pieces   []netip.Prefix
}

// learn keeps the facts of the running config. The caller holds c.mu.
func (c *Clients) learn(e *schema.Effective, cfg *schema.Config) {
	c.setFacts(learnFacts(e, cfg))
}

// setFacts keeps a running build's facts. The caller holds c.mu.
func (c *Clients) setFacts(f facts) {
	c.cfgLAN, c.cfgIface, c.delegLen = f.cfgLAN, f.cfgIface, f.delegLen
}

// learnFacts takes from the config what the checks on a reply need. Pure.
func learnFacts(e *schema.Effective, cfg *schema.Config) facts {
	f := facts{cfgIface: map[netip.Prefix]string{}, delegLen: map[string][2]int{}}
	for _, a := range ipfam.Addresses(cfg) {
		if a.Get("disabled").Bool() || a.Get("from-pool").Str() != "" {
			continue // a pool row's host part is no prefix the box has; its piece is held by the delegation itself
		}
		if p, err := netip.ParsePrefix(a.Get("address").Str()); err == nil {
			f.cfgLAN = append(f.cfgLAN, p)
			f.cfgIface[p.Masked()] = a.Get("interface").Str()
		}
	}
	// The destinations of the static routes, but a default route: the box routes those networks
	// to somewhere else, and a delegation over one would cut them off. A WireGuard
	// peer's allowed addresses install no route and are not in this list.
	for _, r := range cfg.Rows(ipfam.Route6) {
		if r.Get("disabled").Bool() {
			continue
		}
		if p, err := netip.ParsePrefix(r.Get("dst-address").Str()); err == nil && p.Addr().Is6() && p.Bits() > 0 {
			f.cfgLAN = append(f.cfgLAN, p)
		}
	}
	for _, r := range e.Rows(dschema.DHCP6ClientPath) {
		f.delegLen[Key(r.Get("interface").Str(), 6)] = [2]int{int(r.Get("delegation-min-length").Int()), int(r.Get("delegation-max-length").Int())}
	}
	return f
}

func (c *Clients) delegLimits(key string) (int, int) {
	return delegLimitsIn(c.delegLen, key)
}

func delegLimitsIn(m map[string][2]int, key string) (int, int) {
	if d, ok := m[key]; ok {
		return d[0], d[1]
	}
	return DefaultDelegationMin, DefaultDelegationMax
}

// lanFor are the prefixes a delegation to client key may not overlap at all: the config's addresses
// and the destinations of its static routes (networks behind an internal router or a tunnel), and
// every other client's address, while that client's lease is current.
func (c *Clients) lanFor(key string, now time.Time) []netip.Prefix {
	return c.lanForIn(c.cfgLAN, key, now)
}

// lanForIn is lanFor with a build's own prefixes.
func (c *Clients) lanForIn(cfgLAN []netip.Prefix, key string, now time.Time) []netip.Prefix {
	out := append([]netip.Prefix(nil), cfgLAN...)
	for k, cl := range c.rec.Clients {
		if k == key {
			continue
		}
		if cl.L6 != nil && cl.L6.Addr.IsValid() && now.Before(cl.L6.End()) {
			out = append(out, netip.PrefixFrom(cl.L6.Addr, 128))
		}
		if cl.L4 != nil && now.Before(cl.L4.End()) {
			out = append(out, cl.L4.Address)
		}
	}
	return out
}

// peersFor are the other clients' delegations that are current, weighed by length against a new
// one rather than refusing it outright.
func (c *Clients) peersFor(key string, now time.Time) []netip.Prefix {
	var out []netip.Prefix
	for k, cl := range c.rec.Clients {
		if k != key && cl.L6 != nil && cl.L6.Prefix.IsValid() && now.Before(cl.L6.End()) {
			out = append(out, cl.L6.Prefix)
		}
	}
	return out
}

// kernelView adds to peers what the kernel holds, when the reply's delegation is not the one already
// held. A renewal of the held delegation is not read against the kernel: its routes are the box's own,
// it is the most frequent lease event, and what the box already took is not disturbed (A-2440). The
// read is the route reader's kept one, so it dumps the kernel's IPv6 table only when a route message
// has come since the last, not on each lease event.
func (c *Clients) kernelView(cl *Client, l *Lease6, now time.Time, peers *Peers) {
	if c.kernel == nil || !l.Prefix.IsValid() {
		return
	}
	if old := cl.L6; old != nil && old.Prefix == l.Prefix && now.Before(old.Bound.Add(time.Duration(old.VL)*time.Second)) {
		return
	}
	if old := cl.L6; old != nil && old.Prefix.IsValid() && now.Before(old.End()) {
		peers.Mine = append(peers.Mine, old.Prefix)
	}
	for _, o := range cl.Previous {
		if now.Before(o.Until) {
			peers.Mine = append(peers.Mine, o.Prefix)
		}
	}
	peers.Kernel, peers.KernelErr = c.kernel()
}

// SetKernel gives the clients the reader of the prefixes the kernel holds.
func (c *Clients) SetKernel(f func() ([]KernelPrefix, error)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.kernel = f
}

// resweep6 puts a lease already held through the checks again, as the config may have changed
// under it: a delegation that now overlaps an address the box was given, or is shorter than another
// client's delegation that overlaps it, is dropped. It gives the lease as the build's config leaves it,
// and why, nil when nothing was refused. The lease on record changes only with keep, for the running
// config's build: a candidate's static route must not take a running delegation away (A-3612).
func (c *Clients) resweep6(cl *Client, now time.Time, f facts, keep bool) (*Lease6, []string) {
	if cl.L6 == nil || !cl.L6.Prefix.IsValid() {
		return cl.L6, nil
	}
	minLen, maxLen := delegLimitsIn(f.delegLen, cl.Key)
	nl, why := Accepted6Among(cl.L6, minLen, maxLen, c.lanForIn(f.cfgLAN, cl.Key, now), nil, Peers{Prefixes: c.peersFor(cl.Key, now), Held: true})
	if nl.Prefix.IsValid() {
		return cl.L6, nil
	}
	if keep {
		cl.L6 = nl
		c.refused6[cl.Key] = why
		c.event(cl, slog.LevelWarn, "reply-refused", "why", strings.Join(why, "; "))
	}
	return nl, why
}

// Refused is what one client's lease offered that the policy left out, and why.
func (c *Clients) Refused(key string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string{}, c.refused[key]...)
}

// InterfaceRow finds the row that configures an interface, of a type with an mtu.
func InterfaceRow(c *schema.Config, iface string) (path, id string, ok bool) {
	for _, p := range []string{"/interface/ethernet", "/interface/vlan", "/interface/bridge", "/interface/bond", "/interface/veth", "/interface/usb-tether"} {
		for _, r := range c.Rows(p) {
			name := r.Get("name").Str()
			if name == "" {
				name = r.Get("default-name").Str()
			}
			if name == iface {
				return p, r.ID, true
			}
		}
	}
	return "", "", false
}

// Feeds implements wan.Feeder: each DHCPv6 client's delegation, for the pool it names. A pool
// whose client has no delegation now still lists what it held before, so it's deprecated.
func (c *Clients) Feeds(cfg *schema.Config, now time.Time, running bool) []pool.Pool {
	e := c.effective(cfg)
	c.mu.Lock()
	defer c.mu.Unlock()
	f := learnFacts(e, cfg)
	if running {
		c.setFacts(f)
	}
	l6 := map[string]*Lease6{}
	for _, r := range e.Rows(dschema.DHCP6ClientPath) {
		key := Key(r.Get("interface").Str(), 6)
		if cl := c.rec.Clients[key]; cl != nil {
			l6[key], _ = c.resweep6(cl, now, f, running)
		}
	}
	var out []pool.Pool
	for _, r := range e.Rows(dschema.DHCP6ClientPath) {
		name := r.Get("pool-name").Str()
		if name == "" {
			continue
		}
		iface := r.Get("interface").Str()
		cl := c.rec.Clients[Key(iface, 6)]
		p := pool.Pool{Name: name, FedBy: dschema.DHCP6ClientPath + " on " + iface, Usable: true}
		if cl == nil {
			out = append(out, p)
			continue
		}
		for _, o := range cl.Previous {
			if now.Before(o.Until) {
				p.Previous = append(p.Previous, o)
			}
		}
		if l := l6[Key(iface, 6)]; r.Enabled() && l != nil && l.Prefix.IsValid() {
			pref, valid := l.PrefixEnds()
			if now.Before(valid) {
				p.Prefix, p.Preferred, p.Valid, p.ChangedAt = l.Prefix, pref, valid, l.Start
				p.Usable = cl.Status != "rebinding" && c.hasDefault[iface]
			}
		}
		out = append(out, p)
	}
	return out
}

// PrefixOn is the prefix delegated on an interface now, for a PPP session's history.
func (c *Clients) PrefixOn(iface string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cl := c.rec.Clients[Key(iface, 6)]; cl != nil && cl.L6 != nil && cl.L6.Prefix.IsValid() {
		return cl.L6.Prefix.String()
	}
	return ""
}
