package web

import (
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// SourceKey is the address a limit counts a source by: IPv4 and IPv4-mapped IPv6 as the IPv4
// address, any other IPv6 by its first v6bits bits, so one /64 is one source and a host cannot
// dodge a limit by moving within its prefix (A-1533).
func SourceKey(a netip.Addr, v6bits int) string {
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a.String()
	}
	if v6bits <= 0 || v6bits > 128 {
		v6bits = 64
	}
	p, err := a.Prefix(v6bits)
	if err != nil {
		return a.String()
	}
	return p.String()
}

// RemoteSource is the peer address of a connection or a request's RemoteAddr, unmapped. A link-local
// address keeps its zone, which a token's allowed-from can name; a limit's key drops it.
func RemoteSource(addr string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// Counters count what the web process refused, since it started.
type Counters struct {
	Host, Origin, CSRF, Rate, Conns, Handshake, Token atomic.Int64
	// WebSvc and APISvc count, for each service, the refusals its own limits made (A-1565): over its
	// login-rate, and over its connection limits. The totals above count them too.
	WebSvc, APISvc ServiceCounters
}

// ServiceCounters are one service's own refusals.
type ServiceCounters struct {
	Rate, Conns atomic.Int64
}

// For is a service's own counters.
func (c *Counters) For(svc string) *ServiceCounters {
	if svc == "api" {
		return &c.APISvc
	}
	return &c.WebSvc
}

// rate counts a refusal over a service's login-rate.
func (c *Counters) rate(svc string) { c.Rate.Add(1); c.For(svc).Rate.Add(1) }

// conns counts a refusal over a service's connection limits.
func (c *Counters) conns(svc string) { c.Conns.Add(1); c.For(svc).Conns.Add(1) }

// Snapshot is the counters as the status field shows them.
func (c *Counters) Snapshot() map[string]int64 {
	return map[string]int64{"host": c.Host.Load(), "origin": c.Origin.Load(), "csrf": c.CSRF.Load(), "rate": c.Rate.Load(),
		"connection-limit": c.Conns.Load(), "handshake": c.Handshake.Load(), "bad-token": c.Token.Load()}
}

// Services is each service's own counters, as the report carries them.
func (c *Counters) Services() map[string]map[string]int64 {
	out := map[string]map[string]int64{}
	for _, svc := range []string{"web", "api"} {
		s := c.For(svc)
		out[svc] = map[string]int64{"rate": s.Rate.Load(), "connection-limit": s.Conns.Load()}
	}
	return out
}

// ConnLimits are the open-connection caps.
type ConnLimits struct {
	Max       int
	PerSource int
	IPv6Bits  int
}

// limitListener caps open connections, in all and per source, at accept and before any TLS, so a
// flood of half-open handshakes cannot use the process up. A refused connection is closed and counted.
type limitListener struct {
	net.Listener
	*connTable
	limits   func() ConnLimits
	counters *Counters
	// svc is the service a socket only one service uses is counted for at accept; empty for a socket both
	// share, whose connections are counted for a service by Claim, when they first carry a request for it.
	svc string
}

// connTable is the count of open connections, in all and per source. The sockets of one service share one, so
// a service listening on both families holds at most its max-connections in all, not that for each socket
// (A-5742).
type connTable struct {
	mu    sync.Mutex
	total int
	per   map[string]int
	// svcTotal and svcPer count, on a shared socket, the connections that have carried a request for each
	// service, in all (by service) and per source (by service and source key) (A-1565).
	svcTotal map[string]int
	svcPer   map[string]int
}

func newConnTable() *connTable {
	return &connTable{per: map[string]int{}, svcTotal: map[string]int{}, svcPer: map[string]int{}}
}

// LimitListener wraps l with the limits, read afresh at each accept so a changed setting applies.
func LimitListener(l net.Listener, limits func() ConnLimits, c *Counters) net.Listener {
	return serviceLimitListener(l, limits, c, "web")
}

// serviceLimitListener is LimitListener for a socket of one service ("web" or "api"), or of both ("").
func serviceLimitListener(l net.Listener, limits func() ConnLimits, c *Counters, svc string) net.Listener {
	return sharedLimitListener(l, limits, c, svc, newConnTable())
}

// sharedLimitListener is serviceLimitListener counting in t, which the other sockets of the service share.
func sharedLimitListener(l net.Listener, limits func() ConnLimits, c *Counters, svc string, t *connTable) net.Listener {
	return &limitListener{Listener: l, connTable: t, limits: limits, counters: c, svc: svc}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		lim := l.limits()
		key := ""
		if a, ok := RemoteSource(c.RemoteAddr().String()); ok {
			key = SourceKey(a, lim.IPv6Bits)
		}
		l.mu.Lock()
		if (lim.Max > 0 && l.total >= lim.Max) || (lim.PerSource > 0 && l.per[key] >= lim.PerSource) {
			l.mu.Unlock()
			if l.counters != nil {
				if l.svc != "" {
					l.counters.conns(l.svc)
				} else {
					l.counters.Conns.Add(1) // a shared socket's cap is both services', so it is neither's own refusal
				}
			}
			c.Close()
			continue
		}
		l.total++
		l.per[key]++
		l.mu.Unlock()
		return &limitConn{Conn: c, l: l, key: key}, nil
	}
}

type limitConn struct {
	net.Conn
	l    *limitListener
	key  string
	once sync.Once
	// claims are the services this connection is counted for on a shared socket, and closed says it has
	// closed, so a claim made as it closes is not counted. Both under l.mu.
	claims []string
	closed bool
}

func (c *limitConn) Close() error {
	c.once.Do(func() {
		c.l.mu.Lock()
		c.l.total--
		if c.l.per[c.key]--; c.l.per[c.key] <= 0 {
			delete(c.l.per, c.key)
		}
		for _, svc := range c.claims {
			c.l.svcTotal[svc]--
			pk := svc + " " + c.key
			if c.l.svcPer[pk]--; c.l.svcPer[pk] <= 0 {
				delete(c.l.svcPer, pk)
			}
		}
		c.claims, c.closed = nil, true
		c.l.mu.Unlock()
	})
	return c.Conn.Close()
}

// Claim counts the connection for a service the first time it carries a request for that service, on a
// socket both services share, against that service's own limits (A-1565): its max-connections in all, and
// its per-source share. A socket of one service counts at accept, so a claim there always succeeds. False
// says the service's limits are full: the request is refused, and the connection is not counted for it.
func (c *limitConn) Claim(svc string, lim ConnLimits) bool {
	l := c.l
	if l.svc != "" {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if c.closed || slices.Contains(c.claims, svc) {
		return true
	}
	pk := svc + " " + c.key
	if (lim.Max > 0 && l.svcTotal[svc] >= lim.Max) || (lim.PerSource > 0 && l.svcPer[pk] >= lim.PerSource) {
		return false
	}
	l.svcTotal[svc]++
	l.svcPer[pk]++
	c.claims = append(c.claims, svc)
	return true
}

// claimer is a connection that can be counted for a service: limitConn, found under the TLS layer.
type claimer interface {
	Claim(svc string, lim ConnLimits) bool
}

// connClaimer finds the limitConn under a connection http.Server was given (a *tls.Conn for HTTPS).
func connClaimer(c net.Conn) claimer {
	for c != nil {
		if lc, ok := c.(*limitConn); ok {
			return lc
		}
		u, ok := c.(interface{ NetConn() net.Conn })
		if !ok {
			if w, ok2 := c.(interface{ Unwrap() net.Conn }); ok2 {
				c = w.Unwrap()
				continue
			}
			return nil
		}
		c = u.NetConn()
	}
	return nil
}

// Unwrap is the connection underneath, for the TLS layer and the peer address.
func (c *limitConn) Unwrap() net.Conn { return c.Conn }

// Rate limits failures per source per minute (A-1533): after limit failures in the last minute the
// next attempt is refused before anything is checked, so the cost of a password hash cannot be turned
// on the box by many guesses. It is not the lockout, which is per user and survives a restart.
type Rate struct {
	mu    sync.Mutex
	now   func() time.Time
	fails map[string][]time.Time
}

// NewRate makes a limiter. now is the clock.
func NewRate(now func() time.Time) *Rate {
	if now == nil {
		now = time.Now
	}
	return &Rate{now: now, fails: map[string][]time.Time{}}
}

const rateWindow = time.Minute

// maxRateSources bounds the table: past it, entries with no failure left in the window are dropped,
// and a source is refused rather than remembered if the table is still full.
const maxRateSources = 100000

// Blocked says whether a source has used its failures up.
func (r *Rate) Blocked(key string, limit int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prune(key)
	if limit > 0 && len(r.fails[key]) >= limit {
		return true
	}
	// A table that is still full after a sweep refuses a source it has no record of, as it says it does.
	if _, known := r.fails[key]; !known && len(r.fails) >= maxRateSources {
		r.sweep()
		return len(r.fails) >= maxRateSources
	}
	return false
}

// sweep drops the entries with no failure left in the window.
func (r *Rate) sweep() {
	cutoff := r.now().Add(-rateWindow)
	for k, ts := range r.fails {
		if len(ts) == 0 || ts[len(ts)-1].Before(cutoff) {
			delete(r.fails, k)
		}
	}
}

// Fail records one failure.
func (r *Rate) Fail(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prune(key)
	if _, known := r.fails[key]; !known && len(r.fails) >= maxRateSources {
		r.sweep()
		if len(r.fails) >= maxRateSources {
			return // Blocked refuses this source, so it needs no entry
		}
	}
	r.fails[key] = append(r.fails[key], r.now())
}

func (r *Rate) prune(key string) {
	cutoff := r.now().Add(-rateWindow)
	ts := r.fails[key]
	i := 0
	for i < len(ts) && !ts[i].After(cutoff) {
		i++
	}
	if i > 0 {
		ts = ts[i:]
		if len(ts) == 0 {
			delete(r.fails, key)
			return
		}
		r.fails[key] = ts
	}
}
