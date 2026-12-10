// Package doh is the DNS-over-HTTPS forwarder unbound sends to on loopback, for /ip/dns
// doh-upstream (A-309). unbound speaks only plain DNS and DNS over TLS upstream, so its root
// forward-zone points here, and each query is sent on as an RFC 8484 request to the first upstream
// that answers. It runs as a process of its own, as unbound does, so a restart of the core leaves
// both answering.
package doh

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// The forwarder's limits (A-1091). They are defaults the config can change, not fixed.
const (
	// DefaultMaxQueries caps the queries being answered at once. A query is one goroutine and one HTTPS
	// request that can wait the whole timeout, so an unbounded flood is unbounded memory and sockets.
	DefaultMaxQueries = 256
	// DefaultBackoff is how long an upstream that has failed FailuresToDown times running is left alone.
	DefaultBackoff = 30 * time.Second
	// FailuresToDown is how many failures in a row (a timeout, a connect error, a bad answer) mark an
	// upstream down. One lost packet must not, three in a row is not luck.
	FailuresToDown = 3
)

// Upstream is one DoH server: its URL, and the addresses its host is reached at, as the forwarder
// can't ask unbound, which is asking it.
type Upstream struct {
	URL   string   `json:"url"`
	Addrs []string `json:"addrs,omitempty"`
}

// Config is the forwarder's whole config, written by the core.
type Config struct {
	Listen    []string   `json:"listen"`
	Upstreams []Upstream `json:"upstreams"`
	// Method is post or get, RFC 8484's two forms.
	Method string `json:"method"`
	// Timeout is how long one upstream has to answer before the next is asked.
	Timeout string `json:"timeout"`
	// CAFiles are the bundles that authenticate the upstreams' certificates.
	CAFiles []string `json:"ca-files"`
	// MaxUDP is the largest answer sent back over UDP. A larger one is truncated, so unbound asks
	// again over TCP.
	MaxUDP int `json:"max-udp"`
	// CAHash names the CAs' content, so the core restarts the forwarder when they change.
	CAHash string `json:"ca-hash,omitempty"`
	// MaxQueries caps the queries being answered at once, over every listener. 0 is the default.
	MaxQueries int `json:"max-queries,omitempty"`
	// Backoff is how long an upstream that failed repeatedly is left alone. 0 is the default.
	Backoff string `json:"backoff,omitempty"`
}

// Load reads a config file.
func Load(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	if len(c.Listen) == 0 || len(c.Upstreams) == 0 {
		return c, errors.New("the config needs listen addresses and upstreams")
	}
	if c.MaxUDP == 0 {
		c.MaxUDP = 1232
	}
	return c, nil
}

// Forwarder answers plain DNS by asking DoH servers.
type Forwarder struct {
	c       Config
	clients []*http.Client
	urls    []*url.URL
	timeout time.Duration
	log     *slog.Logger
	mu      sync.Mutex
	// Counts by upstream, for the log at exit.
	asked, failed []int
	// testHook, when set, runs on every query before it is answered (tests only).
	testHook func(q []byte)
	// run is each upstream's run of failures and, once down, when it may be tried again.
	run  []upstreamRun
	slot chan struct{} // the queries being answered; its capacity is the cap
	// dropped counts queries refused for want of a slot; logged at most once a minute.
	dropped int
	// noAnswer counts queries no upstream answered, logged at most once a minute with the count.
	noAnswer int
	lastFail time.Time
	lastDrop time.Time
	backoff  time.Duration
}

type upstreamRun struct {
	fails     int
	downUntil time.Time
}

// New builds a forwarder for a config.
func New(c Config, log *slog.Logger) (*Forwarder, error) {
	f := &Forwarder{c: c, log: log, asked: make([]int, len(c.Upstreams)), failed: make([]int, len(c.Upstreams))}
	f.timeout = 5 * time.Second
	f.run = make([]upstreamRun, len(c.Upstreams))
	f.backoff = DefaultBackoff
	if c.Backoff != "" {
		d, err := time.ParseDuration(c.Backoff)
		if err != nil || d < 0 {
			return nil, fmt.Errorf("backoff: %q isn't a duration", c.Backoff)
		}
		f.backoff = d
	}
	max := DefaultMaxQueries
	if c.MaxQueries > 0 {
		max = c.MaxQueries
	}
	f.slot = make(chan struct{}, max)
	if c.Timeout != "" {
		d, err := time.ParseDuration(c.Timeout)
		if err != nil {
			return nil, fmt.Errorf("timeout: %w", err)
		}
		f.timeout = d
	}
	var pool *x509.CertPool
	if len(c.CAFiles) > 0 {
		pool = x509.NewCertPool()
		for _, p := range c.CAFiles {
			b, err := os.ReadFile(p)
			if err != nil {
				return nil, err
			}
			pool.AppendCertsFromPEM(b)
		}
	}
	for _, u := range c.Upstreams {
		pu, err := url.Parse(u.URL)
		if err != nil || pu.Scheme != "https" || pu.Host == "" {
			return nil, fmt.Errorf("%s isn't an https URL", u.URL)
		}
		addrs := u.Addrs
		host := pu.Hostname()
		if a, err := netip.ParseAddr(host); err == nil {
			addrs = []string{a.String()}
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("%s: its host isn't an address, and no address is given for it", u.URL)
		}
		port := pu.Port()
		if port == "" {
			port = "443"
		}
		dialer := &net.Dialer{Timeout: f.timeout}
		tr := &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: host, MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 4, IdleConnTimeout: 90 * time.Second,
			// The URL's host is never looked up: it's dialled at the addresses given, in turn.
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var last error
				for _, a := range addrs {
					c, err := dialer.DialContext(ctx, network, net.JoinHostPort(a, port))
					if err == nil {
						return c, nil
					}
					last = err
				}
				return nil, last
			},
		}
		// A redirect is an answer, not an instruction: following one could send the query over a
		// different scheme or path than the one configured, to the same address.
		f.clients = append(f.clients, &http.Client{Transport: tr, Timeout: f.timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }})
		f.urls = append(f.urls, pu)
	}
	return f, nil
}

// Exchange asks the upstreams in order for one message, and returns the first answer.
func (f *Forwarder) Exchange(ctx context.Context, q []byte) ([]byte, error) {
	if len(q) < 12 {
		return nil, errors.New("short query")
	}
	id := binary.BigEndian.Uint16(q)
	// RFC 8484 4.1: the ID is 0 on the wire, for caching, and put back in the answer.
	wire := bytes.Clone(q)
	binary.BigEndian.PutUint16(wire, 0)
	var last error
	order, probes := f.order(time.Now())
	// An upstream whose back-off has ended is probed with this query in the background, so the asker
	// never waits out a timeout on one that may still be down while a healthy one is next in line.
	for _, i := range probes {
		go f.probe(i, wire)
	}
	for _, i := range order {
		f.mu.Lock()
		f.asked[i]++
		f.mu.Unlock()
		a, err := f.ask(ctx, i, wire)
		if err == nil && len(a) >= 12 {
			f.record(i, true)
			binary.BigEndian.PutUint16(a, id)
			return a, nil
		}
		if err == nil {
			err = errors.New("short answer")
		}
		f.mu.Lock()
		f.failed[i]++
		f.mu.Unlock()
		f.record(i, false)
		last = fmt.Errorf("%s: %w", f.urls[i].Redacted(), err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, last
}

// order is the upstreams to ask, in config order: those not marked down first, then those that are,
// as a last resort, so that when every one is down they are all still tried and one that has come
// back is used without waiting for its back-off. An upstream whose back-off has ended is let through
// to one query at a time, and that query is its probe. While a healthy upstream is there to answer, the
// probe is returned apart, to be sent in the background; with none, it is asked first, as
// the only way to an answer.
func (f *Forwarder) order(now time.Time) (list, probes []int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var up, down []int
	for i := range f.run {
		r := &f.run[i]
		switch {
		case r.fails < FailuresToDown:
			up = append(up, i)
		case !now.Before(r.downUntil):
			r.downUntil = now.Add(f.timeout) // the probe
			probes = append(probes, i)
		default:
			down = append(down, i)
		}
	}
	if len(up) == 0 {
		return append(probes, down...), nil
	}
	return append(up, down...), probes
}

// probe sends one query to an upstream whose back-off has ended, for its answer to say whether it is
// back. Nobody waits for it.
func (f *Forwarder) probe(i int, wire []byte) {
	f.mu.Lock()
	f.asked[i]++
	f.mu.Unlock()
	a, err := f.ask(context.Background(), i, wire)
	if err == nil && len(a) >= 12 {
		f.record(i, true)
		return
	}
	f.mu.Lock()
	f.failed[i]++
	f.mu.Unlock()
	f.record(i, false)
}

// record notes an upstream's answer or failure, and logs when it goes down or comes back.
func (f *Forwarder) record(i int, ok bool) {
	f.mu.Lock()
	r := &f.run[i]
	was := r.fails >= FailuresToDown
	if ok {
		r.fails = 0
		r.downUntil = time.Time{}
	} else {
		if r.fails < FailuresToDown {
			r.fails++
		}
		if r.fails >= FailuresToDown {
			r.downUntil = time.Now().Add(f.backoff)
		}
	}
	now := r.fails >= FailuresToDown
	f.mu.Unlock()
	switch {
	case now && !was:
		f.log.Warn("a DoH upstream failed repeatedly and is left alone for a while", "upstream", f.urls[i].Redacted(), "failures", FailuresToDown, "backoff", f.backoff.String())
	case was && !now:
		f.log.Info("a DoH upstream answers again", "upstream", f.urls[i].Redacted())
	}
}

func (f *Forwarder) ask(ctx context.Context, i int, wire []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	u := *f.urls[i]
	var req *http.Request
	var err error
	if f.c.Method == "get" {
		qv := u.Query()
		qv.Set("dns", base64.RawURLEncoding.EncodeToString(wire))
		u.RawQuery = qv.Encode()
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(wire))
		if req != nil {
			req.Header.Set("Content-Type", "application/dns-message")
		}
	}
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")
	resp, err := f.clients[i].Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server said %s", resp.Status)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/dns-message") {
		return nil, fmt.Errorf("the answer is %q, not application/dns-message", ct)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 65535))
}

// Truncate cuts an answer to its header and question, with TC set, for an answer too large for UDP:
// the asker then asks again over TCP. A question that can't be read leaves the header alone.
func Truncate(a []byte) []byte {
	if len(a) < 12 {
		return a
	}
	end := 12
	if binary.BigEndian.Uint16(a[4:]) == 1 {
		p := 12
		for p < len(a) && a[p] != 0 {
			if a[p]&0xc0 != 0 {
				p++
				break
			}
			p += int(a[p]) + 1
		}
		p += 1 + 4
		if p <= len(a) {
			end = p
		}
	}
	out := bytes.Clone(a[:end])
	out[2] |= 0x02 // TC
	if end == 12 {
		binary.BigEndian.PutUint16(out[4:], 0)
	}
	binary.BigEndian.PutUint16(out[6:], 0)
	binary.BigEndian.PutUint16(out[8:], 0)
	binary.BigEndian.PutUint16(out[10:], 0)
	return out
}

// servfail is the answer when no upstream answered: the query's header and question, as SERVFAIL.
// A message too short to hold a header has nothing to answer, so it gets nil: no reply.
func servfail(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	a := Truncate(q)
	a[2] = a[2]&^0x02 | 0x80 // QR, and not TC
	a[3] = a[3]&0xf0 | 2     // SERVFAIL
	return a
}

// Serve answers on every listen address until ctx ends.
func (f *Forwarder) Serve(ctx context.Context) error {
	var wg sync.WaitGroup
	errs := make(chan error, 2*len(f.c.Listen))
	for _, addr := range f.c.Listen {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return err
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			pc.Close()
			return err
		}
		go func() { <-ctx.Done(); pc.Close(); ln.Close() }()
		wg.Add(2)
		go func() { defer wg.Done(); errs <- f.serveUDP(ctx, pc) }()
		go func() { defer wg.Done(); errs <- f.serveTCP(ctx, ln) }()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return <-errs
}

// contained runs one packet's handler so a panic in it is logged and ends that packet only, never
// the process: DNS stays up for every other client.
func (f *Forwarder) contained(what string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			f.log.Error("a DoH query handler panicked; the query was dropped", "handler", what, "panic", fmt.Sprint(r))
		}
	}()
	fn()
}

// answer returns the reply to a query, or nil when there is none to send: the query is too short to
// be DNS (RFC 1035 4.1.1's header is 12 bytes).
func (f *Forwarder) answer(ctx context.Context, q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	select {
	case f.slot <- struct{}{}:
		defer func() { <-f.slot }()
	default:
		// Full: refuse at once rather than queue, so a flood costs a reply, not a goroutine's wait.
		f.mu.Lock()
		f.dropped++
		if time.Since(f.lastDrop) > time.Minute {
			f.log.Warn("DoH queries refused: too many being answered at once", "refused", f.dropped, "limit", cap(f.slot))
			f.lastDrop, f.dropped = time.Now(), 0
		}
		f.mu.Unlock()
		return servfail(q)
	}
	if f.testHook != nil {
		f.testHook(q)
	}
	a, err := f.Exchange(ctx, q)
	if err != nil {
		f.mu.Lock()
		f.noAnswer++
		if time.Since(f.lastFail) > time.Minute {
			f.log.Warn("no DoH upstream answered", "error", err, "queries", f.noAnswer)
			f.lastFail, f.noAnswer = time.Now(), 0
		}
		f.mu.Unlock()
		return servfail(q)
	}
	return a
}

func (f *Forwarder) serveUDP(ctx context.Context, pc net.PacketConn) error {
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		q := bytes.Clone(buf[:n])
		go f.contained("udp", func() {
			a := f.answer(ctx, q)
			if a == nil {
				return
			}
			if len(a) > f.c.MaxUDP {
				a = Truncate(a)
			}
			pc.WriteTo(a, from)
		})
	}
}

func (f *Forwarder) serveTCP(ctx context.Context, ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go f.contained("tcp", func() {
			defer c.Close()
			for {
				c.SetDeadline(time.Now().Add(30 * time.Second))
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				a := f.answer(ctx, q)
				if a == nil {
					return
				}
				out := make([]byte, 2+len(a))
				binary.BigEndian.PutUint16(out, uint16(len(a)))
				copy(out[2:], a)
				if _, err := c.Write(out); err != nil {
					return
				}
			}
		})
	}
}
