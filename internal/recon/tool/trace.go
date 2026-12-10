package tool

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/termsafe"
)

// traceSpec is a validated /tool/traceroute run.
type traceSpec struct {
	Target   netip.Addr
	Proto    string
	Port     int
	MaxHops  int
	FirstHop int
	Queries  int
	Timeout  time.Duration
	Size     int
	DF       bool
	Src      netip.Addr
	Iface    string
	Mark     uint32
	DSCP     int
	SPort    int
	Simul    int
	SendWait time.Duration
	// names looks up each hop's name as the hop is found, with use-dns (A-4913). Nil is no lookups.
	names *namer
}

// probeResult is what one probe found.
type probeResult struct {
	Addr netip.Addr
	RTT  time.Duration
	// Status is "ok" for a router that said the TTL ran out, "reached" for the target, "timeout" for
	// silence, and !H, !N, !X and the like for a router that refused.
	Status  string
	Reached bool
	// Final is a refusal that ends the path: more TTL will not help.
	Final bool
	// Err is why a probe could not be sent or its socket not opened (Status "error"): a source port in
	// use, the box's own output policy, no route, a size over the route's MTU with do-not-fragment. It is
	// not silence, and a run shows it as what it is.
	Err string
}

// failedProbe is what a probe whose send or socket failed with err is: silence when the wait ended, and
// otherwise an error with its reason.
func failedProbe(ctx context.Context, err error) probeResult {
	if err == nil || ctx.Err() != nil || errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return probeResult{Status: "timeout"}
	}
	return probeResult{Status: "error", Err: err.Error()}
}

// prober sends one probe with this TTL. n numbers the probe within the run, for the ports and
// sequence numbers that tell one probe's answer from another's.
type prober func(ctx context.Context, sp traceSpec, ttl, n int) probeResult

// traceroute runs /tool/traceroute.
func (s *Subsystem) traceroute(ctx context.Context, e *schema.Effective, args map[string]any) (map[string]any, error) {
	if has(args, "interface") && has(args, "table") {
		return nil, recon.BadArg("table", "E-TOOL-1", "interface and table together: the table decides the path")
	}
	proto := str(args, "protocol")
	if proto == "" {
		proto = "icmp"
	}
	if has(args, "port") && proto == "icmp" {
		return nil, recon.BadArg("port", "E-TOOL-2", "port with protocol icmp: ICMP has no ports")
	}
	if has(args, "source-port") && proto == "icmp" {
		return nil, recon.BadArg("source-port", "E-TOOL-2", "source-port with protocol icmp: ICMP has no ports")
	}
	t, err := target(ctx, args)
	if err != nil {
		return nil, err
	}
	sp := traceSpec{Target: t, Proto: proto, Port: num(args, "port", 33434), MaxHops: num(args, "max-hops", 30), FirstHop: num(args, "first-hop", 1),
		Queries: num(args, "queries", 3), Timeout: dur(args, "timeout", 5*time.Second), Size: num(args, "size", 60), DF: flag(args, "do-not-fragment"),
		Iface: str(args, "interface"), DSCP: num(args, "dscp", 0), SPort: num(args, "source-port", 0), Simul: num(args, "simultaneous", 16),
		SendWait: dur(args, "send-wait", 0)}
	if proto == "tcp" && !has(args, "port") {
		sp.Port = 443
	}
	if t.Is6() && !has(args, "size") {
		sp.Size = 80
	}
	if sp.FirstHop > sp.MaxHops {
		return nil, recon.BadArg("first-hop", "E-TOOL-3", "first-hop is past max-hops")
	}
	hdr := 20
	if t.Is6() {
		hdr = 40
	}
	min := hdr + 8
	if proto == "tcp" {
		min = hdr + 20
	}
	if sp.Size < min {
		return nil, recon.BadArg("size", "E-TOOL-3", "size %d is below the %d a %s probe needs", sp.Size, min, proto)
	}
	if proto == "udp" && sp.Port+sp.MaxHops*sp.Queries+8 > 65535 {
		return nil, recon.BadArg("port", "E-TOOL-3", "port is too high for udp: each probe uses the next port")
	}
	if src := str(args, "src-address"); src != "" {
		a, err := s.source(e, src, t.Is6())
		if err != nil {
			return nil, err
		}
		sp.Src = a
	}
	if name := str(args, "table"); name != "" {
		n, err := tableNumber(e, name)
		if err != nil {
			return nil, err
		}
		mark, release, err := s.routeByTable(t, n)
		if err != nil {
			return nil, err
		}
		defer release()
		sp.Mark = mark
	}
	repeat := flag(args, "repeat")
	// A caller watching runs until it stops, as a shell's would; one waiting for the answer gets ten rounds (A-4912).
	rounds, interval := num(args, "count", watchedDefault(ctx, 10)), dur(args, "interval", time.Second)
	if !repeat && (has(args, "count") || has(args, "interval")) {
		return nil, recon.BadArg("repeat", "E-TOOL-2", "count and interval are for repeat")
	}
	if repeat {
		if err := endless(ctx, rounds, time.Duration(rounds)*(interval+sp.Timeout)/2); err != nil {
			return nil, err
		}
	}
	probe, err := probeFor(sp)
	if err != nil {
		return nil, err
	}
	if flag(args, "use-dns") {
		sp.names = s.newNamer(ctx)
	}
	var lines []map[string]any
	if repeat {
		lines = traceRepeat(ctx, sp, probe, rounds, interval)
	} else {
		lines = traceOnce(ctx, sp, probe)
	}
	if sp.names != nil {
		// The lookups still out when the probing ends are waited for, each to its own timeout, so the result
		// has every name a watcher was sent.
		names := sp.names.wait()
		for _, l := range lines {
			if a, _ := l["address"].(string); a != "" && names[a] != "" {
				l["name"] = names[a]
			}
		}
	}
	if err := allUnsent(lines); err != nil {
		return nil, err
	}
	reached := false
	for _, l := range lines {
		if l["status"] == "reached" {
			reached = true
		}
	}
	// Names are asked for or not, said either way, as ping's -n says it.
	dns := map[bool]string{true: "use-dns", false: "no-dns"}[sp.names != nil]
	return map[string]any{"command": fmt.Sprintf("traceroute %s %s protocol=%s max-hops=%d queries=%d %s", t, map[bool]string{true: "repeat", false: "once"}[repeat], proto, sp.MaxHops, sp.Queries, dns),
		"lines": lines, "reached": reached}, nil
}

// allUnsent is an error when no probe of the run went out: each line is an error, and none an answer or a
// timeout. A run in which some did is shown with its lines, the error on each one that failed.
func allUnsent(lines []map[string]any) error {
	first := ""
	for _, l := range lines {
		e, _ := l["error"].(string)
		if e == "" {
			return nil
		}
		if first == "" {
			first = e
		}
	}
	if first == "" {
		return nil
	}
	return fmt.Errorf("traceroute could not send its probes: %s", first)
}

func lineFor(hop int, r probeResult) map[string]any {
	l := map[string]any{"hop": hop, "status": r.Status}
	if r.Err != "" {
		l["error"] = r.Err
	}
	if r.Addr.IsValid() {
		l["address"] = r.Addr.String()
		l["time"] = ms(r.RTT)
	}
	return l
}

// traceOnce walks the path: every probe of a hop at once, up to simultaneous, and on to the next hop
// until the target answers, or every answer at a hop is a refusal, or max-hops.
func traceOnce(ctx context.Context, sp traceSpec, probe prober) []map[string]any {
	var lines []map[string]any
	for ttl := sp.FirstHop; ttl <= sp.MaxHops && ctx.Err() == nil; ttl++ {
		res := fan(ctx, sp, probe, ttl, sp.Queries, (ttl-sp.FirstHop)*sp.Queries)
		if ctx.Err() == nil {
			recon.Emit(ctx, map[string]any{"text": hopText(ttl, res)})
		}
		reached, answered, finals, failed := false, 0, 0, 0
		for _, r := range res {
			if r.Err != "" {
				failed++
			}
			lines = append(lines, lineFor(ttl, r))
			if r.Reached {
				reached = true
			}
			if r.Addr.IsValid() {
				sp.names.ask(ttl, r.Addr)
				answered++
				if r.Final {
					finals++
				}
			}
		}
		if reached || answered > 0 && finals == answered {
			break
		}
		// Every probe of the hop failed to go out: the next hop's would fail the same.
		if failed == len(res) && failed > 0 {
			break
		}
	}
	return lines
}

// fan sends n probes with one TTL, with at most sp.Simul in flight, and sp.SendWait between sends.
func fan(ctx context.Context, sp traceSpec, probe prober, ttl, n, base int) []probeResult {
	res := make([]probeResult, n)
	sem := make(chan struct{}, max(1, sp.Simul))
	var wg sync.WaitGroup
	for i := 0; i < n && ctx.Err() == nil; i++ {
		if i > 0 && sp.SendWait > 0 {
			select {
			case <-time.After(sp.SendWait):
			case <-ctx.Done():
			}
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			res[i] = probe(ctx, sp, ttl, base+i)
		}()
	}
	wg.Wait()
	for i := range res {
		if res[i].Status == "" {
			res[i].Status = "timeout"
		}
	}
	return res
}

// hopStats is one hop's tally over the rounds.
type hopStats struct {
	sent int
	// The answers so far as running statistics (count, mean and sum of squares of the difference, in
	// milliseconds, best and worst), so a run with no end holds a few numbers and sorts nothing.
	n           int
	mean, m2    float64
	best, worst time.Duration
	addr        netip.Addr
	status      string
	last        time.Duration
	// errText is why the last probe of the hop could not be sent, when it could not.
	errText string
}

// add takes one answer's round trip into the statistics.
func (st *hopStats) add(d time.Duration) {
	st.n++
	if st.n == 1 || d < st.best {
		st.best = d
	}
	if st.n == 1 || d > st.worst {
		st.worst = d
	}
	v := ms(d)
	delta := v - st.mean
	st.mean += delta / float64(st.n)
	st.m2 += delta * (v - st.mean)
}

// traceRepeat finds the path once, with a probe a hop, and then probes every hop of it each round,
// reporting loss and latency per hop (the continuous mode of A-308). rounds 0 goes on until stopped,
// and a caller watching sees the table after every round (A-520).
func traceRepeat(ctx context.Context, sp traceSpec, probe prober, rounds int, interval time.Duration) []map[string]any {
	disc := sp
	disc.Queries = 1
	path := traceOnce(ctx, disc, probe)
	last := sp.FirstHop
	for _, l := range path {
		last = max(last, l["hop"].(int))
	}
	hops := map[int]*hopStats{}
	for h := sp.FirstHop; h <= last; h++ {
		hops[h] = &hopStats{}
	}
	var mu sync.Mutex
	n := (last - sp.FirstHop + 1) * sp.Queries
	for r := 0; (rounds == 0 || r < rounds) && ctx.Err() == nil; r++ {
		if r > 0 {
			select {
			case <-time.After(interval):
			case <-ctx.Done():
			}
		}
		var wg sync.WaitGroup
		sem := make(chan struct{}, max(1, sp.Simul))
		for h := sp.FirstHop; h <= last && ctx.Err() == nil; h++ {
			sem <- struct{}{}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				pr := probe(ctx, sp, h, probeOffset(sp, r*n+h))
				if ctx.Err() != nil {
					return
				}
				mu.Lock()
				st := hops[h]
				st.sent++
				if pr.Err != "" {
					st.errText = pr.Err
				}
				if pr.Addr.IsValid() {
					sp.names.ask(h, pr.Addr)
					st.add(pr.RTT)
					st.addr, st.status, st.last = pr.Addr, pr.Status, pr.RTT
				}
				mu.Unlock()
			}()
		}
		wg.Wait()
		if ctx.Err() == nil && recon.Streaming(ctx) {
			mu.Lock()
			text := fmt.Sprintf("round %d", r+1)
			for h := sp.FirstHop; h <= last; h++ {
				text += "\n" + statsText(statsLine(h, hops[h]))
			}
			mu.Unlock()
			for _, l := range strings.Split(text, "\n") {
				recon.Emit(ctx, map[string]any{"text": l})
			}
		}
	}
	var lines []map[string]any
	for h := sp.FirstHop; h <= last; h++ {
		lines = append(lines, statsLine(h, hops[h]))
	}
	return lines
}

// hopText is one hop as a shell's traceroute prints it: the hop, and each probe's time, with who
// answered named when it changes, and a refusal's mark after it.
func hopText(ttl int, res []probeResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%2d ", ttl)
	var last netip.Addr
	for _, r := range res {
		if r.Err != "" {
			b.WriteString(" error: " + r.Err)
			continue
		}
		if !r.Addr.IsValid() {
			b.WriteString(" *")
			continue
		}
		if r.Addr != last {
			b.WriteString("  " + r.Addr.String())
			last = r.Addr
		}
		fmt.Fprintf(&b, "  %.3f ms", ms(r.RTT))
		if strings.HasPrefix(r.Status, "!") {
			b.WriteString(" " + r.Status)
		}
	}
	return b.String()
}

// statsText is a hop's line of the repeating table.
func statsText(l map[string]any) string {
	addr, _ := l["address"].(string)
	if addr == "" {
		addr = "???"
	}
	text := fmt.Sprintf("%2d  %-39s  loss %5s%%  sent %d", l["hop"], addr, l["loss"], l["sent"])
	if _, ok := l["avg"]; ok {
		text += fmt.Sprintf("  last %.3f  avg %.3f  best %.3f  worst %.3f  std-dev %.3f", l["time"], l["avg"], l["best"], l["worst"], l["std-dev"])
	}
	return text
}

func statsLine(h int, st *hopStats) map[string]any {
	l := map[string]any{"hop": h, "sent": st.sent, "status": "timeout"}
	loss := 100.0
	if st.sent > 0 {
		loss = float64(st.sent-st.n) * 100 / float64(st.sent)
	}
	l["loss"] = strconv.FormatFloat(loss, 'f', 1, 64)
	if st.n == 0 && st.errText != "" {
		l["status"], l["error"] = "error", st.errText
	}
	if st.n == 0 {
		return l
	}
	l["address"], l["status"], l["time"] = st.addr.String(), st.status, ms(st.last)
	l["avg"], l["best"], l["worst"] = round3(st.mean), ms(st.best), ms(st.worst)
	l["std-dev"] = round3(math.Sqrt(st.m2 / float64(st.n)))
	return l
}

func round3(f float64) float64 { return math.Round(f*1000) / 1000 }

// nameTimeout is how long one hop's name is waited for. A resolver slower than that leaves the hop with
// its address alone, and never holds the probing up.
var nameTimeout = 2 * time.Second

// maxLookups is how many names are looked up at once.
const maxLookups = 8

// namer looks up hop names as the hops are found (A-4913): each address once, in the background, so a
// slow resolver never stalls the probes, and a caller watching is sent each name as it comes, as a line
// {"name": {"hop", "address", "name"}} beside a text line for a shell. wait gives every name found.
type namer struct {
	ctx  context.Context
	look func(ctx context.Context, addr string) ([]string, error)
	sem  chan struct{}
	wg   sync.WaitGroup
	mu   sync.Mutex
	// asked is every address looked up or being looked up; names what came back.
	asked map[netip.Addr]bool
	names map[string]string
}

func (s *Subsystem) newNamer(ctx context.Context) *namer {
	look := s.o.LookupAddr
	if look == nil {
		look = net.DefaultResolver.LookupAddr
	}
	return &namer{ctx: ctx, look: look, sem: make(chan struct{}, maxLookups), asked: map[netip.Addr]bool{}, names: map[string]string{}}
}

// ask looks up a hop's address, unless it has been already. A nil namer asks nothing.
func (n *namer) ask(hop int, a netip.Addr) {
	if n == nil || !a.IsValid() {
		return
	}
	n.mu.Lock()
	if n.asked[a] {
		n.mu.Unlock()
		return
	}
	n.asked[a] = true
	n.mu.Unlock()
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		select {
		case n.sem <- struct{}{}:
		case <-n.ctx.Done():
			return
		}
		defer func() { <-n.sem }()
		c, cancel := context.WithTimeout(n.ctx, nameTimeout)
		defer cancel()
		got, err := n.look(c, a.String())
		if err != nil || len(got) == 0 || n.ctx.Err() != nil {
			return
		}
		name := termsafe.Clean(strings.TrimSuffix(got[0], "."))
		if name == "" {
			return
		}
		n.mu.Lock()
		n.names[a.String()] = name
		n.mu.Unlock()
		recon.Emit(n.ctx, map[string]any{"name": map[string]any{"hop": hop, "address": a.String(), "name": name}, "text": nameText(a.String(), name)})
	}()
}

// nameText is a name as a shell's line: indented, so it reads as belonging to the hop above it and is never
// taken for a hop.
func nameText(addr, name string) string { return "    " + addr + " is " + name }

// wait waits for the lookups still out, and gives every name found by address.
func (n *namer) wait() map[string]string {
	n.wg.Wait()
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make(map[string]string, len(n.names))
	for k, v := range n.names {
		out[k] = v
	}
	return out
}

// icmpErr is an ICMP error read off the wire: what it said, and the start of the packet it quotes.
type icmpErr struct {
	typ, code byte
	mtu       uint32
	// transport is the quoted packet's transport header onward.
	transport []byte
}

// parseICMPError reads an ICMP or ICMPv6 message that quotes a packet. ICMPv6 quotes start with the
// 40-byte IPv6 header, and this doesn't look past extension headers: probes carry none.
func parseICMPError(v6 bool, b []byte) (icmpErr, bool) {
	if len(b) < 8+8 {
		return icmpErr{}, false
	}
	e := icmpErr{typ: b[0], code: b[1]}
	inner := b[8:]
	if v6 {
		switch e.typ {
		case 1, 3:
		case 2:
			e.mtu = binary.BigEndian.Uint32(b[4:8])
		default:
			return icmpErr{}, false
		}
		if inner[0]>>4 != 6 || len(inner) < 40+4 {
			return icmpErr{}, false
		}
		e.transport = inner[40:]
		return e, true
	}
	switch e.typ {
	case 3, 11:
	default:
		return icmpErr{}, false
	}
	if e.typ == 3 && e.code == 4 {
		e.mtu = uint32(binary.BigEndian.Uint16(b[6:8]))
	}
	if inner[0]>>4 != 4 {
		return icmpErr{}, false
	}
	ihl := int(inner[0]&0x0f) * 4
	if ihl < 20 || len(inner) < ihl+4 {
		return icmpErr{}, false
	}
	e.transport = inner[ihl:]
	return e, true
}

// classify turns an ICMP error from a hop into a probe's result.
func classify(v6 bool, e icmpErr, from, target netip.Addr) probeResult {
	r := probeResult{Addr: from, Status: "ok"}
	if from == target {
		r.Reached = true
		r.Status = "reached"
	}
	if v6 {
		switch e.typ {
		case 1:
			switch e.code {
			case 4:
				r.Reached, r.Status = from == target, "reached"
				if !r.Reached {
					r.Status, r.Final = "!", true
				}
			case 0:
				r.Status, r.Final = "!N", true
			case 3:
				r.Status, r.Final = "!H", true
			case 2:
				r.Status, r.Final = "!S", true
			default:
				r.Status, r.Final = "!X", true
			}
		case 2:
			r.Status, r.Final = "!F", true
		}
		return r
	}
	if e.typ == 3 {
		r.Final = true
		switch e.code {
		case 0, 6, 9:
			r.Status = "!N"
		case 1, 7, 10:
			r.Status = "!H"
		case 2:
			r.Status = "!P"
		case 3:
			if from == target {
				r.Status, r.Reached, r.Final = "reached", true, false
			} else {
				r.Status = "!"
			}
		case 4:
			r.Status = "!F"
		case 5:
			r.Status = "!S"
		case 13, 14, 15:
			r.Status = "!X"
		default:
			r.Status = "!" + strconv.Itoa(int(e.code))
		}
	}
	return r
}

// probeOffset is the number added to the port of a udp probe: one for each probe sent so far, wrapped so that
// the port stays a port. With a port near the top the later rounds reuse the span of the first, which the
// check at the start has made room for.
func probeOffset(sp traceSpec, n int) int {
	span := 20000
	if room := 65535 - sp.Port - 8; room < span {
		span = max(room, 1)
	}
	return n % span
}
