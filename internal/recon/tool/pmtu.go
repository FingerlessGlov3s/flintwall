package tool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// Path MTU discovery for /tool/ping (A-2400). The search is a pure function over a probe, so the
// logic is tested without a network, and the probe is the same iputils ping the tool already runs,
// with -M do, so the kernel's own answer is what counts.

// smallPayload is the data size of the preflight ping: an ordinary ping, far under any MTU.
const smallPayload = 56

// mtuProbe is the outcome of one size, after every try at it.
type mtuProbe struct {
	OK   bool    // an echo reply came back
	Hint int     // the MTU a router, or this box's own route, named. 0 when none did
	Why  string  // ok, timeout, or what was said: fragmentation-needed, packet-too-big, local-mtu
	Host string  // who answered, or who complained
	RTT  float64 // the fastest reply, in milliseconds
	Err  string  // the probe could not run at all, which ends the search
	Said string  // ping's own words, for an error that has to say what happened
}

// mtuProber sends do-not-fragment echoes with this many data bytes and says what came of it.
type mtuProber func(ctx context.Context, payload int) mtuProbe

// mtuResult is what the search found.
type mtuResult struct {
	Payload  int    // the largest data size that was answered
	Source   string // full-size, router-hint or probing
	Probes   int    // sizes tried, the preflight included
	Rows     []map[string]any
	Warnings []string
}

var errNoSmallReply = errors.New("no reply to a small ping, so the target is down or this path filters ICMP echo: its MTU can't be measured this way")

// searchMTU finds the largest echo payload that crosses the path, with the preflight first. head is the
// IP and ICMP header bytes (28 for IPv4, 48 for IPv6), maxMTU the packet size to start from, and minMTU the
// protocol's floor, below which a result is suspect. emit sees each probe as it is made.
func searchMTU(ctx context.Context, probe mtuProber, head, minMTU, maxMTU int, emit func(row map[string]any)) (mtuResult, error) {
	var r mtuResult
	try := func(payload int, label string) (mtuProbe, error) {
		if err := ctx.Err(); err != nil {
			return mtuProbe{}, err
		}
		p := probe(ctx, payload)
		if err := ctx.Err(); err != nil {
			// A stopped ping still prints its summary, so what it says of this size is nothing to go on.
			return mtuProbe{}, err
		}
		if p.Err != "" {
			return p, errors.New(p.Err)
		}
		r.Probes++
		row := map[string]any{"size": payload, "mtu-tried": payload + head, "status": p.Why, "duplicate": false}
		if p.Why == "" {
			row["status"] = map[bool]string{true: "ok", false: "timeout"}[p.OK]
		}
		if p.Host != "" {
			row["host"] = p.Host
		}
		if p.OK {
			row["time"] = p.RTT
		}
		if p.Hint > 0 {
			row["mtu"] = p.Hint
		}
		if label != "" {
			row["step"] = label
		}
		r.Rows = append(r.Rows, row)
		if emit != nil {
			emit(row)
		}
		return p, nil
	}

	top := maxMTU - head
	if top <= smallPayload {
		return r, recon.BadArg("max-mtu", "E-TOOL-3", "max-mtu %d leaves no room above the %d-byte preflight: it is at least %d", maxMTU, smallPayload, head+smallPayload+1)
	}
	if p, err := try(smallPayload, "preflight"); err != nil {
		return r, err
	} else if !p.OK {
		said := p.Why
		if p.Host != "" {
			said += " from " + p.Host
		}
		if p.Said != "" {
			said += "; ping printed: " + p.Said
		}
		return r, fmt.Errorf("%w (it got: %s)", errNoSmallReply, said)
	}
	p, err := try(top, "full-size")
	if err != nil {
		return r, err
	}
	if p.OK {
		r.Payload, r.Source = top, "full-size"
		return r, nil
	}
	lo, hi := smallPayload, top // lo is answered, hi is not
	hiWhy := p.Why              // how the size at hi was refused
	// A router's named MTU is a claim, not a bound: it is tried, and one byte more must fail before it counts.
	cand, candWhy, verifiedWhy := 0, "", ""
	claim := func(h int, why string) {
		c := h - head
		switch {
		case h <= 0:
		case c >= lo && c < hi:
			cand, candWhy = c, why
		default:
			r.Warnings = append(r.Warnings, fmt.Sprintf("a router named an MTU of %d, which doesn't fit what the other probes showed, so it was ignored", h))
		}
	}
	claim(p.Hint, p.Why)
	verified := false
	// settle checks the byte above a size that got through and was named: it must not, or the router named
	// too low a number.
	settle := func(why string) error {
		over, err := try(lo+1, "check")
		if err != nil {
			return err
		}
		if over.OK {
			lo++
			r.Warnings = append(r.Warnings, fmt.Sprintf("a router named an MTU of %d, but a packet one byte over it got through, so it was ignored", lo-1+head))
			return nil
		}
		hi, hiWhy, verified, verifiedWhy = lo+1, over.Why, true, why
		return nil
	}
	for hi-lo > 1 {
		mid := (lo + hi) / 2
		named, why := cand != 0, candWhy
		if named {
			mid, cand = cand, 0
		}
		if named && mid == lo {
			// The size named has already got through, as a probe or a late reply showed: only the byte above it is left.
			if err := settle(why); err != nil {
				return r, err
			}
			continue
		}
		p, err := try(mid, "")
		if err != nil {
			return r, err
		}
		if !p.OK {
			hi, hiWhy = mid, p.Why
			claim(p.Hint, p.Why)
			continue
		}
		lo = mid
		if !named {
			continue
		}
		if hi-lo <= 1 {
			verified, verifiedWhy = true, why // the size above it already failed
			continue
		}
		if err := settle(why); err != nil {
			return r, err
		}
	}
	// The answer is only as good as the last probe at lo: check it again, since a lost packet can
	// fail a size that works. If it fails, nothing confirmed the answer, whatever a router said before.
	if lo > smallPayload {
		p, err := try(lo, "confirm")
		if err != nil {
			return r, err
		}
		if !p.OK {
			verified, hiWhy = false, ""
			r.Warnings = append(r.Warnings, fmt.Sprintf("a repeat probe at %d bytes got no reply, so the path is unsteady and this size may not hold, which would make the result too high: run it again", lo))
		}
	}
	r.Payload = lo
	r.Source = "probing"
	switch {
	case verified && verifiedWhy == "local-mtu":
		// This box's own route said so: an interface or route MTU, or a path MTU the kernel learned
		// earlier and keeps for a while, which the far path may have outgrown.
		r.Source = "local"
		r.Warnings = append(r.Warnings, "this box's own route limits the packet, from an interface or route MTU or a path MTU the kernel learned earlier and keeps for ten minutes, so the path beyond may carry more")
	case verified:
		r.Source = "router-hint"
	case hiWhy == "local-too-big":
		// This box refused to send the size above it, so its own route's MTU is what was found, and the
		// path beyond is not known to be that small.
		r.Source = "local"
		r.Warnings = append(r.Warnings, "this box's own route refused to send anything bigger, from an interface or route MTU or a path MTU the kernel learned earlier and keeps for ten minutes, so the path beyond may carry more")
	default:
		r.Warnings = append(r.Warnings, "no router's answer confirmed the limit: this is where probing stopped getting replies, which is also what a filter on large ICMP looks like")
	}
	if lo+head < minMTU {
		r.Warnings = append(r.Warnings, fmt.Sprintf("an MTU of %d is under the %d every link of this protocol has to carry, so something on the path drops or filters, not just a small link", lo+head, minMTU))
	}
	return r, nil
}

// pmtuText is a probe's line as a shell's ping would print one.
func pmtuText(row map[string]any) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%v data bytes (packet %v): %v", row["size"], row["mtu-tried"], row["status"])
	if h, ok := row["host"]; ok {
		fmt.Fprintf(&b, " from %v", h)
	}
	if t, ok := row["time"]; ok {
		fmt.Fprintf(&b, " time=%v ms", t)
	}
	if m, ok := row["mtu"]; ok {
		fmt.Fprintf(&b, " (the path says mtu %v)", m)
	}
	return b.String()
}

// pingProbe is the probe over iputils ping: -M do, a few tries, and the answer read off its output.
// It keeps the timeout it started with until a reply tells it the path's round trip, unless the caller set one.
type pingProbe struct {
	bin      string
	base     pingSpec
	tries    int
	timeout  time.Duration
	userSet  bool
	maxRTT   float64 // the slowest reply so far, in milliseconds: a big packet takes longer than the first small one
	lastArgv []string
}

func (pp *pingProbe) probe(ctx context.Context, payload int) mtuProbe {
	q := pp.base
	q.Count, q.Size, q.HasSize, q.DF, q.Timeout, q.Deadline = pp.tries, payload, true, true, pp.timeout, 0
	argv := pingArgv(q)
	pp.lastArgv = argv
	cmd := exec.CommandContext(ctx, pp.bin, argv...)
	interrupt(cmd)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	runErr := cmd.Run() // before the buffers are read: arguments are evaluated first
	out := readProbe(so.String(), se.String(), runErr)
	if out.OK && !pp.userSet && out.RTT > pp.maxRTT {
		// From the slowest reply, and never under a second: on a slow link a full-size packet takes much
		// longer than the small one the first reply timed, and a timeout that is too short lowers the answer.
		pp.maxRTT = out.RTT
		pp.timeout = clampDur(time.Duration(out.RTT*4*float64(time.Millisecond)), time.Second, 2*time.Second)
	}
	return out
}

// readProbe turns one ping run's output into the probe's outcome. A reply is a yes. An MTU is named by a
// router's refusal, or by this box's own route in ping's "message too long" on stderr, and neither is a yes.
func readProbe(stdout, stderr string, runErr error) mtuProbe {
	lines, sum, other := parsePing(stdout)
	out := mtuProbe{Said: said(stdout, stderr)}
	for _, l := range lines {
		switch l["status"] {
		case "ok", "duplicate":
			out.OK = true
			if t, ok := l["time"].(float64); ok && (out.RTT == 0 || t < out.RTT) {
				out.RTT = t
			}
			out.Host, _ = l["host"].(string)
		default:
			if h, ok := l["mtu"].(int); ok && h > out.Hint {
				out.Hint, out.Why = h, fmt.Sprint(l["error-type"])
				out.Host, _ = l["error-from"].(string)
			}
		}
	}
	// This box's own route refusing to send: some iputils name the MTU ("message too long, mtu=1400", read from text only) and
	// iputils 20250605 only says "sendmsg: Message too large", which still means the size is over the route's MTU.
	for _, l := range append(other, strings.Split(stderr, "\n")...) {
		lc := strings.ToLower(l)
		if !strings.Contains(lc, "message too long") && !strings.Contains(lc, "message too large") {
			continue
		}
		if m := mtuIn.FindStringSubmatch(l); m != nil {
			var h int
			fmt.Sscan(m[1], &h)
			if h > out.Hint {
				out.Hint, out.Why = h, "local-mtu"
			}
		} else if out.Why == "" {
			out.Why = "local-too-big"
		}
	}
	if out.OK {
		out.Why, out.Hint = "ok", 0
		return out
	}
	if out.Why == "" {
		out.Why = "timeout"
	}
	// Anything else ping said on stderr is an error that isn't a size failing: no route, an output rule that
	// refused the probe. Counted as a refused size it would lower the answer with nothing said.
	var odd string
	for _, l := range strings.Split(stderr, "\n") {
		l = strings.TrimSpace(l)
		lc := strings.ToLower(l)
		if l == "" || strings.Contains(lc, "message too long") || strings.Contains(lc, "message too large") || strings.HasPrefix(lc, "ping: warning") {
			continue
		}
		odd = l
		break
	}
	// With -O every probe prints a line, a reply or "no answer yet", so a run with none didn't run: what
	// ping said instead is the error, wherever it printed it. It is not a size that failed.
	if len(lines) == 0 && len(sum) == 0 && out.Hint == 0 {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = strings.TrimSpace(strings.Join(other, "; "))
		}
		if msg == "" && runErr != nil {
			msg = runErr.Error()
		}
		if msg != "" {
			out.Err = pingErr(msg)
		}
	}
	if out.Err == "" && odd != "" {
		out.Err = pingErr(odd)
	}
	return out
}

func clampDur(d, lo, hi time.Duration) time.Duration {
	if d < lo {
		return lo
	}
	if d > hi {
		return hi
	}
	return d
}

// discoverMTU is /tool/ping with discover-mtu: the preflight, then the search, each probe shown as it is made.
func (s *Subsystem) discoverMTU(ctx context.Context, p pingSpec, args map[string]any) (map[string]any, error) {
	bin, err := look(s.o.Ping)
	if err != nil {
		return nil, err
	}
	head, floor := 28, 576
	if p.Target.Is6() {
		head, floor = 48, 1280
	}
	maxMTU := num(args, "max-mtu", 0)
	if maxMTU == 0 {
		maxMTU = 1500
		if p.Iface != "" {
			if m, err := interfaceMTU(p.Iface); err == nil && m > head {
				maxMTU = m
			}
		}
	}
	tries := num(args, "tries", 2)
	pp := &pingProbe{bin: bin, base: p, tries: tries, timeout: 2 * time.Second}
	if has(args, "timeout") {
		pp.timeout, pp.userSet = p.Timeout, true
	}
	watched := recon.Streaming(ctx)
	if !watched {
		// A run nobody watches lasts an hour at most. The search makes about 24 probes at the most, each
		// up to tries pings and a timeout long.
		slowest := pp.timeout
		if slowest < 2*time.Second {
			slowest = 2 * time.Second
		}
		if worst := 24 * (time.Duration(tries)*p.Interval + slowest); worst > MaxRun {
			return nil, recon.BadArg("tries", "E-TOOL-8", "discover-mtu could take %s at these settings, and a run nobody is watching lasts an hour at most: lower tries, interval or timeout", worst.Round(time.Minute))
		}
	}
	emit := func(row map[string]any) {
		if watched {
			recon.Emit(ctx, map[string]any{"text": pmtuText(row)})
		}
	}
	r, err := searchMTU(ctx, pp.probe, head, floor, maxMTU, emit)
	if err != nil {
		if (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) && len(r.Rows) > 0 {
			// Stopped: what was probed is returned, as a stopped ping returns its lines, and no MTU is claimed.
			out := map[string]any{"lines": r.Rows, "probes": r.Probes, "stopped": true,
				"warnings": []string{"stopped before the search finished, so no MTU is reported"}}
			if len(pp.lastArgv) > 0 {
				out["command"] = "ping " + shell(pp.lastArgv)
			}
			return out, nil
		}
		if errors.Is(err, errNoSmallReply) || recon.IsActionRefusal(err) {
			return nil, err
		}
		return nil, fmt.Errorf("discover-mtu: %w", err)
	}
	out := map[string]any{"lines": r.Rows, "path-mtu": r.Payload + head, "payload": r.Payload, "mtu-source": r.Source, "probes": r.Probes}
	if len(pp.lastArgv) > 0 {
		out["command"] = "ping " + shell(pp.lastArgv)
	}
	if len(r.Warnings) > 0 {
		out["warnings"] = r.Warnings
	}
	return out, nil
}

// checkDiscover refuses what discover-mtu has its own say about.
func checkDiscover(args map[string]any) error {
	for _, k := range []string{"size", "count", "pattern"} {
		if has(args, k) {
			return recon.BadArg(k, "E-TOOL-2", "discover-mtu with %s: the search sets that itself", k)
		}
	}
	if has(args, "deadline") {
		return recon.BadArg("deadline", "E-TOOL-2", "discover-mtu with deadline: a search stops when it has an answer, and a cut-off would leave it with none; stop it instead")
	}
	if flag(args, "arp-ping") || flag(args, "nd-ping") {
		return recon.BadArg("arp-ping", "E-TOOL-2", "discover-mtu with arp-ping or nd-ping: those stay on one link and have no MTU to find")
	}
	return nil
}

// said is ping's own words, squeezed to one short line, for an error that has to say what happened.
func said(stdout, stderr string) string {
	s := strings.Join(strings.Fields(strings.TrimSpace(stderr+" "+strings.ReplaceAll(stdout, "\n", " | "))), " ")
	if len(s) > 240 {
		s = s[:240] + "..."
	}
	return s
}
