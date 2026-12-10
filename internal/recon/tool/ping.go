package tool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// pingSpec is a validated /tool/ping run.
type pingSpec struct {
	Target     netip.Addr
	Count      int
	Interval   time.Duration
	Size       int
	DF         bool
	Src        string // an address for -I
	Iface      string
	TTL        int
	Mark       uint32
	DSCP       int
	HasDSCP    bool
	Timeout    time.Duration
	Deadline   time.Duration
	Pattern    string
	DNS        bool
	HasTTL     bool
	HasSize    bool
	TableGiven bool
}

// pingArgv is ping's command line. -O reports a missing reply as it is given up on, so a timeout is
// a line like any other.
func pingArgv(p pingSpec) []string {
	v := []string{"-O"}
	if p.Target.Is6() {
		v = append(v, "-6")
	} else {
		v = append(v, "-4")
	}
	if !p.DNS {
		v = append(v, "-n")
	}
	if p.Count > 0 {
		v = append(v, "-c", strconv.Itoa(p.Count))
	}
	v = append(v, "-i", secs(p.Interval), "-W", secs(p.Timeout))
	if p.HasSize {
		v = append(v, "-s", strconv.Itoa(p.Size))
	}
	if p.DF {
		v = append(v, "-M", "do")
	}
	if p.Src != "" {
		v = append(v, "-I", p.Src)
	} else if p.Iface != "" {
		v = append(v, "-I", p.Iface)
	}
	if p.HasTTL {
		v = append(v, "-t", strconv.Itoa(p.TTL))
	}
	if p.Mark != 0 {
		v = append(v, "-m", strconv.FormatUint(uint64(p.Mark), 10))
	}
	if p.HasDSCP {
		v = append(v, "-Q", strconv.Itoa(p.DSCP<<2))
	}
	if p.Deadline > 0 {
		v = append(v, "-w", secs(p.Deadline))
	}
	if p.Pattern != "" {
		v = append(v, "-p", p.Pattern)
	}
	return append(v, p.Target.String())
}

// pingErr is ping's own message as the tool's error: ping starts most of its messages with "ping: " already
// (ping: connect: Network unreachable), so the prefix is said once, not twice (A-4379).
func pingErr(msg string) string { return "ping: " + strings.TrimPrefix(msg, "ping: ") }

func secs(d time.Duration) string { return strconv.FormatFloat(d.Seconds(), 'f', -1, 64) }

var (
	pingReply   = regexp.MustCompile(`^(\d+) bytes from (\S+?)(?: \(([^)]+)\))?: icmp_seq=(\d+)(?: ttl=(\d+))?(?: time=([\d.]+) ms)?(.*)$`)
	pingError   = regexp.MustCompile(`^From (\S+?)(?: \(([^)]+)\))?(?: icmp_seq=(\d+))? (.+)$`)
	pingMissing = regexp.MustCompile(`^no answer yet for icmp_seq=(\d+)`)
	pingTotals  = regexp.MustCompile(`^(\d+) packets transmitted, (\d+) (?:packets )?received(?:, \+(\d+) (?:errors|duplicates))*,? ?(?:\+\d+ \w+, )?(\d+(?:\.\d+)?)% packet loss`)
	pingRTT     = regexp.MustCompile(`^r(?:tt|ound-trip) min/avg/max(?:/mdev)? = ([\d.]+)/([\d.]+)/([\d.]+)`)
	mtuIn       = regexp.MustCompile(`mtu ?[=:]? ?(\d+)`)
)

// errorWord names what a router said, from ping's text.
func errorWord(text string) string {
	t := strings.ToLower(text)
	switch {
	case strings.Contains(t, "frag needed"), strings.Contains(t, "fragmentation needed"):
		return "fragmentation-needed"
	case strings.Contains(t, "packet too big"):
		return "packet-too-big"
	case strings.Contains(t, "time to live exceeded"), strings.Contains(t, "hop limit exceeded"), strings.Contains(t, "time exceeded"):
		return "ttl-exceeded"
	}
	t = strings.TrimSpace(strings.NewReplacer("destination ", "", "unreachable", "unreachable").Replace(t))
	if i := strings.Index(t, " ("); i > 0 {
		t = t[:i]
	}
	return strings.Join(strings.Fields(strings.NewReplacer(",", " ", ":", " ").Replace(t)), "-")
}

// probeLine is where a probe with this sequence number already stands among lines as a timeout (a router's error
// replaces it) or, with errToo set, as a timeout or an error (a timeout adds nothing after either), or -1.
func probeLine(lines []map[string]any, seq any, errToo bool) int {
	if _, ok := seq.(int); !ok {
		return -1
	}
	for i := len(lines) - 1; i >= 0; i-- {
		if lines[i]["seq"] != seq {
			continue
		}
		_, isErr := lines[i]["error-type"]
		if lines[i]["status"] == "timeout" || (errToo && isErr) {
			return i
		}
	}
	return -1
}

// parsePing reads ping's output into a line each, and the summary.
func parsePing(out string) (lines []map[string]any, sum map[string]any, other []string) {
	sum = map[string]any{}
	seen := map[int]bool{}
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimRight(l, "\r ")
		if l == "" {
			continue
		}
		switch {
		case pingReply.MatchString(l):
			m := pingReply.FindStringSubmatch(l)
			seq, _ := strconv.Atoi(m[4])
			size, _ := strconv.Atoi(m[1])
			row := map[string]any{"seq": seq, "host": m[2], "size": size, "status": "ok", "duplicate": false}
			if m[3] != "" {
				row["host"], row["name"] = m[3], m[2]
			}
			if m[5] != "" {
				ttl, _ := strconv.Atoi(m[5])
				row["ttl"] = ttl
			}
			if m[6] != "" {
				f, _ := strconv.ParseFloat(m[6], 64)
				row["time"] = f
			}
			if strings.Contains(m[7], "DUP!") || seen[seq] {
				row["duplicate"], row["status"] = true, "duplicate"
			}
			seen[seq] = true
			lines = append(lines, row)
		case pingMissing.MatchString(l):
			seq, _ := strconv.Atoi(pingMissing.FindStringSubmatch(l)[1])
			if probeLine(lines, seq, true) < 0 {
				lines = append(lines, map[string]any{"seq": seq, "status": "timeout", "duplicate": false})
			}
		case pingError.MatchString(l):
			m := pingError.FindStringSubmatch(l)
			row := map[string]any{"error-from": m[1], "error-type": errorWord(m[4]), "status": errorWord(m[4]), "duplicate": false}
			if m[3] != "" {
				row["seq"], _ = strconv.Atoi(m[3])
			}
			if mm := mtuIn.FindStringSubmatch(m[4]); mm != nil {
				row["mtu"], _ = strconv.Atoi(mm[1])
			}
			if i := probeLine(lines, row["seq"], false); i >= 0 {
				// A router's error and the timeout ping gives the same probe up with are one probe: the error
				// takes the timeout's place.
				lines[i] = row
				continue
			}
			lines = append(lines, row)
		case pingTotals.MatchString(l):
			m := pingTotals.FindStringSubmatch(l)
			sent, _ := strconv.Atoi(m[1])
			got, _ := strconv.Atoi(m[2])
			sum["sent"], sum["received"], sum["packet-loss"] = sent, got, m[4]
		case pingRTT.MatchString(l):
			m := pingRTT.FindStringSubmatch(l)
			sum["min-rtt"], sum["avg-rtt"], sum["max-rtt"] = m[1], m[2], m[3]
		case strings.HasPrefix(l, "PING ") || strings.HasPrefix(l, "---"):
		default:
			other = append(other, l)
		}
	}
	return lines, sum, other
}

// ping runs /tool/ping.
func (s *Subsystem) ping(ctx context.Context, e *schema.Effective, args map[string]any) (map[string]any, error) {
	arp, nd := flag(args, "arp-ping"), flag(args, "nd-ping")
	if arp && nd {
		return nil, recon.BadArg("nd-ping", "E-TOOL-1", "arp-ping and nd-ping are different tools: pick one")
	}
	if has(args, "src-address") && has(args, "interface") {
		return nil, recon.BadArg("interface", "E-TOOL-1", "src-address and interface together: ping has one -I, so pick the interface or the address (an <interface> source is the interface's address)")
	}
	if has(args, "table") && has(args, "interface") {
		return nil, recon.BadArg("table", "E-TOOL-1", "interface and table together: the table decides the path")
	}
	t, err := target(ctx, args)
	if err != nil {
		return nil, err
	}
	disc := flag(args, "discover-mtu")
	if disc {
		if err := checkDiscover(args); err != nil {
			return nil, err
		}
	} else if has(args, "max-mtu") || has(args, "tries") {
		return nil, recon.BadArg("max-mtu", "E-TOOL-2", "max-mtu and tries are for discover-mtu")
	}
	if arp || nd {
		return s.neighbourPing(ctx, e, args, t, nd)
	}
	every := time.Second
	if disc {
		every = 200 * time.Millisecond // between the tries at one size
	}
	// A caller watching pings until it stops, as a shell's ping does; one waiting for the answer gets four (A-4912).
	p := pingSpec{Target: t, Count: num(args, "count", watchedDefault(ctx, 4)), Interval: dur(args, "interval", every), Size: num(args, "size", 56),
		DF: flag(args, "do-not-fragment"), Iface: str(args, "interface"), TTL: num(args, "ttl", 64), DSCP: num(args, "dscp", 0),
		Timeout: dur(args, "timeout", 10*time.Second), Deadline: dur(args, "deadline", 0), Pattern: strings.ToLower(str(args, "pattern")), DNS: flag(args, "use-dns"),
		HasTTL: has(args, "ttl"), HasSize: has(args, "size"), HasDSCP: has(args, "dscp")}
	if p.Interval < 2*time.Millisecond {
		return nil, recon.BadArg("interval", "E-TOOL-3", "interval is 2ms or more")
	}
	if !disc {
		if err := endless(ctx, p.Count, time.Duration(p.Count)*p.Interval); err != nil {
			return nil, err
		}
	}
	var warnings []string
	if p.DF && p.Size > 0 && p.Iface != "" {
		if ifc, err := interfaceMTU(p.Iface); err == nil {
			head := 28
			if t.Is6() {
				head = 48
			}
			if p.Size+head > ifc {
				warnings = append(warnings, fmt.Sprintf("do-not-fragment with size %d needs a path MTU of %d, and %s has %d", p.Size, p.Size+head, p.Iface, ifc))
			}
		}
	}
	if len(p.Pattern)%2 == 1 {
		p.Pattern = "0" + p.Pattern
	}
	if src := str(args, "src-address"); src != "" {
		a, err := s.source(e, src, t.Is6())
		if err != nil {
			return nil, err
		}
		p.Src = a.String()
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
		p.Mark = mark
	}
	if disc {
		return s.discoverMTU(ctx, p, args)
	}
	bin, err := look(s.o.Ping)
	if err != nil {
		return nil, err
	}
	argv := pingArgv(p)
	cmd := exec.CommandContext(ctx, bin, argv...)
	interrupt(cmd)
	stdout := &tailBuffer{max: maxKept}
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = live(ctx, stdout), &stderr
	runErr := cmd.Run()
	lines, sum, other := parsePing(stdout.String())
	if stdout.Dropped() > 0 {
		other = append(other, fmt.Sprintf("the first %d lines of this run were shown as they came and are not kept here", stdout.Dropped()))
	}
	if len(sum) == 0 && len(lines) == 0 {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg == "" && runErr != nil {
			msg = runErr.Error()
		}
		return nil, errors.New(pingErr(msg))
	}
	out := map[string]any{"command": "ping " + shell(argv), "lines": lines}
	for k, v := range sum {
		out[k] = v
	}
	if text := strings.TrimSpace(stderr.String()); text != "" {
		other = append(other, strings.Split(text, "\n")...)
	}
	if len(other) > 0 {
		out["messages"] = other
	}
	if len(warnings) > 0 {
		out["warnings"] = warnings
	}
	return out, nil
}

// notFor says which arguments an ARP or neighbour solicitation can't use (A-512).
var notFor = []string{"size", "do-not-fragment", "ttl", "table", "dscp", "pattern", "use-dns", "discover-mtu", "max-mtu", "tries"}

var (
	arpingReply = regexp.MustCompile(`^(?:Unicast|Broadcast) (?:reply|request) from (\S+) \[([0-9A-Fa-f:]+)\]\s+([\d.]+)ms`)
	arpingTotal = regexp.MustCompile(`^Sent (\d+) probes`)
	ndiscMAC    = regexp.MustCompile(`^Target link-layer address: ([0-9A-Fa-f:]+)`)
	ndiscFrom   = regexp.MustCompile(`^\s*from (\S+)`)
)

// neighbourPing is arp-ping and nd-ping: who has the address, on this link.
func (s *Subsystem) neighbourPing(ctx context.Context, e *schema.Effective, args map[string]any, t netip.Addr, nd bool) (map[string]any, error) {
	word := map[bool]string{true: "nd-ping", false: "arp-ping"}[nd]
	for _, k := range notFor {
		if has(args, k) {
			return nil, recon.BadArg(k, "E-TOOL-2", "%s with %s: that argument doesn't apply to it", word, k)
		}
	}
	if nd && !t.Is6() {
		return nil, recon.BadArg("address", "E-TOOL-3", "nd-ping needs an IPv6 address")
	}
	if !nd && !t.Is4() {
		return nil, recon.BadArg("address", "E-TOOL-3", "arp-ping needs an IPv4 address")
	}
	iface := str(args, "interface")
	if iface == "" {
		return nil, recon.BadArg("interface", "E-TOOL-3", "%s needs the interface to ask on", word)
	}
	count := num(args, "count", 4)
	interval := dur(args, "interval", time.Second)
	timeout := dur(args, "timeout", 10*time.Second)
	if count < 1 {
		return nil, recon.BadArg("count", "E-TOOL-3", "%s needs a count of 1 or more: it has no mode that runs until stopped", word)
	}
	src := ""
	if v := str(args, "src-address"); v != "" {
		a, err := s.source(e, v, t.Is6())
		if err != nil {
			return nil, err
		}
		src = a.String()
	}
	var bin string
	var argv []string
	var err error
	if nd {
		bin, err = look(s.o.Ndisc6)
		argv = []string{"-n", "-r", strconv.Itoa(count), "-w", strconv.Itoa(int(interval / time.Millisecond))}
		if src != "" {
			argv = append(argv, "-s", src)
		}
		argv = append(argv, t.String(), iface)
	} else {
		// iputils' arping takes -i in whole seconds, and refuses 0.5 (read on the lab's 20250605).
		if interval < time.Second || interval%time.Second != 0 {
			return nil, recon.BadArg("interval", "E-TOOL-3", "arp-ping's interval is whole seconds, as arping takes it: %s isn't", interval)
		}
		bin, err = look(s.o.Arping)
		deadline := time.Duration(count)*interval + timeout
		if d := dur(args, "deadline", 0); d > 0 {
			deadline = d
		}
		argv = []string{"-c", strconv.Itoa(count), "-i", secs(interval), "-w", strconv.Itoa(int(deadline.Round(time.Second)/time.Second) + 1), "-I", iface}
		if src != "" {
			argv = append(argv, "-s", src)
		}
		argv = append(argv, t.String())
	}
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, bin, argv...)
	interrupt(cmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = live(ctx, &stdout), &stderr
	runErr := cmd.Run()
	var lines []map[string]any
	sent, got := count, 0
	seq := 0
	for _, l := range strings.Split(stdout.String(), "\n") {
		l = strings.TrimRight(l, "\r ")
		switch {
		case arpingReply.MatchString(l):
			m := arpingReply.FindStringSubmatch(l)
			f, _ := strconv.ParseFloat(m[3], 64)
			lines = append(lines, map[string]any{"seq": seq, "host": m[1], "mac": strings.ToLower(m[2]), "time": f, "status": "ok", "duplicate": false})
			seq++
			got++
		case arpingTotal.MatchString(l):
			sent, _ = strconv.Atoi(arpingTotal.FindStringSubmatch(l)[1])
		case ndiscMAC.MatchString(l):
			lines = append(lines, map[string]any{"seq": seq, "mac": strings.ToLower(ndiscMAC.FindStringSubmatch(l)[1]), "status": "ok", "duplicate": false})
			seq++
			got++
		case ndiscFrom.MatchString(l) && len(lines) > 0:
			lines[len(lines)-1]["host"] = ndiscFrom.FindStringSubmatch(l)[1]
		}
	}
	if len(lines) == 0 && runErr != nil && stderr.Len() > 0 {
		var ee *exec.ExitError
		if !errors.As(runErr, &ee) || strings.TrimSpace(stderr.String()) != "" {
			return nil, errors.New(word + ": " + strings.TrimSpace(stderr.String()))
		}
	}
	loss := 100.0
	if sent > 0 {
		loss = float64(sent-got) * 100 / float64(sent)
	}
	return map[string]any{"command": filepathBase(bin) + " " + shell(argv), "lines": lines, "sent": sent, "received": got,
		"packet-loss": strconv.FormatFloat(loss, 'f', -1, 64)}, nil
}

func filepathBase(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}
