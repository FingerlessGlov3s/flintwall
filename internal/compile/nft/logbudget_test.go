package nft

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// logSim is an independent reading of a log line and the chain it jumps to, from nft's words alone:
// what the kernel does with an update of a set with "limit rate over", a set lookup, "limit rate", a
// named counter and "return". A limit is a bucket of burst packets (5 when not given), full at the
// start, refilled at its rate, as nft_limit's is; a set holds at most its size, an entry going after
// its timeout with no update. A line it can't read fails the test, so the compiler can't write
// something this doesn't check.
type logSim struct {
	t        *testing.T
	lines    []string // the chain's lines, comments taken off
	sets     map[string]*simSet
	limits   map[string]*bucket // each line's shared limit, by line
	counters map[string]int
	logged   map[string]int // lines written, by the source's address
}

type simSet struct {
	size    int
	timeout time.Duration
	entries map[netip.Addr]*simEntry
}

type simEntry struct {
	expires time.Time
	b       *bucket
}

type bucket struct {
	rate   float64 // per second
	burst  float64
	tokens float64
	last   time.Time
}

func newBucket(rate float64, burst int, now time.Time) *bucket {
	return &bucket{rate: rate, burst: float64(burst), tokens: float64(burst), last: now}
}

// take says whether the bucket has a packet's token, taking it if so.
func (b *bucket) take(now time.Time) bool {
	b.tokens = min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

var (
	reComment = regexp.MustCompile(` comment "[^"]*"$`)
	reUpdate  = regexp.MustCompile(`^update @(\S+) \{ (ip6?) saddr and (\S+) limit rate over (\d+)/(second|minute) burst (\d+) packets \} counter name "([^"]+)" return$`)
	reMissing = regexp.MustCompile(`^(ip6?) saddr and (\S+) != @(\S+) counter name "([^"]+)"$`)
	reShared  = regexp.MustCompile(`^limit rate (\d+)/(second|minute)(?: burst (\d+) packets)? counter name "([^"]+)" log .*$`)
	reDecl    = regexp.MustCompile(`size (\d+);.* timeout (\d+)s;`)
)

func perSecond(n, unit string) float64 {
	v, _ := strconv.Atoi(n)
	if unit == "minute" {
		return float64(v) / 60
	}
	return float64(v)
}

// newLogSim finds a log line in a chain by its tag, and reads the chain it jumps to, if any.
func newLogSim(t *testing.T, out *Output, chain, tag string) *logSim {
	t.Helper()
	s := &logSim{t: t, sets: map[string]*simSet{}, limits: map[string]*bucket{}, counters: map[string]int{}, logged: map[string]int{}}
	ch := out.Chain(chain)
	if ch == nil {
		t.Fatalf("no chain %s", chain)
	}
	var line string
	for _, r := range flatRules(out, ch) {
		if r.Tag == tag {
			line = reComment.ReplaceAllString(r.Text, "")
		}
	}
	if line == "" {
		t.Fatalf("no %s line in %s", tag, chain)
	}
	if _, sub, ok := strings.Cut(line, " jump "); ok {
		sc := out.Chain(sub)
		if sc == nil {
			t.Fatalf("%s jumps to %s, which isn't compiled", tag, sub)
		}
		for _, r := range sc.Rules {
			s.lines = append(s.lines, reComment.ReplaceAllString(r.Text, ""))
		}
		for _, set := range out.Sets {
			m := reDecl.FindStringSubmatch(set.Decl())
			if m == nil || !strings.Contains(set.Decl(), "flags dynamic, timeout") {
				continue
			}
			size, _ := strconv.Atoi(m[1])
			secs, _ := strconv.Atoi(m[2])
			s.sets[set.Name] = &simSet{size: size, timeout: time.Duration(secs) * time.Second, entries: map[netip.Addr]*simEntry{}}
		}
	} else {
		// No budget: the line is its own shared limit. Read it from there as the chain's one line.
		i := strings.Index(line, "limit rate ")
		if i < 0 {
			t.Fatalf("%s has no limit: %s", tag, line)
		}
		s.lines = []string{line[i:]}
	}
	return s
}

func mask(t *testing.T, a netip.Addr, m string) netip.Addr {
	mk := netip.MustParseAddr(m).AsSlice()
	b := a.AsSlice()
	if len(mk) != len(b) {
		t.Fatalf("mask %s on %s", m, a)
	}
	for i := range b {
		b[i] &= mk[i]
	}
	out, _ := netip.AddrFromSlice(b)
	return out
}

func srcFamWord(a netip.Addr) string {
	if a.Is4() {
		return "ip"
	}
	return "ip6"
}

// send runs one packet from src at now through the lines, and says whether it was logged.
func (s *logSim) send(src netip.Addr, now time.Time) bool {
	for i, l := range s.lines {
		if m := reUpdate.FindStringSubmatch(l); m != nil {
			if m[2] != srcFamWord(src) {
				continue
			}
			set := s.sets[m[1]]
			if set == nil {
				s.t.Fatalf("no dynamic set %s with a size and a timeout", m[1])
			}
			key := mask(s.t, src, m[3])
			e := set.entries[key]
			if e != nil && !now.Before(e.expires) {
				delete(set.entries, key)
				e = nil
			}
			if e == nil {
				if len(set.entries) >= set.size {
					// Some may have expired: the kernel's garbage collection frees them in time.
					for k, x := range set.entries {
						if !now.Before(x.expires) {
							delete(set.entries, k)
						}
					}
				}
				if len(set.entries) >= set.size {
					continue // the update fails, and the line doesn't match
				}
				burst, _ := strconv.Atoi(m[6])
				e = &simEntry{b: newBucket(perSecond(m[4], m[5]), burst, now)}
				set.entries[key] = e
			}
			e.expires = now.Add(set.timeout)
			if e.b.take(now) {
				continue // under its budget: "over" doesn't match
			}
			s.counters[m[7]]++
			return false
		}
		if m := reMissing.FindStringSubmatch(l); m != nil {
			if m[1] != srcFamWord(src) {
				continue
			}
			if e := s.sets[m[3]].entries[mask(s.t, src, m[2])]; e == nil || !now.Before(e.expires) {
				s.counters[m[4]]++
			}
			continue
		}
		if m := reShared.FindStringSubmatch(l); m != nil {
			b := s.limits[l]
			if b == nil {
				burst := 5
				if m[3] != "" {
					burst, _ = strconv.Atoi(m[3])
				}
				b = newBucket(perSecond(m[1], m[2]), burst, now)
				s.limits[l] = b
			}
			if !b.take(now) {
				return false
			}
			s.counters[m[4]]++
			s.logged[src.String()]++
			return true
		}
		s.t.Fatalf("line %d isn't one this reads: %s", i, l)
	}
	return false
}

// flood sends perSecond packets a second for secs seconds from srcs in turn, and one packet from
// other at each whole second from the third on, right after the flood's packet at that instant.
func (s *logSim) flood(srcs []netip.Addr, other netip.Addr, perSecond, secs int) (otherLogged int) {
	start := time.Unix(1700000000, 0)
	for i := 0; i < perSecond*secs; i++ {
		now := start.Add(time.Duration(i) * time.Second / time.Duration(perSecond))
		s.send(srcs[i%len(srcs)], now)
		if i%perSecond == 0 && i/perSecond >= 2 && s.send(other, now) {
			otherLogged++
		}
	}
	return otherLogged
}

func budgetRows(per string) map[string][]map[string]any {
	rows := rule(map[string]any{"from": "WAN", "to": "LAN", "protocol": []string{"udp"}, "dst-port": []string{"5353"}, "name": "mdns-in", "action": "drop", "log": true})
	pol := map[string]any{"from": "WAN", "to": "LAN", "default-action": "drop", "log-default": true}
	if per != "" {
		pol["log-default-per-source"] = per
	}
	rows[fw.PolicyPath] = []map[string]any{pol}
	return rows
}

func spoofed(base netip.Addr, n int) []netip.Addr {
	out := make([]netip.Addr, n)
	a := base
	for i := range out {
		out[i] = a
		a = a.Next()
	}
	return out
}

// ruleLogTag is the tag of the chain's rule log line.
func ruleLogTag(t *testing.T, out *Output, chain string) string {
	t.Helper()
	for _, r := range flatRules(out, out.Chain(chain)) {
		if strings.HasPrefix(r.Tag, "rule:") && strings.HasSuffix(r.Tag, ":log") {
			return r.Tag
		}
	}
	t.Fatalf("no rule's log line in %s", chain)
	return ""
}

// A-763: with a per-source budget, a flood from one source, or spoofed from inside one /24 or /64,
// leaves the shared limit room for another network's drops, on both families, on the default's log
// and a rule's. The controls are the same floods with the budget off, where the other source's drops
// are never logged.
func TestAPerSourceBudgetKeepsAnotherSourceInTheLog(t *testing.T) {
	const secs = 10
	one4, other4 := []netip.Addr{netip.MustParseAddr("198.51.100.7")}, netip.MustParseAddr("203.0.113.9")
	one6, other6 := []netip.Addr{netip.MustParseAddr("2001:db8:b::7")}, netip.MustParseAddr("2001:db8:c::9")
	spoof4, spoof6 := spoofed(netip.MustParseAddr("198.51.100.0"), 256), spoofed(netip.MustParseAddr("2001:db8:b::"), 65536)
	cases := []struct {
		name      string
		flood     []netip.Addr
		other     netip.Addr
		per       string
		wantOther bool
		maxFlood  int // the flood's lines at most: as one network, its burst and its rate over the run
	}{
		{"IPv4, one source", one4, other4, "1/second", true, 2 + secs},
		{"IPv4, spoofed inside a /24", spoof4, other4, "1/second", true, 2 + secs},
		{"IPv4, the next /24 is another network", one4, netip.MustParseAddr("198.51.101.7"), "1/second", true, 2 + secs},
		{"IPv4, a burst given", one4, other4, "1/second:4", true, 4 + secs},
		{"IPv6, one source", one6, other6, "1/second", true, 2 + secs},
		{"IPv6, spoofed inside a /64", spoof6, other6, "1/second", true, 2 + secs},
		{"IPv6, the next /64 is another network", one6, netip.MustParseAddr("2001:db8:b:1::7"), "1/second", true, 2 + secs},
		{"IPv4, one source, none (control)", one4, other4, "none", false, 5 + 10*secs},
		{"IPv4, spoofed, unset (control)", spoof4, other4, "", false, 5 + 10*secs},
		{"IPv6, one source, none (control)", one6, other6, "none", false, 5 + 10*secs},
		{"IPv6, spoofed, none (control)", spoof6, other6, "none", false, 5 + 10*secs},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := compile(t, budgetRows(c.per))
			for _, tag := range []string{"implicit:default-log", ruleLogTag(t, out, "pair_WAN.LAN")} {
				s := newLogSim(t, out, "pair_WAN.LAN", tag)
				got := s.flood(c.flood, c.other, 1000, secs)
				if (got > 0) != c.wantOther {
					t.Errorf("%s: the other source's drops were logged %d times, want logged: %v", tag, got, c.wantOther)
				}
				floodLogs := 0
				for _, a := range c.flood {
					floodLogs += s.logged[a.String()]
				}
				if floodLogs > c.maxFlood || floodLogs == 0 {
					t.Errorf("%s: the flood was logged %d times, want 1 to %d", tag, floodLogs, c.maxFlood)
				}
			}
		})
	}
}

// A-763: a network the full set has no room for is counted, and left to the shared limit, never
// silent. 65,536 /64s fill the set; IPv4's documentation ranges have too few /24s to fill it, so this
// is IPv6 only (the IPv4 lines differ only in the key, which the test above covers). After the
// timeout with nothing from the others, there's room again: the positive control.
func TestAFullBudgetSetIsCounted(t *testing.T) {
	out := compile(t, budgetRows("1/second"))
	s := newLogSim(t, out, "pair_WAN.LAN", "implicit:default-log")
	base := PairCounter(fw.Pair{From: "WAN", To: "LAN"}, "default")
	start := time.Unix(1700000000, 0)
	for i := 0; i < SourceBudgetSize; i++ {
		b := netip.MustParseAddr("2001:db8::").As16()
		b[6], b[7] = byte(i>>8), byte(i)
		s.send(netip.AddrFrom16(b), start)
	}
	if s.counters[LogSetFull(base)] != 0 {
		t.Fatalf("the set was full before it held %d networks: %v", SourceBudgetSize, s.counters)
	}
	late := netip.MustParseAddr("2001:db8:1::9")
	logged := 0
	for i := 0; i < 20; i++ {
		if s.send(late, start.Add(time.Duration(30+i)*time.Second)) {
			logged++
		}
	}
	if s.counters[LogSetFull(base)] != 20 {
		t.Errorf("a network with no room should be counted each time: %d of 20", s.counters[LogSetFull(base)])
	}
	if logged == 0 || s.counters[LogHeld(base)] != 0 {
		t.Errorf("with no room, the shared limit alone decides: logged %d, held %d", logged, s.counters[LogHeld(base)])
	}
	before := s.counters[LogSetFull(base)]
	s.send(late, start.Add(61*time.Second+time.Millisecond))
	if s.counters[LogSetFull(base)] != before {
		t.Errorf("after the timeout the set should have room")
	}
}

// A-763: the counters status reads are on the lines, and what's held never reaches the shared
// limit. The budget covers log-default and a rule's log=yes, not the invalid row. A new budget is a
// new set, declared with its size and timeout.
func TestABudgetsLinesAndCounters(t *testing.T) {
	rows := budgetRows("1/second")
	rows[fw.PolicyPath][0]["log-invalid"] = true
	out := compile(t, rows)
	p := fw.Pair{From: "WAN", To: "LAN"}
	base := PairCounter(p, "default")
	s := newLogSim(t, out, "pair_WAN.LAN", "implicit:default-log")
	now := time.Unix(1700000000, 0)
	for i := 0; i < 10; i++ {
		s.send(netip.MustParseAddr("192.0.2.5"), now)
	}
	if s.counters[LogHeld(base)] != 8 || s.counters[LogLines(base)] != 2 {
		t.Errorf("10 packets at once, a burst of 2: held %d, logged %d", s.counters[LogHeld(base)], s.counters[LogLines(base)])
	}
	declared := strings.Join(out.Counters, " ")
	for _, n := range []string{LogSeen(base), LogHeld(base), LogSetFull(base), LogLines(base)} {
		if !strings.Contains(declared, n) {
			t.Errorf("counter %s isn't declared", n)
		}
	}
	invalid := false
	for _, r := range out.Chain("pair_WAN.LAN").Rules {
		if strings.HasSuffix(r.Tag, "invalid-log") {
			invalid = true
			if strings.Contains(r.Text, " jump ") {
				t.Errorf("the invalid row has no per-source budget: %s", r.Text)
			}
		}
	}
	if !invalid {
		t.Errorf("no invalid-log line to check")
	}
	v4, v6 := SourceBudgetSet(p, SourceBudget("1/second"), 4), SourceBudgetSet(p, SourceBudget("1/second"), 6)
	if v4 == SourceBudgetSet(p, SourceBudget("2/second"), 4) || v4 == SourceBudgetSet(p, SourceBudget("1/second:4"), 4) || v4 != SourceBudgetSet(p, SourceBudget("1/second:2"), 4) {
		t.Errorf("a new budget should be a new set, and the same budget the same set: %s", v4)
	}
	found := 0
	for _, set := range out.Sets {
		if set.Name == v4 || set.Name == v6 {
			found++
			if !set.Dyn || set.Timeout != SourceBudgetTimeout || !strings.Contains(set.Decl(), fmt.Sprintf("size %d;", SourceBudgetSize)) {
				t.Errorf("%s: %s", set.Name, set.Decl())
			}
		}
	}
	if found != 2 {
		t.Errorf("want sets %s and %s: %v", v4, v6, out.Sets)
	}
	if strings.Contains(compile(t, budgetRows("none")).Text(), " jump lb") {
		t.Errorf("with the budget off, nothing jumps to a budget chain")
	}
}
