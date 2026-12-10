package trial

import (
	"slices"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)

func before() Before {
	return Before{
		Revision: 9, Forwarding4: true, Forwarding6: true,
		Interfaces: []string{"02:00:00:00:00:01", "02:00:00:00:00:02"},
		Management: []string{"192.0.2.10:22", "[2001:db8::10]:22"},
		Up: []Item{
			{Kind: "pppoe", Path: "/interface/pppoe-client", Row: "wan", Field: "state", Want: "connected", Family: "ipv4"},
			{Kind: "prefix", Path: "/ipv6/pool", Row: "lan-pd", Field: "state", Want: "delegated", Family: "ipv6"},
		},
		HealthChecks: []string{"isp-gw"},
		BaseChains: []string{
			"inet flintwall forward: type filter hook forward priority filter policy drop",
			"inet flintwall input: type filter hook input priority filter policy drop",
		},
		ListenersRead: true,
		Listeners:     []string{"tcp 0.0.0.0:8080 -> LAN", "tcp [::]:8080 -> LAN"},
		ListenerIDs:   []string{"tcp 0.0.0.0:22", "tcp 0.0.0.0:8080", "tcp [::]:22", "tcp [::]:8080"},
	}
}

// healthy is what a good trial reads.
func healthy(b Before) Readings {
	r := Readings{Pool: "healthy", Mounted: map[string]bool{}, Core: Core{Answered: true, Running: 9, Head: 9},
		FirewallTable: true, BaseChains: b.BaseChains, Forwarding4: true, Forwarding6: true, Interfaces: map[string]bool{}, Listening: map[string]bool{},
		Answers: map[string]bool{}, Items: map[string]string{},
		ListenersRead: true, Listeners: b.Listeners, ListenerIDs: map[string]string{"tcp 0.0.0.0:22": "management", "tcp [::]:22": "management", "tcp 0.0.0.0:8080": "exposed", "tcp [::]:8080": "exposed"}}
	for _, m := range Mounts {
		r.Mounted[m] = true
	}
	for _, i := range b.Interfaces {
		r.Interfaces[i] = true
	}
	for _, a := range b.Management {
		r.Listening[a], r.Answers[a] = true, true
	}
	for _, it := range b.Up {
		r.Items[it.String()] = it.Want
	}
	r.Items[Item{Kind: "route-check", Path: "/routing/check", Row: "isp-gw", Field: "state", Want: "up"}.String()] = "up"
	return r
}

func statusOf(rs []Result, name string) string {
	for _, r := range rs {
		if r.Name == name {
			return r.Status
		}
	}
	return "missing"
}

// T-UPD-4's unit half: each check fails alone, against a box where every check passes.
func TestEachCheckFailsAlone(t *testing.T) {
	b := before()
	good := Evaluate(b, healthy(b))
	for _, r := range good {
		if r.Status != Pass {
			t.Fatalf("the control has a check that doesn't pass: %s", r)
		}
	}
	if len(good) != 11 {
		t.Fatalf("%d checks, want 11: %v", len(good), good)
	}
	pppoe := b.Up[0].String()
	prefix := b.Up[1].String()
	breaks := map[string]func(*Readings){
		"pool":            func(r *Readings) { r.Pool = "pool 'zroot' is DEGRADED" },
		"pool, a dataset": func(r *Readings) { r.Mounted["/config"] = false },
		"core":            func(r *Readings) { r.Core = Core{Err: "connection refused"} },
		"core, behind":    func(r *Readings) { r.Core.Head = 10 },
		"core, failsafe":  func(r *Readings) { r.Core.Alarms = []string{"failsafe"} },
		"core, in flight": func(r *Readings) { r.Core.InFlight = true },
		"firewall":        func(r *Readings) { r.FirewallTable = false },
		"base chains, policy": func(r *Readings) {
			r.BaseChains = []string{r.BaseChains[0], "inet flintwall input: type filter hook input priority filter policy accept"}
		},
		"base chains, missing":      func(r *Readings) { r.BaseChains = r.BaseChains[:1] },
		"listeners, a new IPv4 one": func(r *Readings) { r.Listeners = append(slices.Clone(r.Listeners), "tcp 0.0.0.0:9000 -> LAN") },
		"listeners, a new IPv6 one": func(r *Readings) { r.Listeners = append(slices.Clone(r.Listeners), "udp [::]:5353 -> WAN") },
		"listeners, a known one on a new zone": func(r *Readings) {
			r.Listeners = append(slices.Clone(r.Listeners), "tcp [::]:8080 -> WAN")
		},
		"listeners, the core not answering": func(r *Readings) { r.ListenersRead, r.ListenersErr = false, "connection refused" },
		"forwarding":                        func(r *Readings) { r.Forwarding6 = false },
		"interfaces":                        func(r *Readings) { delete(r.Interfaces, "02:00:00:00:00:02") },
		"management":                        func(r *Readings) { r.Answers["[2001:db8::10]:22"] = false },
		"management, not listening":         func(r *Readings) { r.Listening["192.0.2.10:22"] = false },
		pppoe:                               func(r *Readings) { r.Items[pppoe] = "connecting" },
		prefix:                              func(r *Readings) { delete(r.Items, prefix) },
		"health-check isp-gw": func(r *Readings) {
			r.Items[Item{Kind: "route-check", Path: "/routing/check", Row: "isp-gw", Field: "state", Want: "up"}.String()] = "down"
		},
	}
	for name, brk := range breaks {
		r := healthy(b)
		brk(&r)
		check, _, _ := strings.Cut(name, ",")
		got := Evaluate(b, r)
		bad := 0
		for _, x := range got {
			if x.Status != Pass {
				bad++
			}
		}
		if statusOf(got, check) == Pass || bad != 1 {
			t.Errorf("%s broken: %s is %s, %d not passing", name, check, statusOf(got, check), bad)
		}
	}
	// Something that wasn't healthy before doesn't count: a WAN down before the update isn't in Up.
	b.Up = b.Up[1:]
	r := healthy(b)
	r.Items[pppoe] = "connecting"
	for _, x := range Evaluate(b, r) {
		if x.Status != Pass {
			t.Errorf("a check that wasn't healthy before counted: %s", x)
		}
	}
}

func TestDecide(t *testing.T) {
	b := before()
	s := Defaults
	pass := Evaluate(b, healthy(b))
	r := healthy(b)
	r.Items[b.Up[0].String()] = "connecting"
	slowWAN := Evaluate(b, r)
	r = healthy(b)
	r.Core = Core{Err: "refused"}
	noCore := Evaluate(b, r)

	cases := []struct {
		name string
		s    Settings
		in   Input
		want string
	}{
		{"all pass", s, Input{Results: pass, Elapsed: 20 * time.Second}, ActCommit},
		{"a WAN within grace", s, Input{Results: slowWAN, Elapsed: 100 * time.Second}, ActWait},
		{"a WAN past grace", s, Input{Results: slowWAN, Elapsed: 180 * time.Second}, ActFail},
		{"a WAN past grace, strictness core", Settings{Strictness: "core", Confirm: "auto", Grace: s.Grace, Timeout: s.Timeout}, Input{Results: slowWAN, Elapsed: 200 * time.Second}, ActCommit},
		{"the core within timeout", s, Input{Results: noCore, Elapsed: 250 * time.Second}, ActWait},
		{"the core past timeout", s, Input{Results: noCore, Elapsed: 300 * time.Second}, ActFail},
		{"the core, strictness core too", Settings{Strictness: "core", Grace: s.Grace, Timeout: s.Timeout}, Input{Results: noCore, Elapsed: 300 * time.Second}, ActFail},
		{"manual, no keep yet", Settings{Strictness: "full", Confirm: "manual", ConfirmTimeout: 15 * time.Minute, Grace: s.Grace, Timeout: s.Timeout}, Input{Results: pass, PassedFor: time.Minute}, ActAwaitKeep},
		{"manual, keep", Settings{Strictness: "full", Confirm: "manual", ConfirmTimeout: 15 * time.Minute, Grace: s.Grace, Timeout: s.Timeout}, Input{Results: pass, PassedFor: time.Minute, Keep: true}, ActCommit},
		{"manual, timed out", Settings{Strictness: "full", Confirm: "manual", ConfirmTimeout: 15 * time.Minute, Grace: s.Grace, Timeout: s.Timeout}, Input{Results: pass, PassedFor: 15 * time.Minute}, ActFail},
		{"revert", s, Input{Results: pass, Revert: true}, ActFail},
		{"a check failed for good", s, Input{Results: []Result{{Name: "x", Kind: KindCore, Status: Fail}}}, ActFail},
	}
	for _, c := range cases {
		d := Decide(c.s, c.in)
		if d.Action != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, d.Action, d.Reason, c.want)
		}
	}
	if d := Decide(s, Input{Results: pass, Revert: true}); d.Result != ResultReverted {
		t.Errorf("revert's result %s", d.Result)
	}
	if d := Decide(s, Input{Results: noCore, Elapsed: 300 * time.Second}); !strings.Contains(d.Reason, "core") || d.Result != ResultFailed {
		t.Errorf("the reason names the check: %+v", d)
	}
	// Progress counts passing checks, for feeding the watchdog only when it grows.
	if a, b := Decide(s, Input{Results: noCore}).Progress, Decide(s, Input{Results: pass}).Progress; a >= b {
		t.Errorf("progress %d and %d", a, b)
	}
}

func TestAssess(t *testing.T) {
	rec := func(stages ...string) *Record {
		r := &Record{Dataset: "zroot/ROOT/fw-1.1.0", ToVersion: "1.1.0"}
		for _, s := range stages {
			r.Reached(s, "", t0)
		}
		return r
	}
	old := "zroot/ROOT/fw-1.0.0"
	cases := []struct {
		name string
		r    *Record
		b    Boot
		want []string
	}{
		{"no record", nil, Boot{Running: old}, nil},
		{"the trial itself, still running", rec(StageArmed, StageOSReached), Boot{Running: "zroot/ROOT/fw-1.1.0", TrialExists: true}, nil},
		{"the trial wrote its failure", &Record{Dataset: "zroot/ROOT/fw-1.1.0", ToVersion: "1.1.0", Result: ResultFailed, Reason: "health check core: fail"}, Boot{Running: old, TrialExists: true}, []string{"failed", "health check core"}},
		{"a hang the watchdog reset", rec(StageArmed, StageRebooting, StageOSReached, StageWatchdog), Boot{Running: old, TrialExists: true, WatchdogReset: "yes", Unclean: 1}, []string{"watchdog reset the box", "watchdog-open"}},
		{"power lost", rec(StageArmed, StageRebooting, StageOSReached), Boot{Running: old, TrialExists: true, WatchdogReset: "no", Unclean: 1}, []string{"power was lost"}},
		{"never reached the OS, clean", rec(StageArmed, StageRebooting), Boot{Running: old, TrialExists: true}, []string{"never reached its operating system", "a panic or a hang in the kernel or early boot"}},
		{"its boot environment gone", rec(StageArmed, StageRebooting), Boot{Running: old, TrialExists: false, Unclean: 1}, []string{"is gone"}},
	}
	for _, c := range cases {
		o := Assess(c.r, c.b)
		if c.want == nil {
			if !o.None {
				t.Errorf("%s: %+v", c.name, o)
			}
			continue
		}
		if o.None || o.Result != ResultFailed || o.Severity != "error" {
			t.Errorf("%s: %+v", c.name, o)
		}
		for _, w := range c.want {
			if !strings.Contains(o.Reason, w) {
				t.Errorf("%s: %q has no %q", c.name, o.Reason, w)
			}
		}
	}
	// A committed record booted elsewhere is a warning.
	o := Assess(&Record{Dataset: "zroot/ROOT/fw-1.1.0", ToVersion: "1.1.0", Result: ResultCommitted}, Boot{Running: old})
	if o.Severity != "warning" {
		t.Errorf("%+v", o)
	}
}

func TestStore(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	if _, err := s.Load(); err != ErrNoRecord {
		t.Errorf("empty: %v", err)
	}
	r := &Record{ID: "a", Entry: "0005", Dataset: "zroot/ROOT/fw-1.1.0"}
	r.Reached(StageArmed, "", t0)
	if err := s.Save(r); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(r); err == nil {
		t.Error("a record with no result was closed")
	}
	back, err := s.Load()
	if err != nil || back.Entry != "0005" || back.Last().Name != StageArmed {
		t.Errorf("%+v %v", back, err)
	}
	for i := 0; i < MaxHistory+3; i++ {
		r.Result = ResultCommitted
		r.ID = string(rune('a' + i%26))
		if err := s.Save(r); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(r); err != nil {
			t.Fatal(err)
		}
	}
	h, err := s.History()
	if err != nil || len(h) != MaxHistory {
		t.Errorf("history %d %v", len(h), err)
	}
	if _, err := s.Load(); err != ErrNoRecord {
		t.Errorf("after close: %v", err)
	}
}

// The base chains are read from nft's own text, with the policy a chain has.
func TestParseBaseChains(t *testing.T) {
	out := `table inet flintwall {
	chain input {
		type filter hook input priority filter; policy drop;
	}
	chain helper {
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
}
table ip6 other {
	chain post {
		type nat hook postrouting priority srcnat; policy accept;
	}
}
`
	got := ParseBaseChains(out)
	want := []string{
		"inet flintwall forward: type filter hook forward priority filter policy drop",
		"inet flintwall input: type filter hook input priority filter policy drop",
		"ip6 other post: type nat hook postrouting priority srcnat policy accept",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
}

// UPD-LISTEN-1: the listeners check. The deny cases are in TestEachCheckFailsAlone; these are the
// controls (what must still pass) and what the check says and does.
func TestListenersCheck(t *testing.T) {
	b := before()
	find := func(r Readings) Result {
		for _, x := range Evaluate(b, r) {
			if x.Name == "listeners" {
				return x
			}
		}
		t.Fatal("no listeners check")
		return Result{}
	}
	r := healthy(b)
	if x := find(r); x.Status != Pass {
		t.Errorf("the same set: %s", x)
	}
	// New, but only management reaches it, or nothing does (a loopback socket): allowed, and shown.
	r = healthy(b)
	r.ListenerIDs["tcp 0.0.0.0:2222"] = "management"
	r.ListenerIDs["tcp [::1]:9000"] = "none"
	r.ListenerIDs["tcp 127.0.0.1:9000"] = "none"
	x := find(r)
	if x.Status != Pass || !strings.Contains(x.Value, "tcp 0.0.0.0:2222 (management)") || !strings.Contains(x.Value, "tcp [::1]:9000 (none)") || !strings.Contains(x.Value, "tcp 127.0.0.1:9000 (none)") || strings.Contains(x.Value, "tcp 0.0.0.0:22 (") || strings.Contains(x.Value, "tcp [::]:8080 (") {
		t.Errorf("new but not exposed: %s", x)
	}
	// A listener that went away is no failure.
	r = healthy(b)
	r.Listeners = r.Listeners[:1]
	if x := find(r); x.Status != Pass {
		t.Errorf("one fewer: %s", x)
	}
	// New and exposed fails at once, naming it; the core not answering waits (and fails at the timeout).
	r = healthy(b)
	r.Listeners = append(slices.Clone(r.Listeners), "tcp [2001:db8::1]:9000 -> LAN")
	x = find(r)
	if x.Status != Fail || !strings.Contains(x.Value, "tcp [2001:db8::1]:9000 -> LAN") {
		t.Errorf("new exposed: %s", x)
	}
	if d := Decide(Defaults, Input{Results: Evaluate(b, r)}); d.Action != ActFail || !strings.Contains(d.Reason, "listeners") {
		t.Errorf("decision %+v", d)
	}
	r = healthy(b)
	r.ListenersRead, r.ListenersErr = false, "connection refused"
	if x := find(r); x.Status != Wait || !strings.Contains(x.Value, "connection refused") {
		t.Errorf("core not answering: %s", x)
	}
	if d := Decide(Defaults, Input{Results: Evaluate(b, r), Elapsed: Defaults.Timeout}); d.Action != ActFail {
		t.Errorf("never answering must fail the trial: %+v", d)
	}
	// Nothing recorded before: nothing to compare, and the check says so rather than passing quietly.
	b.ListenersRead, b.Listeners, b.ListenerIDs = false, nil, nil
	r = healthy(b)
	r.Listeners = []string{"tcp 0.0.0.0:9000 -> LAN"}
	if x := find(r); x.Status != Pass || !strings.Contains(x.Value, "not compared") {
		t.Errorf("not recorded before: %s", x)
	}
}

// Management listening on an address the box no longer has still counts as back when the port
// answers on the address it has now. The controls: an address the box still has must come back exactly,
// and a changed address with the port not answering anywhere fails.
func TestManagementOnAChangedAddress(t *testing.T) {
	for _, tc := range []struct {
		name, old, now string
	}{
		{"IPv6 prefix changed", "[2001:db8::10]:22", "[2001:db8:1::10]:22"},
		{"IPv4 lease changed", "192.0.2.10:22", "198.51.100.7:22"},
	} {
		b := before()
		b.Management = []string{tc.old}
		r := healthy(b)
		delete(r.Listening, tc.old)
		delete(r.Answers, tc.old)
		now := strings.NewReplacer("[", "", "]", "").Replace(tc.now)
		ap, _ := splitAddr(now)
		r.Listening[tc.now], r.Answers[tc.now] = true, true
		// The box has no longer got the recorded address.
		r.Present = map[string]bool{ap: true}
		if got := statusOf(Evaluate(b, r), "management"); got != Pass {
			t.Errorf("%s: management %s", tc.name, got)
		}
		// Control: the old address is still on the box, so it must be the one that answers.
		r.Present[strings.NewReplacer("[", "", "]", "").Replace(strings.TrimSuffix(tc.old, ":22"))] = true
		if got := statusOf(Evaluate(b, r), "management"); got == Pass {
			t.Errorf("%s: a box that still has the address passed with it silent", tc.name)
		}
		// Control: nothing answers on the port.
		r2 := healthy(b)
		delete(r2.Listening, tc.old)
		delete(r2.Answers, tc.old)
		r2.Present = map[string]bool{ap: true}
		if got := statusOf(Evaluate(b, r2), "management"); got == Pass {
			t.Errorf("%s: passed with management silent", tc.name)
		}
		// Control: the other family answering does not count.
		r3 := healthy(b)
		delete(r3.Listening, tc.old)
		delete(r3.Answers, tc.old)
		other := "192.0.2.99:22"
		if strings.HasPrefix(tc.old, "192") {
			other = "[2001:db8:5::1]:22"
		}
		r3.Listening[other], r3.Answers[other] = true, true
		r3.Present = map[string]bool{"x": true}
		if got := statusOf(Evaluate(b, r3), "management"); got == Pass {
			t.Errorf("%s: the other family's socket stood in", tc.name)
		}
	}
}

func splitAddr(s string) (string, string) {
	i := strings.LastIndex(s, ":")
	return s[:i], s[i+1:]
}

// A recorded management socket that was lost is not made good by another recorded one answering.
// With a static LAN address and a leased one on the same port, the LAN socket answering says nothing about
// the leased one, until it is back or something new listens. Controls: the lost one back; and a socket
// that was not recorded standing in. Both families.
func TestARecordedSocketDoesNotStandInForAnother(t *testing.T) {
	for _, tc := range []struct {
		name, lan, dyn, fresh string
	}{
		{"IPv4", "192.0.2.10:22", "198.51.100.7:22", "198.51.100.99:22"},
		{"IPv6", "[2001:db8::10]:22", "[2001:db8:1::7]:22", "[2001:db8:2::99]:22"},
	} {
		b := before()
		b.Management = []string{tc.lan, tc.dyn}
		lost := func() Readings {
			r := healthy(b)
			delete(r.Listening, tc.dyn)
			delete(r.Answers, tc.dyn)
			// The dynamic address is gone from the box; the LAN one is still there.
			ap := strings.NewReplacer("[", "", "]", "")
			lanIP, _ := splitAddr(ap.Replace(tc.lan))
			r.Present = map[string]bool{lanIP: true}
			return r
		}
		if got := statusOf(Evaluate(b, lost()), "management"); got == Pass {
			t.Errorf("%s: the LAN socket stood in for the lost leased one", tc.name)
		}
		// Control: a socket nobody recorded, listening and answering on the port, stands in.
		r := lost()
		r.Listening[tc.fresh], r.Answers[tc.fresh] = true, true
		if got := statusOf(Evaluate(b, r), "management"); got != Pass {
			t.Errorf("%s: a new management socket did not stand in: %s", tc.name, got)
		}
		// Control: the leased address back exactly.
		r2 := healthy(b)
		if got := statusOf(Evaluate(b, r2), "management"); got != Pass {
			t.Errorf("%s: both back: %s", tc.name, got)
		}
	}
}

// In the lab: an update acknowledged on a degraded mirror could never pass its trial, since the
// pool check wanted "healthy". With the pool degraded before and still DEGRADED it passes; a pool that
// was healthy before and is degraded now fails, and so does a worse state (controls).
func TestPoolCheckAcceptsADegradedPoolAcknowledgedBefore(t *testing.T) {
	b := before()
	b.PoolDegraded = true
	r := healthy(b)
	r.Pool, r.PoolHealth = "pool 'zroot' is degraded", "DEGRADED"
	if got := statusOf(Evaluate(b, r), "pool"); got != Pass {
		t.Errorf("a degraded pool acknowledged before: %s", got)
	}
	r.PoolHealth = "FAULTED"
	if got := statusOf(Evaluate(b, r), "pool"); got == Pass {
		t.Error("a faulted pool passed")
	}
	b.PoolDegraded = false
	r.PoolHealth = "DEGRADED"
	if got := statusOf(Evaluate(b, r), "pool"); got == Pass {
		t.Error("a pool that became degraded during the trial passed")
	}
	if got := statusOf(Evaluate(b, healthy(b)), "pool"); got != Pass {
		t.Errorf("control: a healthy pool: %s", got)
	}
}

// The same service in the same zone on another address, when the recorded address is gone from the
// box (a delegated prefix or a lease that changed across the reboot), is not a new exposed socket.
func TestListenersFollowAnAddressThatChanged(t *testing.T) {
	for _, tc := range []struct{ name, was, now, other, second string }{
		{"IPv6", "udp [2001:db8:1:10::1]:53", "udp [2001:db8:2:10::1]:53", "udp [2001:db8:2:10::1]:5353", "udp [2001:db8:2:10::2]:53"},
		{"IPv4", "udp 198.51.100.7:53", "udp 198.51.100.9:53", "udp 198.51.100.9:5353", "udp 198.51.100.10:53"},
	} {
		b := before()
		b.Listeners = []string{tc.was + " -> guest"}
		find := func(r Readings) Result {
			for _, x := range Evaluate(b, r) {
				if x.Name == "listeners" {
					return x
				}
			}
			t.Fatal("no listeners check")
			return Result{}
		}
		r := healthy(b)
		r.Present = map[string]bool{}
		r.Listeners = []string{tc.now + " -> guest"}
		if x := find(r); x.Status != Pass {
			t.Errorf("%s: the address changed and the box lost the old one: %s", tc.name, x)
		}
		// Control: the old address is still on the box, so the new socket is new.
		keep := healthy(b)
		recorded, _ := parseExposed(tc.was + " -> guest")
		keep.Present = map[string]bool{recorded.addr.String(): true}
		keep.Listeners = []string{tc.now + " -> guest"}
		if x := find(keep); x.Status != Fail {
			t.Errorf("%s: a new socket beside a recorded address still present: %s", tc.name, x)
		}
		// Control: another port, or another zone, is new even when the address was lost.
		r.Listeners = []string{tc.other + " -> guest"}
		if x := find(r); x.Status != Fail {
			t.Errorf("%s: another port on the new address: %s", tc.name, x)
		}
		r.Listeners = []string{tc.now + " -> other"}
		if x := find(r); x.Status != Fail {
			t.Errorf("%s: another zone on the new address: %s", tc.name, x)
		}
		// One lost socket stands for one new socket only: a second new one, the same protocol, port and
		// zone on another new address, still counts and the result names it. The control is the first
		// alone, above, which passes.
		r.Listeners = []string{tc.now + " -> guest", tc.second + " -> guest"}
		if x := find(r); x.Status != Fail || !strings.Contains(x.String(), tc.second) {
			t.Errorf("%s: a second new socket on a second new address: %s", tc.name, x)
		}
	}
}
