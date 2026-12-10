package trial

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Check results.
const (
	Pass = "pass"
	Fail = "fail" // a check that can't come right by waiting
	Wait = "wait" // not yet: it may still come right
)

// Kinds: core is the first five checks, which health-strictness=core counts alone, and full is
// the rest. Operator checks always count, as someone asked for them by name.
const (
	KindCore     = "core"
	KindFull     = "full"
	KindOperator = "operator"
)

// Result is one check's outcome, with the value read and what it had to be.
type Result struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
	Value  string `json:"value"`
	Want   string `json:"want"`
}

func (r Result) String() string {
	return fmt.Sprintf("%s: %s, read %q, needs %q", r.Name, r.Status, r.Value, r.Want)
}

// Core is what the core said about itself, over its socket.
type Core struct {
	Answered bool
	Err      string
	Running  int
	Head     int
	InFlight bool
	Alarms   []string // kinds
}

// Readings are what the trial read from the kernel and the core, this round.
type Readings struct {
	Pool          string          // "healthy", or what zpool status -x said
	PoolHealth    string          // the pool's own state (ONLINE, DEGRADED, FAULTED...), read beside Pool
	Mounted       map[string]bool // mount points
	Core          Core
	FirewallTable bool
	BaseChains    []string // as ParseBaseChains writes them
	// ListenersRead says the core listed its listening sockets this round, and ListenersErr why
	// not. Listeners are the exposed ones as Before.Listeners writes them, and ListenerIDs every
	// socket, by id, with its exposure (exposed, management or none).
	ListenersRead bool
	ListenersErr  string
	Listeners     []string
	ListenerIDs   map[string]string
	Forwarding4   bool
	Forwarding6   bool
	Interfaces    map[string]bool // hardware addresses present, lower case
	Listening     map[string]bool // [addr]:port in the socket table
	Answers       map[string]bool // [addr]:port that took a TCP connect from the box itself
	// Present is every address on the box's interfaces now, as netip prints it. Nil when it could not be
	// read, which keeps every recorded management address exact.
	Present map[string]bool
	// Items are each Item's current value, by Item.String(). Absent means not there.
	Items map[string]string
}

// Mounts are the datasets the trial needs mounted (08-os-platform.md).
var Mounts = []string{"/config", "/var/lib/flintwall", "/var/log"}

// Evaluate runs every check against what was true before. Nothing here waits or reads: it's the
// decision table alone, so each check can be failed in a test on its own.
func Evaluate(b Before, r Readings) []Result {
	var out []Result
	add := func(name, kind string, ok bool, value, want string, canWait bool) {
		st := Pass
		if !ok {
			st = Wait
			if !canWait {
				st = Fail
			}
		}
		out = append(out, Result{Name: name, Kind: kind, Status: st, Value: value, Want: want})
	}

	var missing []string
	for _, m := range Mounts {
		if !r.Mounted[m] {
			missing = append(missing, m)
		}
	}
	poolValue := r.Pool
	if len(missing) > 0 {
		poolValue += ", not mounted: " + strings.Join(missing, " ")
	}
	poolWant := "healthy, with " + strings.Join(Mounts, " ") + " mounted"
	poolOK := r.Pool == "healthy"
	if !poolOK && b.PoolDegraded && r.PoolHealth == "DEGRADED" {
		// Acknowledged before the update: one disk of a mirror was out then, and still is.
		poolOK = true
		poolWant = "healthy, or DEGRADED as acknowledged before the update, with " + strings.Join(Mounts, " ") + " mounted"
	}
	add("pool", KindCore, poolOK && len(missing) == 0, poolValue, poolWant, true)

	c := r.Core
	coreValue := ""
	switch {
	case !c.Answered:
		coreValue = "not answering: " + c.Err
	default:
		coreValue = fmt.Sprintf("running %d, head %d", c.Running, c.Head)
		if c.InFlight {
			coreValue += ", a commit in flight"
		}
		if len(c.Alarms) > 0 {
			coreValue += ", alarms " + strings.Join(c.Alarms, " ")
		}
	}
	coreOK := c.Answered && !c.InFlight && c.Running > 0 && c.Running == c.Head && !slices.Contains(c.Alarms, "failsafe") && !slices.Contains(c.Alarms, "reconcile")
	add("core", KindCore, coreOK, coreValue, "answering, the running revision applied, not in its failsafe state", true)

	add("firewall", KindCore, r.FirewallTable, yesNo(r.FirewallTable, "inet flintwall loaded", "inet flintwall not loaded"), "inet flintwall loaded", true)

	var lost []string
	for _, c := range b.BaseChains {
		if !slices.Contains(r.BaseChains, c) {
			lost = append(lost, c)
		}
	}
	add("base chains", KindCore, len(lost) == 0, "changed or missing: "+orNone(lost), fmt.Sprintf("the %d base chains the box had before, with their hook, priority and policy", len(b.BaseChains)), true)

	add("listeners", KindCore, listenersOK(b, r), listenersValue(b, r), "no new listening socket reachable from a zone that is not a management zone", !listenersFailed(b, r))

	fwdValue := fmt.Sprintf("IPv4 %v, IPv6 %v", r.Forwarding4, r.Forwarding6)
	fwdWant := fmt.Sprintf("IPv4 %v, IPv6 %v", b.Forwarding4, b.Forwarding6)
	add("forwarding", KindCore, r.Forwarding4 == b.Forwarding4 && r.Forwarding6 == b.Forwarding6, fwdValue, fwdWant, true)

	var gone []string
	for _, mac := range b.Interfaces {
		if !r.Interfaces[strings.ToLower(mac)] {
			gone = append(gone, mac)
		}
	}
	add("interfaces", KindCore, len(gone) == 0, "missing: "+orNone(gone), "every configured physical interface, by hardware address", true)

	var deaf []string
	for _, a := range b.Management {
		if !ManagementBack(a, r, b.Management) {
			deaf = append(deaf, a)
		}
	}
	add("management", KindCore, len(deaf) == 0, "not answering: "+orNone(deaf), "listening and answering on "+orNone(b.Management), true)

	for _, it := range b.Up {
		v, ok := r.Items[it.String()]
		if !ok {
			v = "absent"
		}
		add(it.String(), KindFull, v == it.Want, v, it.Want, true)
	}
	for _, name := range b.HealthChecks {
		it := Item{Kind: "route-check", Path: "/routing/check", Row: name, Field: "state", Want: "up"}
		v, ok := r.Items[it.String()]
		if !ok {
			v = "absent"
		}
		add("health-check "+name, KindOperator, v == "up", v, "up", true)
	}
	return out
}

// ManagementBack says whether a management socket recorded before the reboot is back. It is back when
// it listens and answers on the same address. A socket on one address that the box no longer has on any
// interface (a prefix delegated again, a lease that was not given again) is back when the port listens
// and answers on another address of the same family: management is there, on the address it has now
// The other socket must be one that was not recorded: a recorded one is a management address
// of its own (a static LAN address beside a leased one), and it answering says nothing about the lost one
// An address the box still has must come back exactly.
func ManagementBack(a string, r Readings, recorded []string) bool {
	if r.Listening[a] && r.Answers[a] {
		return true
	}
	ap, err := netip.ParseAddrPort(a)
	if err != nil || ap.Addr().IsUnspecified() || r.Present == nil || r.Present[ap.Addr().String()] {
		return false
	}
	for k := range r.Listening {
		kp, err := netip.ParseAddrPort(k)
		if err == nil && kp.Port() == ap.Port() && kp.Addr().Is6() == ap.Addr().Is6() && r.Answers[k] && !slices.Contains(recorded, k) {
			return true
		}
	}
	return false
}

// newExposed are the exposed listeners now that were not before. A socket that is only on another address
// than a recorded one is not new when the recorded address is no longer on the box: the same service in
// the same zone, on the address it has now (a delegated prefix or a lease that changed across the reboot,
// As ManagementBack does for management). Each lost recorded socket stands for one such socket
// only, so a second new one still counts, and a recorded address the box still has must come back as it was.
func newExposed(b Before, r Readings) []string {
	var out []string
	var lost []exposedKey
	for _, l := range b.Listeners {
		if k, ok := parseExposed(l); ok && r.Present != nil && !r.Present[k.addr.String()] && !slices.Contains(r.Listeners, l) {
			lost = append(lost, k)
		}
	}
	for _, l := range r.Listeners {
		if slices.Contains(b.Listeners, l) {
			continue
		}
		if k, ok := parseExposed(l); ok {
			if i := slices.IndexFunc(lost, func(o exposedKey) bool {
				return o.proto == k.proto && o.port == k.port && o.zone == k.zone && o.addr.Is6() == k.addr.Is6()
			}); i >= 0 {
				lost = slices.Delete(lost, i, i+1)
				continue
			}
		}
		out = append(out, l)
	}
	return out
}

// exposedKey is an exposed listener entry ("<proto> <addr>:<port> -> <zone>") taken apart.
type exposedKey struct {
	proto, zone string
	addr        netip.Addr
	port        uint16
}

func parseExposed(e string) (exposedKey, bool) {
	id, zone, ok := strings.Cut(e, " -> ")
	if !ok {
		return exposedKey{}, false
	}
	proto, ap, ok := strings.Cut(id, " ")
	if !ok {
		return exposedKey{}, false
	}
	p, err := netip.ParseAddrPort(ap)
	if err != nil || p.Addr().IsUnspecified() {
		return exposedKey{}, false
	}
	return exposedKey{proto: proto, zone: zone, addr: p.Addr(), port: p.Port()}, true
}

// listenersFailed says the check has a verdict that waiting won't change: the core answered, and
// a socket is exposed that was not.
func listenersFailed(b Before, r Readings) bool {
	return b.ListenersRead && r.ListenersRead && len(newExposed(b, r)) > 0
}

func listenersOK(b Before, r Readings) bool {
	if !b.ListenersRead {
		return true // nothing was recorded to compare with: the value says so
	}
	return r.ListenersRead && len(newExposed(b, r)) == 0
}

// listenersValue says what was read: the new exposed sockets, or that none was, with the new
// sockets that no non-management zone can reach, so the report shows them (UPD-LISTEN-1).
func listenersValue(b Before, r Readings) string {
	if !b.ListenersRead {
		return "not compared: the version being left could not list its listeners"
	}
	if !r.ListenersRead {
		return "not answered: " + r.ListenersErr
	}
	if n := newExposed(b, r); len(n) > 0 {
		return "new and exposed: " + strings.Join(n, ", ")
	}
	var quiet []string
	for id, exposure := range r.ListenerIDs {
		if !slices.Contains(b.ListenerIDs, id) {
			quiet = append(quiet, id+" ("+exposure+")")
		}
	}
	slices.Sort(quiet)
	return "no new exposed listener; new but not exposed: " + orNone(quiet)
}

func yesNo(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, " ")
}

// Actions Decide returns.
const (
	ActWait      = "wait"
	ActCommit    = "commit"
	ActFail      = "fail"
	ActAwaitKeep = "await-keep"
)

// Decision is what to do now, and why.
type Decision struct {
	Action string
	Result string // for fail: failed or reverted
	Reason string
	// Progress says how many counted checks pass, for feeding the watchdog only on progress.
	Progress int
}

// Input is the state of the trial this round.
type Input struct {
	Results []Result
	Elapsed time.Duration // since the trial started checking
	// PassedFor is how long every counted check has passed, for confirm=manual's timeout.
	PassedFor time.Duration
	Keep      bool // an operator said keep
	Revert    bool // an operator said revert
}

// counts says whether a check decides the trial under a strictness.
// Counts says whether a check decides the trial under a strictness.
func Counts(r Result, strictness string) bool { return counts(r, strictness) }

func counts(r Result, strictness string) bool {
	return r.Kind != KindFull || strictness == "full"
}

// Decide applies the settings: core checks have health-timeout to pass, the rest health-grace,
// with health-strictness saying which count. A check that has failed for good fails the trial at
// once.
func Decide(s Settings, in Input) Decision {
	if in.Revert {
		return Decision{Action: ActFail, Result: ResultReverted, Reason: "reverted by an operator"}
	}
	d := Decision{Action: ActWait}
	var waiting []Result
	for _, r := range in.Results {
		if !counts(r, s.Strictness) {
			continue
		}
		switch r.Status {
		case Pass:
			d.Progress++
		case Fail:
			return Decision{Action: ActFail, Result: ResultFailed, Reason: "health check " + r.String(), Progress: d.Progress}
		default:
			waiting = append(waiting, r)
		}
	}
	for _, r := range waiting {
		limit := s.Timeout
		if r.Kind == KindFull && s.Grace < limit {
			limit = s.Grace
		}
		if in.Elapsed >= limit {
			return Decision{Action: ActFail, Result: ResultFailed, Progress: d.Progress,
				Reason: fmt.Sprintf("health check %s, after %s", r.String(), in.Elapsed.Round(time.Second))}
		}
	}
	if len(waiting) > 0 {
		return d
	}
	if s.Confirm != "manual" || in.Keep {
		d.Action = ActCommit
		return d
	}
	if in.PassedFor >= s.ConfirmTimeout {
		return Decision{Action: ActFail, Result: ResultFailed, Progress: d.Progress,
			Reason: fmt.Sprintf("confirm=manual, and nobody said keep within %s", s.ConfirmTimeout)}
	}
	d.Action = ActAwaitKeep
	return d
}

// Defaults are /system/update's defaults for the trial (09-updates.md, M10's audit).
var Defaults = Settings{Strictness: "full", Confirm: "auto", ConfirmTimeout: 15 * time.Minute,
	Grace: 180 * time.Second, Timeout: 300 * time.Second, Watchdog: 120 * time.Second, Keep: 3}

// ParseBaseChains reads `nft list chains`: one "family table chain: type .. hook .. priority ..
// policy .." line for each base chain, sorted. A chain with no hook is not a base chain.
func ParseBaseChains(out string) []string {
	var res []string
	table, chain := "", ""
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(strings.ReplaceAll(line, ";", " "))
		switch {
		case len(f) >= 3 && f[0] == "table" && f[len(f)-1] == "{":
			table = strings.Join(f[1:len(f)-1], " ")
		case len(f) >= 3 && f[0] == "chain" && f[len(f)-1] == "{":
			chain = f[1]
		case len(f) > 0 && f[0] == "type" && slices.Contains(f, "hook") && table != "" && chain != "":
			res = append(res, table+" "+chain+": "+strings.Join(f, " "))
		}
	}
	slices.Sort(res)
	return res
}
