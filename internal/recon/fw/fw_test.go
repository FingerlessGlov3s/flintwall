package fw

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

func TestParseFeed(t *testing.T) {
	lines, bad := parseFeed([]byte("# a comment\n192.0.2.1 anything after\n; another\n2001:db8::/32 # and\n192.0.2.9-192.0.2.20\nnot an address\n\n"))
	if len(lines) != 3 || bad != 1 {
		t.Errorf("%v, %d bad", lines, bad)
	}
}

func TestListingParses(t *testing.T) {
	text := `table inet flintwall {
	flowtable ft {
		hook ingress priority filter
		devices = { lan0, wan0 }
		counter
	}

	set z_LAN {
		type ifname
	}

	counter c_ONE {
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
		iifname vmap { "lan0" : jump from_LAN } comment "implicit:dispatch"
		counter name "p_unzoned_forward" drop comment "implicit:unzoned-deny"
	}
}
`
	a := &Actual{Chains: map[string]tableBlock{}, Sets: map[string]tableBlock{}, Counters: map[string]bool{}}
	parseListing(text, a)
	if !a.HasFT || len(a.Devices) != 2 || a.Devices[1] != "wan0" {
		t.Errorf("flowtable: %v %v", a.HasFT, a.Devices)
	}
	if _, ok := a.Sets["z_LAN"]; !ok || !a.Counters["c_ONE"] {
		t.Errorf("%v %v", a.Sets, a.Counters)
	}
	tags := a.Chains["forward"].Tags
	if len(tags) != 2 || tags[1] != "implicit:unzoned-deny" {
		t.Errorf("tags: %v", tags)
	}
}

func TestCombineHostPart(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:1:10::/64")
	got, ok := combine(p, netip.MustParseAddr("::10"))
	if !ok || got.String() != "2001:db8:1:10::10" {
		t.Errorf("%v %v", got, ok)
	}
	if _, ok := combine(netip.MustParsePrefix("2001:db8:1:10:ff00::/72"), netip.MustParseAddr("::ff00:0:0:10")); ok {
		t.Error("a host part overlapping a longer prefix should be refused")
	}
}

func TestMemoryRule(t *testing.T) {
	if got := memoryRule(4 << 30); got != 262144 {
		t.Errorf("4 GiB: %d", got)
	}
	if got := memoryRule(8 << 30); got != 524288 {
		t.Errorf("8 GiB: %d", got)
	}
}

// The alarm follows the counter, not the table's size, and clears after a quiet time.
func TestEarlyDropAlarm(t *testing.T) {
	var e earlyDrops
	now := time.Unix(1000, 0)
	if msg := e.next(5, now); msg != "" {
		t.Errorf("what happened before this daemon started isn't new: %s", msg)
	}
	if msg := e.next(5, now.Add(time.Second)); msg != "" {
		t.Errorf("no change: %s", msg)
	}
	msg := e.next(50007, now.Add(2*time.Second))
	if !strings.Contains(msg, "50002") {
		t.Errorf("the alarm should say how many: %s", msg)
	}
	if e.next(50007, now.Add(2*time.Second+9*time.Minute)) == "" {
		t.Error("the alarm cleared too soon")
	}
	if msg := e.next(50007, now.Add(2*time.Second+11*time.Minute)); msg != "" {
		t.Errorf("the alarm should clear: %s", msg)
	}
}

// A-818: a table full of connections the kernel can't replace refuses new ones, and only the drop
// counter moves; the alarm says so, how many, and that the box's own are refused too. Its control is
// the early-drop alarm above, on the other counter, which says nothing of refusals.
func TestTableFullRefusalAlarm(t *testing.T) {
	e := earlyDrops{refusals: true}
	now := time.Unix(1000, 0)
	if msg := e.next(0, now); msg != "" {
		t.Errorf("nothing refused: %s", msg)
	}
	msg := e.next(1234, now.Add(time.Second))
	if !strings.Contains(msg, "1234 new connections have been refused") || !strings.Contains(msg, "SSH") {
		t.Errorf("the refusal alarm: %q", msg)
	}
	var early earlyDrops
	early.next(0, now)
	if msg := early.next(1234, now.Add(time.Second)); strings.Contains(msg, "refused") {
		t.Errorf("the early-drop alarm speaks of refusals: %q", msg)
	}
}

// A-818: the alarms follow the kernel's counters as readConntrackStats gives them, which on the
// image's kernel is ctnetlink, there being no /proc/net/stat/nf_conntrack: drop moving is the
// conntrack-full alarm while the table is near its maximum, early_drop the conntrack-early-drop one,
// each alone. The controls are the first pass, a baseline with nothing new, and drop moving with the
// table far from full, a race the kernel counts there too, which raise neither.
func TestConntrackAlarmsFollowTheCounters(t *testing.T) {
	saved, savedFull := readConntrackStats, tableNearFull
	t.Cleanup(func() { readConntrackStats, tableNearFull = saved, savedFull })
	stats := map[string]uint64{"drop": 10, "early-drop": 3}
	readConntrackStats = func() map[string]uint64 { return stats }
	full := false
	tableNearFull = func() bool { return full }
	s := NewConntrack(nil)
	kinds := func() []string {
		var out []string
		for _, a := range s.Alerts(t.Context(), nil) {
			out = append(out, a.Kind)
		}
		return out
	}
	if k := kinds(); len(k) != 0 {
		t.Fatalf("a baseline raised %v", k)
	}
	// drop moving with the table far from full is a race between CPUs, not a full table
	stats = map[string]uint64{"drop": 12, "early-drop": 3}
	if k := kinds(); len(k) != 0 {
		t.Fatalf("two drops with the table not near full raised %v", k)
	}
	full = true
	stats = map[string]uint64{"drop": 5000, "early-drop": 3}
	if k := kinds(); len(k) != 1 || k[0] != "conntrack-full" {
		t.Errorf("drop moved: %v, want conntrack-full alone", k)
	}
	stats = map[string]uint64{"drop": 5000, "early-drop": 40}
	if k := kinds(); len(k) != 2 || k[0] != "conntrack-early-drop" {
		t.Errorf("early_drop moved too: %v, want both, early-drop first", k)
	}
}

// A pass in which neither the netlink nor the proc read answers (an empty map) is not a reading of no
// drops. The next good read would have counted the kernel's whole total since boot as dropped just now, so nothing is
// observed, the alarms that stand are held, and the baseline stays as it was. The control is the next good read, which
// raises nothing for a total that did not move.
func TestAFailedConntrackReadIsNotACounterOfZero(t *testing.T) {
	saved, savedFull := readConntrackStats, tableNearFull
	t.Cleanup(func() { readConntrackStats, tableNearFull = saved, savedFull })
	stats := map[string]uint64{"drop": 100, "early-drop": 7000}
	readConntrackStats = func() map[string]uint64 { return stats }
	tableNearFull = func() bool { return true }
	s := NewConntrack(nil)
	if a := s.Alerts(t.Context(), nil); len(a) != 0 {
		t.Fatalf("the baseline raised %v", a)
	}
	stats = map[string]uint64{}
	a := s.Alerts(t.Context(), nil)
	if len(a) != 1 || a[0].Kind != "" || len(a[0].Hold) != 2 {
		t.Fatalf("an unread pass said %+v, want one hold-only alert for conntrack-early-drop and conntrack-full", a)
	}
	stats = map[string]uint64{"drop": 100, "early-drop": 7000}
	if a := s.Alerts(t.Context(), nil); len(a) != 0 {
		t.Errorf("the next good read, with the total unmoved, raised %v: the failed pass moved the baseline", a)
	}
	// The status leaves the counters out when they were not read, never 0.
	stats = map[string]uint64{}
	e := effectiveOf(t, map[string][]map[string]any{fwschema.CTPath: {{}}})
	ctRow := e.Rows(fwschema.CTPath)[0]
	st, err := s.Status(t.Context(), ctRow)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"stats-found", "stats-drop", "stats-early-drop"} {
		if _, has := st[f]; has {
			t.Errorf("%s is said as %v when nothing was read", f, st[f])
		}
	}
	stats = map[string]uint64{"found": 5}
	st, _ = s.Status(t.Context(), ctRow)
	if st["stats-found"] != uint64(5) {
		t.Errorf("stats-found = %v with a read of 5", st["stats-found"])
	}
}
