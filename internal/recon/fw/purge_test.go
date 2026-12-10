package fw

import (
	"errors"
	"maps"
	"net/netip"
	"slices"

	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
)

// A-816: a commit that changes a pair reads conntrack only where something can be offloaded. With no
// flowtable in the table it applied over, nothing is read, so a full table costs a commit nothing;
// with one, the pairs that changed are the ones ended, and only those. Each case has its control: the
// same change with a flowtable does call through, so the first case can fail.
func TestPurgeReadsConntrackOnlyWithAFlowtable(t *testing.T) {
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	var calls [][]uint32
	saved := endOffloaded
	endOffloaded = func(e offloadEnd) (int, error) {
		calls = append(calls, slices.Concat(e.All, e.Zones))
		return 0, nil
	}
	t.Cleanup(func() { endOffloaded = saved })
	out := &nft.Output{PairMarks: map[string]uint32{"pair_LAN.WAN": 0x000c2000, "pair_WAN.LAN": 0x00083000}}
	changed := []*nft.Chain{{Name: "pair_LAN.WAN"}}
	for _, c := range []struct {
		name string
		a    *Actual
		want [][]uint32
	}{
		{"no flowtable: conntrack isn't read", &Actual{HasFT: false}, nil},
		{"nothing applied before: conntrack isn't read", nil, nil},
		{"a flowtable: the changed pair's offloaded flows end (the control)", &Actual{HasFT: true}, [][]uint32{{0x000c2000}}},
	} {
		calls = nil
		f.purgeOffloaded(&opData{d: &Desired{Out: out}, a: c.a, chains: changed})
		if !slices.EqualFunc(calls, c.want, slices.Equal[[]uint32]) {
			t.Errorf("%s: endOffloaded called with %v, want %v", c.name, calls, c.want)
		}
	}
	// A commit that changes no pair reads nothing, flowtable or not
	calls = nil
	f.purgeOffloaded(&opData{d: &Desired{Out: out}, a: &Actual{HasFT: true}, chains: []*nft.Chain{{Name: "nat_post"}}})
	if calls != nil {
		t.Errorf("a change in no pair called endOffloaded: %v", calls)
	}
}

// Moving an interface between zones changes the zone sets and the dispatch chains and no pair
// chain, and every offloaded flow of a pair that names a zone whose interfaces changed has to end,
// because it was let through under the old membership. The configs are compiled for real: LAN holds
// lan0 and lan1 and GUEST lan2, then lan1 moves to GUEST. The control is the pair of two zones that
// didn't change (WAN to WAN here), whose flows stay; the first call, with no zone change, ends nothing.
// A mark names zones by number and has no address in it, so the families are not distinguished.
func TestPurgeEndsFlowsOfAZoneWhoseInterfacesChanged(t *testing.T) {
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	var calls [][]uint32
	var ends []offloadEnd
	saved := endOffloaded
	endOffloaded = func(e offloadEnd) (int, error) {
		calls = append(calls, slices.Concat(e.All, e.Zones))
		ends = append(ends, e)
		return 0, nil
	}
	savedRead := readOffloadRecords
	readOffloadRecords = func(*Firewall) (map[uint32][]offloadRecord, error) { return map[uint32][]offloadRecord{}, nil }
	t.Cleanup(func() { endOffloaded, readOffloadRecords = saved, savedRead })
	build := func(lan, guest []string) *Desired {
		e := effectiveOf(t, map[string][]map[string]any{
			fwschema.ZonePath: {
				{"name": "LAN", "interfaces": lan}, {"name": "GUEST", "interfaces": guest}, {"name": "WAN", "interfaces": []string{"wan0"}}, {"name": "DMZ", "interfaces": []string{"dmz0"}},
			},
			fwschema.PolicyPath: {{"from": "LAN", "to": "WAN", "offload": true}},
		})
		d, err := f.Compile(e)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	before := build([]string{"lan0", "lan1"}, []string{"lan2"})
	after := build([]string{"lan0"}, []string{"lan1", "lan2"})
	hashes := func(d *Desired) map[string]string {
		m := map[string]string{}
		for i := range d.Out.Sets {
			m[d.Out.Sets[i].Name] = setHash(&d.Out.Sets[i])
		}
		return m
	}
	hb := hashes(before)
	var static []*nft.Set
	for i := range after.Out.Sets {
		if s := &after.Out.Sets[i]; hb[s.Name] != setHash(s) {
			static = append(static, s)
		}
	}
	var chains []*nft.Chain
	hc := map[string]string{}
	for _, c := range before.Out.Chains {
		hc[c.Name] = c.Hash()
	}
	for _, c := range after.Out.Chains {
		if hc[c.Name] != c.Hash() {
			chains = append(chains, c)
		}
	}
	for _, c := range chains {
		if strings.HasPrefix(c.Name, "pair_") {
			t.Fatalf("the test needs a change in no pair chain, and %s changed", c.Name)
		}
	}
	if len(static) == 0 || len(chains) == 0 {
		t.Fatalf("the moved interface changed no zone set (%d) or no dispatch chain (%d)", len(static), len(chains))
	}
	// Control: the same compile twice changes nothing, so nothing ends.
	calls = nil
	f.purgeOffloaded(&opData{prev: before, d: before, a: &Actual{HasFT: true}})
	if calls != nil {
		t.Fatalf("control: an unchanged apply ended flows: %v", calls)
	}
	calls = nil
	f.purgeOffloaded(&opData{prev: before, d: after, a: &Actual{HasFT: true}, static: static, chains: chains})
	if len(calls) != 1 {
		t.Fatalf("calls: %v", calls)
	}
	n := after.Out.ZoneNums
	has := func(from, to string) bool {
		return slices.Contains(calls[0], n[from]<<fwschema.CTFromShift|n[to]<<fwschema.CTToShift)
	}
	for _, p := range [][2]string{{"LAN", "WAN"}, {"WAN", "LAN"}, {"GUEST", "WAN"}, {"LAN", "self"}, {"self", "GUEST"}} {
		if !has(p[0], p[1]) {
			t.Errorf("%s to %s: its offloaded flows were kept after its zone's interfaces changed (%v)", p[0], p[1], calls[0])
		}
	}
	for _, p := range [][2]string{{"WAN", "DMZ"}, {"DMZ", "WAN"}, {"DMZ", "self"}} {
		if has(p[0], p[1]) {
			t.Errorf("%s to %s: ended though neither zone changed", p[0], p[1])
		}
	}
	// A-2104: the changed zones' pairs go as Zones, ended by interface, with lan1 the only interface
	// that moved; no pair chain changed, so nothing ends whole.
	if e := ends[0]; len(e.All) != 0 || len(e.Zones) == 0 || len(e.Moved) != 1 || !e.Moved["lan1"] || e.Records == nil {
		t.Errorf("the purge: all %v, zones %v, moved %v, records read %v; want only zones, lan1 moved, records read", e.All, e.Zones, e.Moved, e.Records != nil)
	}
	// With the earlier compile unknown, nothing says which interface moved: every flow of the changed
	// zones ends, as before.
	ends = nil
	f.purgeOffloaded(&opData{d: after, a: &Actual{HasFT: true}, static: static, chains: chains})
	if len(ends) != 1 || len(ends[0].Zones) != 0 || !slices.Contains(ends[0].All, n["LAN"]<<fwschema.CTFromShift|n["WAN"]<<fwschema.CTToShift) {
		t.Errorf("with no earlier compile: %+v, want every flow of the changed zones in All", ends)
	}
}

// A-2104: of a changed zone's pairs, a flow ends when its record names an interface that moved, when
// it has no record, when its record names an interface by number (gone), or when the records couldn't
// be read; it stays when its record names only interfaces that didn't move. A record with the same id
// and another source is another flow's. Both families' sources. The pairs outside both lists keep
// their flows, and a pair whose chain changed ends whole.
func TestOffloadEndByInterface(t *testing.T) {
	const zoned, whole, other = 0x000c2000, 0x00083000, 0x00044000
	lan0v4, lan1v4 := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11")
	lan0v6, lan1v6 := netip.MustParseAddr("2001:db8:1::10"), netip.MustParseAddr("2001:db8:5::11")
	recs := map[uint32][]offloadRecord{
		1: {{Src: lan0v4, In: "wan0", Out: "lan0"}},
		2: {{Src: lan1v4, In: "lan1", Out: "wan0"}},
		3: {{Src: lan0v6, In: "lan0", Out: "wan0"}},
		4: {{Src: lan1v6, In: "wan0", Out: "lan1"}},
		5: {{Src: lan0v4, In: "17", Out: "wan0"}},
		6: {{Src: netip.MustParseAddr("198.51.100.1"), In: "lan0", Out: "wan0"}},
	}
	e := offloadEnd{All: []uint32{whole}, Zones: []uint32{zoned}, Moved: map[string]bool{"lan1": true}, Records: recs}
	for _, c := range []struct {
		what string
		mark uint32
		id   uint32
		src  netip.Addr
		want bool
	}{
		{"lan0's IPv4 flow (the control: stays)", zoned, 1, lan0v4, false},
		{"lan0's IPv6 flow (the control: stays)", zoned, 3, lan0v6, false},
		{"lan1's IPv4 flow", zoned, 2, lan1v4, true},
		{"lan1's IPv6 flow", zoned, 4, lan1v6, true},
		{"a flow with no record", zoned, 9, lan0v4, true},
		{"a record naming an interface by number", zoned, 5, lan0v4, true},
		{"another flow's record under the same id", zoned, 6, lan0v4, true},
		{"an IPv4-mapped source", zoned, 1, netip.AddrFrom16(lan0v4.As16()), false},
		{"a pair whose chain changed", whole, 1, lan0v4, true},
		{"a pair outside both", other, 2, lan1v4, false},
	} {
		if got := e.ends(c.mark, c.id, c.src); got != c.want {
			t.Errorf("%s: ends %v, want %v", c.what, got, c.want)
		}
	}
	unread := e
	unread.Records = nil
	if !unread.ends(zoned, 1, lan0v4) {
		t.Errorf("records that couldn't be read keep lan0's flow")
	}
	if !(offloadEnd{Every: true}).ends(other, 1, lan0v4) {
		t.Errorf("flush-flowtable keeps a flow")
	}
}

// A-2104: the moved interfaces are those whose zone number differs: moved, newly zoned, unzoned.
func TestMovedInterfaces(t *testing.T) {
	prev := &nft.Output{ZoneNums: map[string]uint32{"LAN": 1, "GUEST": 2}, ZoneIfs: map[string][]string{"LAN": {"lan0", "lan1", "lan3"}, "GUEST": {"lan2"}}}
	next := &nft.Output{ZoneNums: map[string]uint32{"LAN": 1, "GUEST": 2}, ZoneIfs: map[string][]string{"LAN": {"lan0", "lan4"}, "GUEST": {"lan2", "lan1"}}}
	got, ok := movedInterfaces(prev, next)
	want := map[string]bool{"lan1": true, "lan3": true, "lan4": true}
	if !ok || !maps.Equal(got, want) {
		t.Errorf("moved: %v, %v; want %v", got, ok, want)
	}
	if _, ok := movedInterfaces(nil, next); ok {
		t.Errorf("no earlier compile says something moved")
	}
}

// The records as nft 1.1.6 lists them (read on the lab VM, spike 14): an element with its expression
// wraps the concatenation in elem.val; without, the concatenation is the element. An interface that
// is gone is listed by number.
func TestParseOffloadRecords(t *testing.T) {
	text := `{"nftables": [{"metainfo": {"version": "1.1.6"}}, {"set": {"family": "inet", "name": "offrec_v4", "table": "flintwall", "elem": [{"elem": {"val": {"concat": [523357684, "10.1.0.2", "wan0", "lan0"]}, "ct count": {"val": 0, "inv": true}}}, {"concat": [7, "10.5.0.2", 12, "wan0"]}]}}]}`
	text6 := `{"nftables": [{"set": {"family": "inet", "name": "offrec_v6", "table": "flintwall", "elem": [{"elem": {"val": {"concat": [230777865, "2001:db8:1::2", "wan0", "lan0"]}}}]}}]}`
	out := map[uint32][]offloadRecord{}
	if err := parseOffloadRecords(text, out); err != nil {
		t.Fatal(err)
	}
	if err := parseOffloadRecords(text6, out); err != nil {
		t.Fatal(err)
	}
	want := map[uint32][]offloadRecord{
		523357684: {{Src: netip.MustParseAddr("10.1.0.2"), In: "wan0", Out: "lan0"}},
		7:         {{Src: netip.MustParseAddr("10.5.0.2"), In: "12", Out: "wan0"}},
		230777865: {{Src: netip.MustParseAddr("2001:db8:1::2"), In: "wan0", Out: "lan0"}},
	}
	if !maps.EqualFunc(out, want, slices.Equal[[]offloadRecord]) {
		t.Errorf("parsed %v, want %v", out, want)
	}
	if err := parseOffloadRecords(`{"nftables": [{"set": {"elem": [{"concat": [1, "10.1.0.2"]}]}}]}`, map[uint32][]offloadRecord{}); err == nil {
		t.Errorf("a record of two parts was taken")
	}
}

// A purge of offloaded flows that fails is tried again on each pass until it works, and its
// alarm stays until then. The control: with no failure nothing is retried and no alarm is left.
func TestFailedPurgeIsRetriedUntilItWorks(t *testing.T) {
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	var failing = true
	saved := endOffloaded
	endOffloaded = func(e offloadEnd) (int, error) {
		calls++
		if failing {
			return 0, errors.New("socket buffer full")
		}
		return 1, nil
	}
	t.Cleanup(func() { endOffloaded = saved })
	out := &nft.Output{PairMarks: map[string]uint32{"pair_LAN.WAN": 0x000c2000}}
	data := &opData{d: &Desired{Out: out}, a: &Actual{HasFT: true}, chains: []*nft.Chain{{Name: "pair_LAN.WAN"}}}
	alarmed := func() bool {
		for _, a := range f.Aliases.Alerts() {
			if a.Kind == "alias-set-wrong:offload" {
				return true
			}
		}
		return false
	}
	f.purgeOffloaded(data)
	if calls != 1 || !alarmed() {
		t.Fatalf("the failed purge: %d calls, alarmed %v", calls, alarmed())
	}
	f.retryPurge()
	if calls != 2 || !alarmed() {
		t.Errorf("a retry while it still fails: %d calls, alarmed %v", calls, alarmed())
	}
	failing = false
	f.retryPurge()
	if calls != 3 || alarmed() {
		t.Errorf("the retry that works: %d calls, alarmed %v", calls, alarmed())
	}
	f.retryPurge()
	if calls != 3 {
		t.Errorf("a purge that worked is tried again: %d calls", calls)
	}
}

// An interface nft gives by number ends the flow whatever the number, a million and above
// included, and a part that can't be read ends it too. The control: a name that is not moved keeps it.
func TestRecordedInterfaceNumberOfAnySizeEndsTheFlow(t *testing.T) {
	src := "198.51.100.7"
	for _, c := range []struct {
		in, out string
		ends    bool
	}{
		{`"lan0"`, `"wan0"`, false},
		{`7`, `"wan0"`, true},
		{`1000000`, `"wan0"`, true},
		{`"lan0"`, `123456789`, true},
		{`"lan0"`, `{"x": 1}`, true},
		{`"lan0"`, `null`, true},
	} {
		recs := map[uint32][]offloadRecord{}
		text := `{"nftables": [{"set": {"elem": [{"concat": [5, "` + src + `", ` + c.in + `, ` + c.out + `]}]}}]}`
		if err := parseOffloadRecords(text, recs); err != nil {
			t.Fatalf("%s %s: %v", c.in, c.out, err)
		}
		end := offloadEnd{Zones: []uint32{1}, Moved: map[string]bool{"lan9": true}, Records: recs}
		if got := end.ends(1, 5, netip.MustParseAddr(src)); got != c.ends {
			t.Errorf("record %s -> %s: ends %v, want %v", c.in, c.out, got, c.ends)
		}
	}
}
