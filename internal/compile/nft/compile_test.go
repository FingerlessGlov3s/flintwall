package nft

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fw "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/routing"
)

func mustRange(t *testing.T, s string) Range {
	t.Helper()
	r, ok := ParseRange(s)
	if !ok {
		t.Fatalf("not a range: %s", s)
	}
	return r
}

func ranges(t *testing.T, in ...string) []Range {
	t.Helper()
	out := make([]Range, len(in))
	for i, s := range in {
		out[i] = mustRange(t, s)
	}
	return out
}

// Canonical sorts and merges what overlaps or touches, on both families, and at the top of the space.
func TestCanonical(t *testing.T) {
	for _, c := range []struct {
		name     string
		in, want []string
	}{
		{"sorted", []string{"192.0.2.9", "192.0.2.1"}, []string{"192.0.2.1", "192.0.2.9"}},
		{"touching", []string{"192.0.2.0/25", "192.0.2.128/25"}, []string{"192.0.2.0-192.0.2.255"}},
		{"inside", []string{"192.0.2.0/24", "192.0.2.9"}, []string{"192.0.2.0-192.0.2.255"}},
		{"overlap", []string{"192.0.2.1-192.0.2.9", "192.0.2.5-192.0.2.20"}, []string{"192.0.2.1-192.0.2.20"}},
		{"gap of one stays", []string{"192.0.2.1", "192.0.2.3"}, []string{"192.0.2.1", "192.0.2.3"}},
		{"top of IPv4", []string{"255.255.255.255", "255.255.255.254"}, []string{"255.255.255.254-255.255.255.255"}},
		{"IPv6 touching", []string{"2001:db8::/33", "2001:db8:8000::/33"}, []string{"2001:db8::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"}},
		{"top of IPv6", []string{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"}, []string{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := Canonical(ranges(t, c.in...))
			if !slices.Equal(got, ranges(t, c.want...)) {
				t.Errorf("%v", got)
			}
		})
	}
}

// A changed range goes and comes back whole, as the kernel refuses a part of one.
func TestDiffIsWholeRanges(t *testing.T) {
	old := ranges(t, "192.0.2.0-192.0.2.9", "192.0.2.20", "192.0.2.30")
	next := ranges(t, "192.0.2.0-192.0.2.5", "192.0.2.20", "192.0.2.40")
	del, add := Diff(old, next)
	if !slices.Equal(del, ranges(t, "192.0.2.0-192.0.2.9", "192.0.2.30")) || !slices.Equal(add, ranges(t, "192.0.2.0-192.0.2.5", "192.0.2.40")) {
		t.Errorf("del %v add %v", del, add)
	}
	if d, a := Diff(old, old); len(d)+len(a) != 0 {
		t.Errorf("no change: %v %v", d, a)
	}
}

func TestContains(t *testing.T) {
	list := Canonical(ranges(t, "192.0.2.10-192.0.2.20", "192.0.2.40", "2001:db8::/32"))
	for addr, want := range map[string]bool{"192.0.2.10": true, "192.0.2.20": true, "192.0.2.21": false, "192.0.2.9": false, "192.0.2.40": true, "2001:db8:ffff::1": true, "2001:db9::": false} {
		if got := Contains(list, netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}

// A compiled table, with no kernel, for what can be read off its text.
func compile(t *testing.T, rows map[string][]map[string]any, extra ...func(*Input)) *Output {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	ids := map[schema.PoolName]map[string]uint32{schema.PoolZone: {}, schema.PoolRoutingMark: {}, schema.PoolPacketMark: {}, schema.PoolConnMark: {}}
	zoneID := map[string]string{}
	refID := map[string]string{}
	n := 0
	put := func(path string, f map[string]any) {
		n++
		o := reg.Object(path)
		id := schema.NewID()
		row := schema.NewRow(id, "")
		if o.Kind == schema.Singleton {
			row = schema.NewRow(schema.SingletonID, "")
		}
		if o.Kind == schema.Ordered {
			row = schema.NewRow(id, string(rune('a'+n)))
		}
		for k, v := range f {
			fd := o.Field(k)
			if fd == nil {
				t.Fatalf("%s has no %s", path, k)
			}
			if name, ok := v.(string); ok && (k == "from" || k == "to") && zoneID[name] != "" {
				v = zoneID[name]
			}
			// ref:<name> is the id of a row put earlier with that name, such as a port map's.
			if name, ok := v.(string); ok && strings.HasPrefix(name, "ref:") {
				if refID[strings.TrimPrefix(name, "ref:")] == "" {
					t.Fatalf("%s %s: nothing called %s put yet", path, k, name)
				}
				v = refID[strings.TrimPrefix(name, "ref:")]
			}
			if ss, ok := v.([]string); ok {
				as := make([]any, len(ss))
				for i, s := range ss {
					as[i] = s
				}
				v = as
			}
			val, err := fd.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", path, k, v, err)
			}
			row = row.With(k, val)
		}
		b.Put(path, row)
		if name, ok := f["name"].(string); ok {
			refID[name] = id
		}
		if path == fw.ZonePath {
			zoneID[f["name"].(string)] = id
			ids[schema.PoolZone][id] = uint32(len(zoneID))
		}
	}
	for _, z := range rows[fw.ZonePath] {
		put(fw.ZonePath, z)
	}
	for _, z := range rows[fw.PortMapPath] {
		put(fw.PortMapPath, z)
	}
	// Rows other rows refer to by ref: come before them, in this order.
	first := []string{routing.BGPInstancePath, routing.BGPTemplatePath}
	for _, path := range first {
		for _, f := range rows[path] {
			put(path, f)
		}
	}
	for path, list := range rows {
		if path == fw.ZonePath || path == fw.PortMapPath || slices.Contains(first, path) {
			continue
		}
		for _, f := range list {
			put(path, f)
		}
	}
	cfg := b.Done()
	// A port forward with a companion, its label number, as the allocator gives one (A-820)
	ids[schema.PoolCompanionLabel] = map[string]uint32{}
	for i, id := range fw.CompanionLabelOwners(cfg) {
		ids[schema.PoolCompanionLabel][id] = uint32(i + 1)
	}
	in := Input{E: &schema.Effective{Registry: reg, Config: cfg, IDs: ids}}
	for _, e := range extra {
		e(&in)
	}
	out, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if WalkCheck != nil {
		WalkCheck(t, out)
	}
	return out
}

func zones() []map[string]any {
	return []map[string]any{{"name": "LAN", "interfaces": []string{"lan0"}}, {"name": "WAN", "interfaces": []string{"wan0", "wan1"}}}
}

func chain(t *testing.T, o *Output, name string) string {
	t.Helper()
	c := o.Chain(name)
	if c == nil {
		t.Fatalf("no chain %s", name)
	}
	var b strings.Builder
	for _, r := range flatRules(o, c) {
		b.WriteString(r.Text + "\n")
	}
	return b.String()
}

// flatRules is a chain's rules with each "<match> goto rl_..." line (A-767), and each mangle row's
// "<match> jump|goto mg_..." (A-773), replaced by the lines of the chain it goes to, each with the
// match in front: the same conjunctions, in the same order, which is what the chain would have held as
// lines of its own (a rule chain's lines end in a verdict; a mangle row's are one for each state, and
// end as the row did in place). Tests read chains through it, so what they check is what a packet meets.
func flatRules(o *Output, c *Chain) []Rule {
	var out []Rule
	for _, r := range c.Rules {
		if len(r.Folded) > 0 {
			// A rule map (A-769), read as the lines it stands for; TestARuleMapIsTheFirstMatch
			// checks the map itself against the rules.
			out = append(out, flatRules(o, &Chain{Rules: r.Folded})...)
			continue
		}
		i, verb := -1, ""
		for _, v := range []string{"goto rl_", "goto mg_", "jump mg_"} {
			if j := strings.Index(r.Text, v); j >= 0 {
				i, verb = j, v[:5]
			}
		}
		if i < 0 {
			out = append(out, r)
			continue
		}
		sub := o.Chain(strings.Fields(r.Text[i+len(verb):])[0])
		if sub == nil {
			out = append(out, r)
			continue
		}
		for _, s := range flatRules(o, sub) {
			out = append(out, Rule{Text: strings.TrimSpace(strings.TrimSpace(r.Text[:i]) + " " + s.Text), Tag: s.Tag})
		}
	}
	return out
}

// With nothing configured it still denies: every base chain that decides anything has a drop policy.
func TestEmptyConfigDeniesEverything(t *testing.T) {
	o := compile(t, nil)
	for _, name := range []string{"input", "forward", "output"} {
		if !strings.Contains(o.Chain(name).Base, "policy drop") {
			t.Errorf("%s: %s", name, o.Chain(name).Base)
		}
	}
	if strings.Contains(chain(t, o, "forward"), "accept") {
		t.Errorf("an empty config accepts something: %s", chain(t, o, "forward"))
	}
}

// The established row is pinned, and looks both ways: what started in this pair, and replies to what
// started in the reverse. Zones are numbers, so a mistake here lets a moved flow out.
func TestEstablishedPinIsBothWays(t *testing.T) {
	o := compile(t, map[string][]map[string]any{fw.ZonePath: zones(), fw.RulePath: {{"from": "LAN", "to": "WAN"}}})
	got := chain(t, o, "pair_LAN.WAN")
	// LAN is zone 1, WAN zone 2: 1<<12 | 2<<18.
	if !strings.Contains(got, "ct direction original ct state established,related ct mark & 0x00fff000 == 0x00081000") {
		t.Errorf("the pair's own established row:\n%s", got)
	}
	back := chain(t, o, "pair_WAN.LAN")
	if !strings.Contains(back, "ct direction reply ct state established,related ct mark & 0x00fff000 == 0x00081000") {
		t.Errorf("the reverse's reply row:\n%s", back)
	}
	if strings.Contains(back, "ct direction original") {
		t.Errorf("the reverse pair has no row, so nothing starts there:\n%s", back)
	}
	if !strings.Contains(got, "ct state new ct mark set ct mark & 0xff000fff | 0x00081000") {
		t.Errorf("record-zones:\n%s", got)
	}
}

func TestAliasWithNoDataDeniesMoreOnly(t *testing.T) {
	rows := map[string][]map[string]any{
		fw.ZonePath:  zones(),
		fw.AliasPath: {{"name": "geo", "type": "geoip", "geoip-country": []string{"GB"}}},
		fw.RulePath: {
			{"from": "LAN", "to": "WAN", "src-alias": "geo", "action": "drop", "name": "block"},
			{"from": "WAN", "to": "LAN", "src-alias": "geo", "name": "let-in"},
		},
	}
	no := func(in *Input) {
		in.Alias = func(string) AliasState { return AliasState{Unavailable: true} }
	}
	o := compile(t, rows, no)
	if strings.Contains(chain(t, o, "pair_LAN.WAN"), "@l_geo") {
		t.Errorf("a deny with no data should match everything:\n%s", chain(t, o, "pair_LAN.WAN"))
	}
	if strings.Contains(chain(t, o, "pair_WAN.LAN"), "accept comment \"rule:") {
		t.Errorf("an accept with no data should match nothing:\n%s", chain(t, o, "pair_WAN.LAN"))
	}
	if len(o.Notes) == 0 {
		t.Error("an accept left out says so")
	}
	got := compile(t, rows)
	if !strings.Contains(chain(t, got, "pair_LAN.WAN"), "ip saddr @l_geo_v4") || !strings.Contains(chain(t, got, "pair_WAN.LAN"), "ip6 saddr @l_geo_v6") {
		t.Errorf("with data, both:\n%s\n%s", chain(t, got, "pair_LAN.WAN"), chain(t, got, "pair_WAN.LAN"))
	}
}

// A literal of one family narrows a rule to it, and icmp on both is both.
func TestFamilyExpansion(t *testing.T) {
	o := compile(t, map[string][]map[string]any{fw.ZonePath: zones(), fw.RulePath: {
		{"from": "LAN", "to": "WAN", "src-address": []string{"192.0.2.1"}, "name": "v4"},
		{"from": "LAN", "to": "WAN", "protocol": []string{"icmp"}, "name": "both"},
		{"from": "LAN", "to": "WAN", "family": "ipv6", "name": "fam"},
		{"from": "LAN", "to": "WAN", "icmp-type": []string{"nd-neighbor-solicit"}, "name": "named"},
	}})
	got := chain(t, o, "pair_LAN.WAN")
	for _, want := range []string{"ip saddr 192.0.2.1", "meta l4proto icmp", "meta l4proto ipv6-icmp", "meta nfproto ipv6", "icmpv6 type nd-neighbor-solicit"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "icmp type nd-neighbor-solicit") {
		t.Errorf("an IPv6 name on IPv4:\n%s", got)
	}
}

// Text is the same bytes for the same config, so a pass with nothing to do finds nothing.
func TestCompileIsStable(t *testing.T) {
	rows := map[string][]map[string]any{fw.ZonePath: zones(), fw.RulePath: {{"from": "LAN", "to": "WAN", "dst-service": []string{"dns"}}}}
	a := compile(t, rows)
	b := compile(t, rows)
	ids := regexp.MustCompile(`[0-9A-HJKMNP-TV-Z]{26}`)
	strip := func(s string) string { return ids.ReplaceAllString(s, "ID") }
	if strip(a.Text()) != strip(b.Text()) {
		t.Error("the same config compiled differently")
	}
}
