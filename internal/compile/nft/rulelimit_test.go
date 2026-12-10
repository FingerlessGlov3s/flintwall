package nft

import (
	"regexp"
	fw "flintwall.org/flintwall/internal/schema/firewall"
	"strings"
	"testing"
)

// setsWith is the names of the compiled sets that start with prefix.
func setsWith(o *Output, prefix string) []string {
	var out []string
	for _, s := range o.Sets {
		if strings.HasPrefix(s.Name, prefix) {
			out = append(out, s.Name)
		}
	}
	return out
}

func limitRule(f map[string]any) map[string]any {
	r := map[string]any{"from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "dst-port": []string{"25"}, "name": "lim", "action": "accept"}
	for k, v := range f {
		r[k] = v
	}
	return r
}

func dstSet(t *testing.T, v string, fam string) string {
	t.Helper()
	o := compile(t, rule(limitRule(map[string]any{"dst-limit": v})))
	var found []string
	for _, n := range setsWith(o, "dl_") {
		if strings.HasSuffix(n, "_"+fam) {
			found = append(found, n)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s: want one dl_ set of %s, have %v", v, fam, found)
	}
	// The row's id is new on each compile, and the rest of the name is what's compared.
	return strings.SplitN(found[0], "_", 3)[2]
}

// An element keeps the limit it was made with, and a set keeps its type, so a dst-limit
// set's name carries everything the setting says. The control is the same setting, the same set.
func TestADstLimitSetNameFollowsItsSetting(t *testing.T) {
	base := "10/second:20,src-address,1m"
	for _, fam := range []string{"v4", "v6"} {
		a := dstSet(t, base, fam)
		if b := dstSet(t, base, fam); a != b {
			t.Errorf("%s: the same setting, two sets: %s and %s", fam, a, b)
		}
		for _, other := range []string{
			"1/second:20,src-address,1m",           // rate
			"10/minute:20,src-address,1m",          // unit
			"10/second:5,src-address,1m",           // burst
			"10/second:20,dst-address-and-port,1m", // key
			"10/second:20,src-address,5m",          // expiry
		} {
			if b := dstSet(t, other, fam); a == b {
				t.Errorf("%s: %s and %s share set %s", fam, base, other, a)
			}
		}
	}
}

// An IPv6 host has a /64, so a rule's per-source limits count its /64 unless the setting
// says otherwise; IPv4 counts each address, and a key that isn't the source is left whole.
func TestRuleLimitsCountAnIPv6HostByItsSixtyFour(t *testing.T) {
	o := compile(t, rule(limitRule(map[string]any{"connection-limit": "20", "action": "drop"})))
	text := chain(t, o, "pair_WAN.LAN")
	has(t, text, "_20_64_v6 { ip6 saddr and ffff:ffff:ffff:ffff:: ct count over 20 }")
	has(t, text, "_20_32_v4 { ip saddr ct count over 20 }") // control: IPv4 is each address
	o = compile(t, rule(limitRule(map[string]any{"connection-limit": "20,24,56", "action": "drop"})))
	has(t, chain(t, o, "pair_WAN.LAN"), "ip6 saddr and ffff:ffff:ffff:ff00:: ct count over 20")
	has(t, chain(t, o, "pair_WAN.LAN"), "ip saddr and 255.255.255.0 ct count over 20")
	// A prefix of 128 asks for each address.
	o = compile(t, rule(limitRule(map[string]any{"connection-limit": "20,32,128", "action": "drop"})))
	has(t, chain(t, o, "pair_WAN.LAN"), "{ ip6 saddr ct count over 20 }")

	o = compile(t, rule(limitRule(map[string]any{"dst-limit": "10/second,src-address,1m"})))
	text = chain(t, o, "pair_WAN.LAN")
	has(t, text, "{ ip6 saddr and ffff:ffff:ffff:ffff:: timeout 1m limit rate 10/second }")
	has(t, text, "{ ip saddr timeout 1m limit rate 10/second }") // control
	o = compile(t, rule(limitRule(map[string]any{"dst-limit": "10/second,src-address,1m,24,48"})))
	text = chain(t, o, "pair_WAN.LAN")
	has(t, text, "{ ip6 saddr and ffff:ffff:ffff:: timeout 1m limit rate 10/second }")
	has(t, text, "{ ip saddr and 255.255.255.0 timeout 1m limit rate 10/second }")
	// The destination's side is not grouped: a key on the destination counts it whole.
	o = compile(t, rule(limitRule(map[string]any{"dst-limit": "10/second,dst-address-and-port,1m"})))
	has(t, chain(t, o, "pair_WAN.LAN"), "{ ip6 daddr . th dport timeout 1m limit rate 10/second }")
	o = compile(t, rule(limitRule(map[string]any{"dst-limit": "10/second,addresses-and-dst-port,1m,32,64"})))
	has(t, chain(t, o, "pair_WAN.LAN"), "{ ip6 saddr and ffff:ffff:ffff:ffff:: . ip6 daddr . th dport timeout 1m limit rate 10/second }")
}

// A full set adds nothing and the line then doesn't match, so a source with no room is
// counted on a line of its own after the rule's, and refused when the setting, or a rule that
// denies, says so. The controls: an accepting rule only counts; a rule with no limit has none of it.
func TestARuleLimitCountsASourceItHasNoRoomFor(t *testing.T) {
	o := compile(t, rule(limitRule(map[string]any{"connection-limit": "20", "action": "drop"})))
	text := chain(t, o, "pair_WAN.LAN")
	has(t, text, ` ip6 saddr and ffff:ffff:ffff:ffff:: != @cl_`)
	has(t, text, `.limit-untracked" drop`)
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "limit-untracked") && !strings.Contains(line, "th dport 25") {
			t.Errorf("the untracked line doesn't carry the rule's own matches: %s", line)
		}
	}

	o = compile(t, rule(limitRule(map[string]any{"dst-limit": "10/second,dst-address-and-port,1m"})))
	text = chain(t, o, "pair_WAN.LAN")
	has(t, text, "ip6 daddr . th dport != @dl_")
	has(t, text, "ip daddr . th dport != @dl_")
	hasNot(t, text, `limit-untracked" drop`)
	has(t, text, `limit-untracked"`)

	o = compile(t, rule(limitRule(map[string]any{"dst-limit": "10/second,src-address,1m", "limit-when-full": "drop"})))
	has(t, chain(t, o, "pair_WAN.LAN"), `limit-untracked" drop`)
	o = compile(t, rule(limitRule(map[string]any{"connection-limit": "20", "action": "drop", "limit-when-full": "accept"})))
	hasNot(t, chain(t, o, "pair_WAN.LAN"), `limit-untracked" drop`)
	has(t, chain(t, o, "pair_WAN.LAN"), `limit-untracked"`)

	o = compile(t, rule(limitRule(nil)))
	hasNot(t, chain(t, o, "pair_WAN.LAN"), "limit-untracked")
}

// A-3059: a NAT or mangle row with a limit counts a source its full set had no room for, as a rule
// does, and refuses nothing: it has no verdict to refuse with. The controls: a row with no limit has
// no such line, and the counting line carries the row's own matches.
func TestNATAndMangleRowsCountWhatAFullSetHasNoRoomFor(t *testing.T) {
	for _, c := range []struct {
		name, path, chain string
		row               map[string]any
		wants             []string
	}{
		{"nat v4", fw.NATPath, "nat_post", map[string]any{"family": "ipv4", "action": "masquerade", "out-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"25"}}, []string{"ip saddr"}},
		{"nat v6", fw.NATPath, "nat_post", map[string]any{"family": "ipv6", "action": "masquerade", "out-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"25"}}, []string{"ip6 saddr"}},
		{"mangle", fw.ManglePath, "mangle_fwd", map[string]any{"chain": "forward", "action": "change-dscp", "new-dscp": "af11", "protocol": []string{"tcp"}, "dst-port": []string{"25"}}, []string{"ip saddr", "ip6 saddr"}},
	} {
		for _, lim := range []map[string]any{{"dst-limit": "10/second,src-address,1m"}, {"connection-limit": "20"}} {
			row := map[string]any{"name": "lim"}
			for k, v := range c.row {
				row[k] = v
			}
			for k, v := range lim {
				row[k] = v
			}
			o := compile(t, map[string][]map[string]any{fw.ZonePath: zones(), c.path: {row}})
			text := chain(t, o, c.chain)
			for _, want := range c.wants {
				found := false
				for _, line := range strings.Split(text, "\n") {
					if strings.Contains(line, "limit-untracked") && strings.Contains(line, want+" ") && strings.Contains(line, "th dport 25") {
						found = true
						if strings.Contains(line, "drop") || strings.Contains(line, "accept") {
							t.Errorf("%s %v: the counting line has a verdict: %s", c.name, lim, line)
						}
					}
				}
				if !found {
					t.Errorf("%s %v: no counting line with %q in:\n%s", c.name, lim, want, text)
				}
			}
		}
		row := map[string]any{"name": "plain"}
		for k, v := range c.row {
			row[k] = v
		}
		o := compile(t, map[string][]map[string]any{fw.ZonePath: zones(), c.path: {row}})
		if o.Chain(c.chain) != nil {
			hasNot(t, chain(t, o, c.chain), "limit-untracked")
		}
	}
}

// A source's line for a full set must be reached by every packet that reaches the set. The
// policy is this: a line may only say "this key is not in the set" for packets the row's own line
// would have taken to the set, so nothing that keeps state of its own (numgen, a rate update) may
// sit on the row's line before a set statement unless the untracked line repeats it harmlessly
// (an add to a count set is repeated safely: the same connection is counted once).
func TestRuleLimitGatesNeverHideAPacketFromItsSet(t *testing.T) {
	stmt := regexp.MustCompile(`(?:add|update) @((?:cl|dl)_[^ ]+) \{[^}]*\}`)
	for _, c := range []struct {
		name string
		row  map[string]any
	}{
		{"random", map[string]any{"random": 50, "connection-limit": "20"}},
		{"nth", map[string]any{"nth": "2:1", "connection-limit": "20"}},
		{"nth with a rate", map[string]any{"nth": "2:1", "dst-limit": "10/second,src-address,1m"}},
		{"both limits", map[string]any{"dst-limit": "10/second,src-address,1m", "connection-limit": "20"}},
		{"both limits and random", map[string]any{"random": 50, "dst-limit": "10/second,src-address,1m", "connection-limit": "20"}},
	} {
		for _, action := range []string{"drop", "accept"} {
			row := map[string]any{"action": action}
			for k, v := range c.row {
				row[k] = v
			}
			if action == "accept" {
				row["limit-when-full"] = "drop"
			}
			o := compile(t, rule(limitRule(row)))
			var own []string
			untracked := map[string]string{}
			for _, line := range strings.Split(chain(t, o, "pair_WAN.LAN"), "\n") {
				switch {
				case strings.Contains(line, "limit-untracked"):
					for _, m := range stmt.FindAllStringSubmatch(line, -1) {
						_ = m
					}
					// the set the line asks about is the one after "!= @"
					i := strings.Index(line, "!= @")
					if i < 0 {
						t.Fatalf("%s: untracked line without a set test: %s", c.name, line)
					}
					set := strings.Fields(line[i+4:])[0]
					untracked[set] = line
				case stmt.MatchString(line) && strings.Contains(line, "th dport 25"):
					own = append(own, line)
				}
			}
			// Both families have a row line; check each one.
			for _, line := range own {
				ms := stmt.FindAllStringSubmatchIndex(line, -1)
				last := 0
				for _, m := range ms {
					last = m[1]
				}
				if g := strings.Index(line, "numgen"); g >= 0 && g < last {
					t.Errorf("%s/%s: a gate comes before a set statement, so a packet it stops never reaches the set: %s", c.name, action, line)
				}
				for k, m := range ms {
					name := line[m[2]:m[3]]
					u, ok := untracked[name]
					if !ok {
						t.Errorf("%s/%s: no untracked line for %s", c.name, action, name)
						continue
					}
					for _, prev := range ms[:k] {
						ptxt := line[prev[0]:prev[1]]
						if strings.HasPrefix(ptxt, "update ") {
							t.Errorf("%s/%s: %s is gated by a rate update that the untracked line cannot repeat: %s", c.name, action, name, line)
						} else if !strings.Contains(u, ptxt) {
							t.Errorf("%s/%s: the untracked line for %s leaves out %q, so it drops packets the row never took there: %s", c.name, action, name, ptxt, u)
						}
					}
					if strings.Contains(u, "numgen") {
						t.Errorf("%s/%s: the untracked line draws its own number: %s", c.name, action, u)
					}
				}
			}
			if len(own) == 0 {
				t.Errorf("%s/%s: no row line found", c.name, action)
			}
		}
	}
	// The control: one limit and nothing else keeps its lines as they were.
	o := compile(t, rule(limitRule(map[string]any{"connection-limit": "20", "action": "drop"})))
	has(t, chain(t, o, "pair_WAN.LAN"), ".limit-untracked\" drop")
}

// A-3160: the rows whose full-set line refuses are listed for the alarm, and only those. The controls:
// an accepting row that only counts, a refusing row told to accept, and a row with no limit.
func TestRowsThatRefuseAFullSetAreListed(t *testing.T) {
	for _, c := range []struct {
		name string
		row  map[string]any
		want bool
	}{
		{"a drop rule with a count", map[string]any{"action": "drop", "connection-limit": "20"}, true},
		{"a reject rule with a rate", map[string]any{"action": "reject", "dst-limit": "10/second,src-address,1m"}, true},
		{"an accept rule told to drop", map[string]any{"action": "accept", "connection-limit": "20", "limit-when-full": "drop"}, true},
		{"an accept rule that only counts", map[string]any{"action": "accept", "connection-limit": "20"}, false},
		{"a drop rule told to accept", map[string]any{"action": "drop", "connection-limit": "20", "limit-when-full": "accept"}, false},
		{"a drop rule with no limit", map[string]any{"action": "drop"}, false},
	} {
		o := compile(t, rule(limitRule(c.row)))
		if got := len(o.LimitRefused) == 1; got != c.want {
			t.Errorf("%s: listed %v (%v), want %v", c.name, got, o.LimitRefused, c.want)
		}
		for id, name := range o.LimitRefused {
			if name != "lim" || id == "" {
				t.Errorf("%s: listed %q as %q", c.name, id, name)
			}
		}
	}
}

// A-3725: a NAT or mangle row with both a connection count and a rate has the chain split of a rule:
// the count statement is said once, on the line that jumps to the row's chain, and the rate's lines
// are in that chain. Before, the rate set's full-set line said the count again and took each
// connection twice. Controls: a row with only one of the two has no chain and no repeat.
func TestNATAndMangleRowsWithACountAndARateSayTheCountOnce(t *testing.T) {
	for _, c := range []struct {
		name, path, chain string
		row               map[string]any
		key               string
	}{
		{"nat v4", fw.NATPath, "nat_post", map[string]any{"family": "ipv4", "action": "masquerade", "out-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"25"}}, "ip saddr"},
		{"nat v6", fw.NATPath, "nat_post", map[string]any{"family": "ipv6", "action": "masquerade", "out-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"25"}}, "ip6 saddr"},
		{"mangle v4", fw.ManglePath, "mangle_fwd", map[string]any{"chain": "forward", "family": "ipv4", "action": "change-dscp", "new-dscp": "af11", "protocol": []string{"tcp"}, "dst-port": []string{"25"}}, "ip saddr"},
		{"mangle v6", fw.ManglePath, "mangle_fwd", map[string]any{"chain": "forward", "family": "ipv6", "action": "change-dscp", "new-dscp": "af11", "protocol": []string{"tcp"}, "dst-port": []string{"25"}}, "ip6 saddr"},
	} {
		build := func(lim map[string]any) string {
			row := map[string]any{"name": "lim"}
			for k, v := range c.row {
				row[k] = v
			}
			for k, v := range lim {
				row[k] = v
			}
			o := compile(t, map[string][]map[string]any{fw.ZonePath: zones(), c.path: {row}})
			var all strings.Builder
			for _, ch := range o.Chains {
				for _, r := range ch.Rules {
					all.WriteString(ch.Name + ": " + r.Text + "\n")
				}
			}
			return all.String()
		}
		both := build(map[string]any{"connection-limit": "20", "dst-limit": "10/second,src-address,1m"})
		for _, line := range strings.Split(both, "\n") {
			if n := strings.Count(line, "add @cl_"); n > 1 {
				t.Errorf("%s: a line says the count %d times: %s", c.name, n, line)
			}
		}
		if !strings.Contains(both, "jump rc_") {
			t.Errorf("%s: no jump to the row's chain:\n%s", c.name, both)
		}
		// The rate lives only in the row's own chain, the count only ahead of the jump.
		for _, line := range strings.Split(both, "\n") {
			inRC := strings.HasPrefix(line, "rc_")
			if inRC && strings.Contains(line, "add @cl_") {
				t.Errorf("%s: the count is said in the row's chain: %s", c.name, line)
			}
			if !inRC && strings.Contains(line, "update @dl_") {
				t.Errorf("%s: the rate is said outside the row's chain: %s", c.name, line)
			}
		}
		// The rate's full-set line is in the row's chain and carries the key.
		found := false
		for _, line := range strings.Split(both, "\n") {
			if strings.HasPrefix(line, "rc_") && strings.Contains(line, "limit-untracked") && strings.Contains(line, c.key+" ") && strings.Contains(line, " != @dl_") {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no full-set line for the rate in the row's chain:\n%s", c.name, both)
		}
		for _, one := range []map[string]any{{"connection-limit": "20"}, {"dst-limit": "10/second,src-address,1m"}} {
			if text := build(one); strings.Contains(text, "rc_") {
				t.Errorf("%s %v: a row with one limit has a chain of its own:\n%s", c.name, one, text)
			}
		}
	}
}
