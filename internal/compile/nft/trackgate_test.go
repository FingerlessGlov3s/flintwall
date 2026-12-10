package nft

import (
	"regexp"
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A track= rule's rate and gates are asked once, where tracking is decided : the raw line has
// them and the pair's line holds the state and the other matches only, so a packet that passed at raw is
// accepted and not dropped by the pair's untracked or stateless-miss drop. IPv4 and IPv6 both.
func TestTrackRuleAsksItsGatesOnce(t *testing.T) {
	gates := map[string]map[string]any{
		"limit":     {"limit": "10/second"},
		"nth":       {"nth": "2:0"},
		"random":    {"random": 50},
		"dst-limit": {"dst-limit": "10/second,src-address,1m"},
	}
	marks := []string{"limit rate", "numgen", "update @dl_"}
	for name, g := range gates {
		for _, kind := range []string{"no", "yes"} {
			t.Run(name+"/track="+kind, func(t *testing.T) {
				mk := func(name, fam, src string) map[string]any {
					row := map[string]any{"from": "WAN", "to": "LAN", "track": kind, "protocol": []string{"udp"}, "dst-port": []string{"123"}, "name": name, "family": fam, "src-address": []string{src}}
					for k, v := range g {
						row[k] = v
					}
					return row
				}
				rows := rule(mk("ntp4", "ipv4", "192.0.2.0/24"), mk("ntp6", "ipv6", "2001:db8::/32"))
				if kind == "no" {
					rows[fw.PolicyPath] = []map[string]any{{"from": "WAN", "to": "LAN", "tracking": "stateful"}}
				} else {
					rows[fw.PolicyPath] = []map[string]any{{"from": "WAN", "to": "LAN", "tracking": "stateless"}}
				}
				o := compile(t, rows)
				rawText, pair := chain(t, o, "raw_pre"), chain(t, o, "pair_WAN.LAN")
				gated := func(text string) (n int) {
					for _, l := range strings.Split(text, "\n") {
						if !strings.Contains(l, "th dport 123") && !strings.Contains(l, "udp dport 123") {
							continue
						}
						for _, m := range marks {
							if strings.Contains(l, m) {
								n++
								break
							}
						}
					}
					return n
				}
				// Two lines at raw, one a family, each asking the gate; none in the pair.
				if got := gated(rawText); got != 2 {
					t.Errorf("raw has %d gated lines, want 2 (one a family):\n%s", got, rawText)
				}
				if got := gated(pair); got != 0 {
					t.Errorf("the pair asks the gate again:\n%s", pair)
				}
				// Control: the pair still accepts the row's traffic on the state and its other matches,
				// for both families.
				state := "ct state untracked"
				if kind == "yes" {
					state = "ct state new,established,related"
				}
				n := 0
				for _, l := range strings.Split(pair, "\n") {
					if strings.HasPrefix(l, state) && strings.Contains(l, "dport 123") && strings.Contains(l, " accept comment ") {
						n++
					}
				}
				if n != 2 {
					t.Errorf("the pair has %d accept lines for the row, want 2:\n%s", n, pair)
				}
			})
		}
	}
}

// A full limit set is counted and refused on every copy of a row's line : a stage=raw drop,
// a limited row written ahead of a track= row, and a track= row's own raw line each have the
// limit-untracked line after them, and a refusing row is listed.
func TestEveryCopyOfALimitedRowHasItsFullSetLine(t *testing.T) {
	two := func(m map[string]any, extra map[string]any) []map[string]any {
		out := []map[string]any{}
		for _, f := range []struct{ fam, name, src string }{{"ipv4", "4", "192.0.2.0/24"}, {"ipv6", "6", "2001:db8::/32"}} {
			r := map[string]any{"family": f.fam, "src-address": []string{f.src}}
			for k, v := range m {
				r[k] = v
			}
			for k, v := range extra {
				r[k] = v
			}
			r["name"] = m["name"].(string) + f.name
			out = append(out, r)
		}
		return out
	}
	count := func(text, marker string) int { return strings.Count(text, marker) }
	const dst = "10/second,src-address,1m"

	t.Run("stage=raw", func(t *testing.T) {
		rows := rule(two(map[string]any{"name": "rawdrop", "from": "WAN", "to": "LAN", "stage": "raw", "action": "drop", "protocol": []string{"udp"}, "dst-port": []string{"123"}}, map[string]any{"dst-limit": dst})...)
		o := compile(t, rows)
		raw := chain(t, o, "raw_pre")
		if n := count(raw, ".limit-untracked\" drop"); n != 2 {
			t.Errorf("%d full-set lines at raw, want 2:\n%s", n, raw)
		}
		if len(o.LimitRefused) != 2 {
			t.Errorf("LimitRefused %v, want both rows", o.LimitRefused)
		}
		// Control: a raw drop with no limit has none.
		o = compile(t, rule(two(map[string]any{"name": "plain", "from": "WAN", "to": "LAN", "stage": "raw", "action": "drop", "protocol": []string{"udp"}, "dst-port": []string{"123"}}, nil)...))
		if n := count(chain(t, o, "raw_pre"), "limit-untracked"); n != 0 || len(o.LimitRefused) != 0 {
			t.Errorf("a plain raw drop has %d full-set lines, %v refused", n, o.LimitRefused)
		}
	})

	t.Run("ahead of track= and the track= row's own", func(t *testing.T) {
		ahead := two(map[string]any{"name": "ahead", "from": "WAN", "to": "LAN", "action": "drop", "protocol": []string{"udp"}, "dst-port": []string{"123"}}, map[string]any{"dst-limit": dst})
		trk := two(map[string]any{"name": "trk", "from": "WAN", "to": "LAN", "track": "yes", "protocol": []string{"udp"}, "dst-port": []string{"123"}}, map[string]any{"dst-limit": dst, "limit-when-full": "drop"})
		rows := rule(append(ahead, trk...)...)
		rows[fw.PolicyPath] = []map[string]any{{"from": "WAN", "to": "LAN", "tracking": "stateless"}}
		o := compile(t, rows)
		pair := chain(t, o, "pair_WAN.LAN")
		// A line of the pair that counts a key the set had room for no longer: ahead, one a family.
		n := 0
		for _, l := range strings.Split(pair, "\n") {
			if strings.Contains(l, "limit-untracked") && strings.HasPrefix(l, "ct state new,established,related") {
				n++
			}
		}
		if n != 2 {
			t.Errorf("%d full-set lines in the pair, want 2 (the row ahead, a family each):\n%s", n, pair)
		}
		raw := chain(t, o, "raw_pre")
		if n := count(raw, "limit-untracked\" drop"); n != 2 {
			t.Errorf("%d full-set lines at raw for the track row, want 2:\n%s", n, raw)
		}
		if len(o.LimitRefused) != 4 {
			t.Errorf("LimitRefused %v, want the ahead rows and the track rows", o.LimitRefused)
		}
	})
}

// A list with one item inside another goes to nft as the ranges it covers, as nft refuses overlapping
// intervals in a set : a rule's address list, the SNMP users' sources and the VRRP row of an
// interface with one instance with a unicast peer and one without. IPv4 and IPv6. No item of any set
// lies inside another; a list with no overlap is written as it was.
func TestOverlappingListsAreMergedBeforeNft(t *testing.T) {
	overlap := func(text string) bool { // from the text alone: some { ... } list has an item inside another
		for _, set := range regexp.MustCompile(`\{([^{}]*)\}`).FindAllStringSubmatch(text, -1) {
			var rs []Range
			for _, it := range strings.Split(set[1], ",") {
				if r, ok := ParseRange(strings.TrimSpace(it)); ok {
					rs = append(rs, r)
				}
			}
			for i := range rs {
				for j := range rs {
					if i != j && rs[i].First.Compare(rs[j].First) >= 0 && rs[i].First.Compare(rs[j].Last) <= 0 {
						return true
					}
				}
			}
		}
		return false
	}
	t.Run("a rule's list", func(t *testing.T) {
		for _, c := range []struct{ fam, a, b, merged string }{
			{"ipv4", "198.51.100.0/24", "198.51.100.7", "198.51.100.0-198.51.100.255"},
			{"ipv6", "2001:db8:1::/48", "2001:db8:1::7", "2001:db8:1::-2001:db8:1:ffff:ffff:ffff:ffff:ffff"},
		} {
			o := compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "family": c.fam, "src-address": []string{c.a, c.b}, "action": "drop", "name": "r"}))
			text := chain(t, o, "pair_LAN.WAN")
			if overlap(text) || !strings.Contains(text, "{ "+c.merged+" }") && !strings.Contains(text, " "+c.merged+" ") {
				t.Errorf("%s: the list was not merged to %s:\n%s", c.fam, c.merged, text)
			}
		}
	})
	t.Run("a list with no overlap is as written", func(t *testing.T) {
		o := compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "family": "ipv4", "src-address": []string{"198.51.100.9", "192.0.2.0/24"}, "action": "drop", "name": "r"}))
		has(t, chain(t, o, "pair_LAN.WAN"), "ip saddr { 198.51.100.9, 192.0.2.0/24 }")
	})
	t.Run("VRRP with one instance with a unicast peer and one without", func(t *testing.T) {
		rows := haRows(nil, map[string]any{"unicast-peer": []string{"192.0.2.3"}}, map[string]any{"unicast-peer": []string{"fe80::3"}})
		// A second instance of each family on the same interface, with no unicast peer.
		rows["/system/ha/vrrp"] = append(rows["/system/ha/vrrp"],
			map[string]any{"name": "lan4b", "interface": "lan0", "virtual-router-id": 3, "virtual-address": []string{"192.0.2.9/24"}},
			map[string]any{"name": "lan6b", "interface": "lan0", "virtual-router-id": 3, "virtual-address": []string{"fe80::9/64", "2001:db8:1::9/64"}})
		o := compile(t, rows)
		var all strings.Builder
		for _, c := range o.Chains {
			for _, r := range flatRules(o, c) {
				if strings.Contains(r.Text, "l4proto 112") {
					all.WriteString(r.Text + "\n")
				}
			}
		}
		if all.Len() == 0 {
			t.Fatal("no VRRP lines")
		}
		if overlap(all.String()) {
			t.Errorf("a VRRP list has an item inside another:\n%s", all.String())
		}
	})
	t.Run("SNMP sources", func(t *testing.T) {
		if got := mergeOverlapping([]string{"192.0.2.0/24", "192.0.2.128/25"}); strings.Join(got, ",") != "192.0.2.0-192.0.2.255" {
			t.Errorf("v4: %v", got)
		}
		if got := mergeOverlapping([]string{"2001:db8::/32", "2001:db8:1::/48"}); len(got) != 1 {
			t.Errorf("v6: %v", got)
		}
	})
}

// A row with both a connection count and a rate set says the count statement once for each
// packet, as the kernel takes each statement as a count of the connection (the lab: eight connections
// against a count of 5 held 2). The count is on the line that jumps to the row's chain, the rate set's
// full-set line is in that chain, and the count set's own full-set line stays after the jump. Both
// families; the control is the row with the count alone, which has its one statement and no chain.
func TestABothLimitsSayTheCountOnce(t *testing.T) {
	text := func(o *Output) string {
		var b strings.Builder
		for _, c := range o.Chains {
			for _, r := range flatRules(o, c) {
				b.WriteString(r.Text + "\n")
			}
		}
		return b.String()
	}
	for _, log := range []bool{false, true} {
		row := map[string]any{"from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "dst-port": []string{"80"}, "action": "drop", "name": "r", "connection-limit": "20", "log": log}
		count := compile(t, rule(row))
		row["dst-limit"] = "10/second,src-address,1m"
		both := compile(t, rule(row))
		for _, fam := range []string{"v4", "v6"} {
			one := regexp.MustCompile(`add @cl_\w+_` + fam + ` \{`)
			// The row with the count alone has the statement on two lines, one for a new connection and
			// one for the rest, of which a packet takes one. The row with a rate set has it once, on the
			// line that jumps, and nowhere again.
			if alone := len(one.FindAllString(text(count), -1)); alone == 0 {
				t.Errorf("log=%v %s: control: the count alone has no count statement", log, fam)
			}
			if got := len(one.FindAllString(text(both), -1)); got != 1 {
				t.Errorf("log=%v %s: %d count statements with a rate set, want 1\n%s", log, fam, got, text(both))
			}
		}
		if !strings.Contains(text(both), "jump rc_") || strings.Contains(text(count), "jump rc_") {
			t.Errorf("log=%v: the chain for what is over the count is in the row with both limits only", log)
		}
		// Each full-set line is still written, and the row is still listed as refusing.
		if n := strings.Count(text(both), `.limit-untracked" drop`); n != 4 {
			t.Errorf("log=%v: %d full-set lines, want 4 (a count and a rate set for each family)\n%s", log, n, text(both))
		}
		if len(both.LimitRefused) != 1 {
			t.Errorf("log=%v: LimitRefused %v", log, both.LimitRefused)
		}
	}
}

// The rows above a track= row: in a stateless pair an accept written above a track=yes row is
// a chain of the rows below it, each said once, and the gate of a track=yes row below is not in it, as it
// was asked at raw. The control is the same chain with no gate, which still holds the row's matches.
func TestARowAboveATrackRowDoesNotAskItsGateAgain(t *testing.T) {
	for _, gate := range []map[string]any{{"random": 50}, {}} {
		ahead := map[string]any{"name": "ahead", "from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "dst-port": []string{"22"}, "src-address": []string{"192.0.2.0/24"}}
		trk := map[string]any{"name": "trk", "from": "WAN", "to": "LAN", "track": "yes", "protocol": []string{"udp"}, "dst-port": []string{"123"}, "src-address": []string{"192.0.2.0/24"}}
		for k, v := range gate {
			trk[k] = v
		}
		rows := rule(ahead, trk)
		rows[fw.PolicyPath] = []map[string]any{{"from": "WAN", "to": "LAN", "tracking": "stateless"}}
		o := compile(t, rows)
		found := false
		for _, c := range o.Chains {
			if !strings.HasPrefix(c.Name, "tk_") {
				continue
			}
			text := chain(t, o, c.Name)
			if strings.Contains(text, "dport 123") {
				found = true
				if strings.Contains(text, "numgen") {
					t.Errorf("gate %v: the chain of the rows below asks the gate again:\n%s", gate, text)
				}
			}
		}
		if !found {
			t.Errorf("gate %v: no chain holds the track=yes row's matches", gate)
		}
	}
}
