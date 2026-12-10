package nft

import (
	"math/big"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// overlapRows is COMP-1's case on both families: an earlier forward with no companion, on a port
// inside a later forward's ports, to the same host, and the later forward with its companion.
func overlapRows() map[string][]map[string]any {
	rows := rule()
	for _, f := range []struct{ fam, to string }{{"ipv4", "192.0.2.5"}, {"ipv6", "2001:db8:a::5"}} {
		rows[fw.NATPath] = append(rows[fw.NATPath],
			map[string]any{"family": f.fam, "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"8086"},
				"to-addresses": f.to, "to-ports": "22", "hairpin": "auto", "name": "early-" + f.fam},
			map[string]any{"family": f.fam, "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"8080-8090"},
				"to-addresses": f.to, "to-ports": "443", "hairpin": "auto", "companion-accept": true, "companion-from": "WAN", "companion-to": "LAN", "name": "late-" + f.fam})
	}
	return rows
}

// A-820: the later forward's translation sets its label, the earlier's sets none, and the companion
// matches the whole label, so it takes only the later forward's connections; a hairpin copy, whose
// traffic lands in another pair, sets its own row's label, for its masquerade and no
// companion reads it there. Both families, unfolded (two rows a family).
func TestCompanionMatchesOnlyItsOwnLabel(t *testing.T) {
	o := compile(t, overlapRows())
	pre := strings.Split(chain(t, o, "nat_pre"), "\n")
	var early, late, hairpin int
	for _, l := range pre {
		switch {
		case strings.Contains(l, "hairpin"):
			hairpin++
			// Each hairpin row has a label number, in row order: early-ipv4 0, late-ipv4 1, early-ipv6 2, late-ipv6 3.
			if !strings.Contains(l, "ct label set ") {
				t.Errorf("a hairpin copy doesn't label its connections: %s", l)
			}
		case strings.Contains(l, "th dport 8086") || strings.Contains(l, "tcp dport 8086"):
			early++
			hasNot(t, l, "ct label")
		case strings.Contains(l, "8080-8090"):
			late++
			// Every forward with a companion or a hairpin is numbered in row order, so the later
			// forwards' labels are 1 and 3
			if !strings.Contains(l, "ct label set 1 dnat ip to 192.0.2.5:443") && !strings.Contains(l, "ct label set 3 dnat ip6 to [2001:db8:a::5]:443") {
				t.Errorf("the later forward doesn't set its label where it translates: %s", l)
			}
		}
	}
	if early != 2 || late != 2 || hairpin != 2 {
		t.Fatalf("nat_pre: %d early, %d late and %d hairpin lines, want 2 each:\n%s", early, late, hairpin, strings.Join(pre, "\n"))
	}
	pair := chain(t, o, "pair_WAN.LAN")
	accepts := 0
	for _, l := range strings.Split(pair, "\n") {
		if !strings.Contains(l, "_companion\" accept") {
			continue
		}
		accepts++
		if !strings.Contains(l, "meta nfproto ipv4") && !strings.Contains(l, "meta nfproto ipv6") {
			t.Errorf("no family: %s", l)
		}
		want := "ct label == 1"
		if strings.Contains(l, "ipv6") {
			want = "ct label == 3"
		}
		has(t, l, want)
	}
	if accepts != 2 {
		t.Errorf("want a companion accept a family, got %d:\n%s", accepts, pair)
	}
}

// A-820: a row with no label number yet gets no companion, rather than one that takes every row's
// translation to its target, and says so. Its control is the same rows with numbers.
func TestCompanionWithoutALabelIsLeftOut(t *testing.T) {
	o := compile(t, overlapRows(), func(in *Input) { delete(in.E.IDs, schema.PoolCompanionLabel) })
	hasNot(t, chain(t, o, "pair_WAN.LAN"), "_companion")
	hasNot(t, chain(t, o, "nat_pre"), "ct label")
	found := false
	for _, n := range o.Notes {
		found = found || strings.Contains(n, "no label number")
	}
	if !found {
		t.Errorf("nothing says why: %v", o.Notes)
	}
	has(t, chain(t, compile(t, overlapRows()), "pair_WAN.LAN"), "_companion\" accept")
}

// A-820: a label is the whole 128 bits, one bit each up to 128 forwards and two or more past that, and
// no two numbers share one, so a companion's == takes one row's alone, however many there are.
func TestCompanionLabelsAreDistinct(t *testing.T) {
	for n, want := range map[uint32]string{1: "0", 2: "1", 128: "127", 129: "0 | 127", 130: "1 | 127", 131: "0 | 1 | 127", 1<<24 - 1: ""} {
		if want != "" && CompanionLabel(n) != want {
			t.Errorf("%d: %q, want %q", n, CompanionLabel(n), want)
		}
	}
	value := func(s string) string {
		v := new(big.Int)
		for _, b := range strings.Split(s, " | ") {
			i, err := strconv.Atoi(b)
			if err != nil || i < 0 || i > 127 {
				t.Fatalf("%q: not a label bit", s)
			}
			v.SetBit(v, i, 1)
		}
		return v.String()
	}
	seen := map[string]uint32{}
	check := func(n uint32) {
		v := value(CompanionLabel(n))
		if m, dup := seen[v]; dup {
			t.Fatalf("%d and %d share label %s", m, n, CompanionLabel(n))
		}
		seen[v] = n
	}
	for n := uint32(1); n <= 70000; n++ {
		check(n)
	}
	for _, n := range []uint32{1<<23 + 5, 1<<24 - 2, schema.Pools[schema.PoolCompanionLabel].Max} {
		check(n)
	}
}
