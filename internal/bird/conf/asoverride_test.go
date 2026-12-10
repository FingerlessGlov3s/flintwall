package conf

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// seg is one segment of an AS path as BIRD keeps it.
type seg struct {
	kind string // "seq", "set", "cseq" or "cset"
	as   []int
}

// birdLen is BIRD's bgp_path.len: a sequence counts each AS, a set one, a confederation segment none
// (as_path_getlen in BIRD's source).
func birdLen(p []seg) int {
	n := 0
	for _, s := range p {
		switch s.kind {
		case "seq":
			n += len(s.as)
		case "set":
			n++
		}
	}
	return n
}

// walk is what BIRD's for loop over a path gives: every AS of every segment, in order (as_path_walk).
func walk(p []seg) []int {
	var out []int
	for _, s := range p {
		out = append(out, s.as...)
	}
	return out
}

// prepend is BIRD's path prepend: the AS goes in front, into the first segment when it is a sequence.
func prepend(p []seg, as int) []seg {
	if len(p) > 0 && p[0].kind == "seq" {
		return append([]seg{{"seq", append([]int{as}, p[0].as...)}}, p[1:]...)
	}
	return append([]seg{{"seq", []int{as}}}, p...)
}

// runASOverride reads the as-override statements out of a generated export filter and runs them on a
// path, with a model of the BIRD operations they use. It gives the path out, or rejected. The expected
// result is worked out by the test from what as-override means, not from the generator.
func runASOverride(t *testing.T, text string, path []seg) (out []seg, rejected bool) {
	t.Helper()
	loc := regexp.MustCompile(`if bgp_path ~ \[= \* \d+ \* =\] then \{`).FindStringIndex(text)
	if loc == nil {
		t.Fatal("no as-override block in the generated filter")
	}
	block := text[loc[0]:]
	end := strings.Index(block, "\n\t}\n")
	if end < 0 {
		t.Fatal("the as-override block doesn't close")
	}
	lines := strings.Split(block[:end], "\n")
	var ra int
	if _, err := fmt.Sscanf(strings.TrimSpace(lines[0]), "if bgp_path ~ [= * %d * =] then {", &ra); err != nil {
		t.Fatalf("the block's first line is %q", lines[0])
	}
	p := slices.Clone(path)
	if !slices.Contains(walk(p), ra) {
		return p, false // the condition is false
	}
	var n int
	var r, q []seg
	inLoop := false
	for _, l := range lines[1:] {
		l = strings.TrimSpace(l)
		var a, b int
		switch {
		case l == "":
		case l == "}":
			inLoop = false
		case l == "ao_n = 0;":
			n = 0
		case l == "ao_r = +empty+;":
			r = nil
		case l == "ao_p = +empty+;":
			q = nil
		case l == "for int ao_a in bgp_path do {":
			inLoop = true
		case inLoop && l == "ao_n = ao_n + 1;":
		case inLoop:
			if _, err := fmt.Sscanf(l, "if ao_a = %d then ao_r = ao_r.prepend(%d); else ao_r = ao_r.prepend(ao_a);", &a, &b); err != nil {
				t.Fatalf("a statement the model doesn't know in the loop: %q", l)
			}
			for _, x := range walk(p) {
				n++
				if x == a {
					r = prepend(r, b)
				} else {
					r = prepend(r, x)
				}
			}
		case l == "if ao_n != bgp_path.len then reject;":
			if n != birdLen(p) {
				return nil, true
			}
		case l == "for int ao_b in ao_r do ao_p = ao_p.prepend(ao_b);":
			for _, x := range walk(r) {
				q = prepend(q, x)
			}
		case l == "bgp_path = ao_p;":
			p = q
		default:
			t.Fatalf("a statement the model doesn't know: %q", l)
		}
	}
	return p, false
}

func seq(as ...int) seg { return seg{"seq", as} }

// as-override puts the local AS where each copy of the neighbour's AS stands (A-2663): the path keeps
// its length (the preference the origin gave it by prepending) and its origin, the last AS.
// A path with no copy is the control. A path with an AS set or a confederation segment is not sent,
// since the rebuild would flatten it (A-2680).
func TestASOverrideReplacesInPlace(t *testing.T) {
	p := bgpProbe("as-override", "as-override", true, "remote-as", 64501)
	out := generate(t, Input{E: effective(t, p.rows...)})
	const local, remote = 64512, 64501
	for _, tc := range []struct {
		name string
		path []seg
		// reject says the route is not sent; otherwise the expected path is the input with each copy of
		// the neighbour's AS replaced where it stands.
		reject bool
	}{
		{"none, the control", []seg{seq(64502, 64503)}, false},
		{"once, as the origin", []seg{seq(64502, remote)}, false},
		{"once, in the middle", []seg{seq(64502, remote, 64503)}, false},
		{"three times, prepended", []seg{seq(64502, remote, remote, remote)}, false},
		{"twice, apart", []seg{seq(remote, 64502, remote)}, false},
		{"long", []seg{seq(append([]int{64502}, slices.Repeat([]int{remote, 64504}, 40)...)...)}, false},
		{"a one-member set", []seg{seq(64502, remote), {"set", []int{64505}}}, false},
		{"in a set", []seg{seq(64502), {"set", []int{remote, 64505}}}, true},
		{"in a sequence, with a set", []seg{seq(64502, remote), {"set", []int{64505, 64506}}}, true},
		{"after a confederation segment", []seg{{"cseq", []int{65002}}, seq(remote)}, true},
		{"a set with no copy", []seg{seq(64502), {"set", []int{64505, 64506}}}, false},
	} {
		got, rejected := runASOverride(t, out.Filters, tc.path)
		if rejected != tc.reject {
			t.Errorf("%s: %v rejected %v, want %v", tc.name, tc.path, rejected, tc.reject)
			continue
		}
		if rejected {
			continue
		}
		var want []int
		for _, x := range walk(tc.path) {
			if x == remote {
				x = local
			}
			want = append(want, x)
		}
		if !slices.Equal(walk(got), want) {
			t.Errorf("%s: %v became %v, want %v", tc.name, tc.path, walk(got), want)
		}
		if birdLen(got) != birdLen(tc.path) {
			t.Errorf("%s: the length went from %d to %d", tc.name, birdLen(tc.path), birdLen(got))
		}
	}
}

// Outside a confederation the neighbour sees the box as the confederation, so its AS is what goes in
// place of the neighbour's; to a member of the confederation, the box's own sub-AS.
func TestASOverrideUsesTheASTheNeighbourSees(t *testing.T) {
	for _, member := range []bool{false, true} {
		p := bgpProbe("as-override", "as-override", true, "remote-as", 64501, "confederation-member", member)
		p.rows[0].fields["confederation"] = 64700
		out := generate(t, Input{E: effective(t, p.rows...)})
		want := 64700
		if member {
			want = 64512
		}
		got, _ := runASOverride(t, out.Filters, []seg{seq(64502, 64501)})
		if w := []int{64502, want}; !slices.Equal(walk(got), w) {
			t.Errorf("confederation member %v: %v, want %v", member, walk(got), w)
		}
	}
}

// output-prepend puts the AS the neighbour sees in front, as as-override does: the confederation's to a peer outside
// it (BIRD takes the sub-AS out only after the filter, so a sub-AS here would leak), the box's own to a member and
// with no confederation (BGP-CONFED-PREPEND-1). Each case counts the prepends and reads the AS they carry.
func TestOutputPrependUsesTheASTheNeighbourSees(t *testing.T) {
	for _, tc := range []struct {
		name   string
		conf   any
		member bool
		want   string
	}{
		{"no confederation, the control", nil, false, "bgp_path.prepend(64512);"},
		{"outside the confederation", 64700, false, "bgp_path.prepend(64700);"},
		{"a member of it", 64700, true, "bgp_path.prepend(64512);"},
	} {
		p := bgpProbe("output-prepend", "output-prepend", 2, "remote-as", 64501, "confederation-member", tc.member)
		if tc.conf != nil {
			p.rows[0].fields["confederation"] = tc.conf
		}
		out := generate(t, Input{E: effective(t, p.rows...)})
		// Two prepends, one family.
		if n := strings.Count(out.Filters, tc.want); n != 2 {
			t.Errorf("%s: %d of %q, want 4\n%s", tc.name, n, tc.want, out.Filters)
		}
		for _, other := range []string{"bgp_path.prepend(64512);", "bgp_path.prepend(64700);"} {
			if other != tc.want && strings.Contains(out.Filters, other) {
				t.Errorf("%s: the filter also has %q", tc.name, other)
			}
		}
	}
}
