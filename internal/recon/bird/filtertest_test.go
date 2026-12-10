package bird

import (
	"errors"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/bird/ctl"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/routing"
)

// route builds a parsed route as `show route ... all` gives it, from the lines BIRD printed.
func route(t *testing.T, prefix string, attrs ...string) ctl.Route {
	t.Helper()
	rep := ctl.Reply{{Code: 1007, Text: prefix + "    unicast [pa 2026-11-15 22:34:55.448] (100) [AS64500i]"}}
	for _, a := range attrs {
		code := 1012 // as BIRD 3 sends them; its next hop line is a 1007
		if strings.HasPrefix(a, "via ") || strings.HasPrefix(a, "dev ") {
			code = 1007
		}
		rep = append(rep, ctl.Line{Code: code, Text: "\t" + a})
	}
	rs := ctl.ParseRoutes(rep)
	if len(rs) != 1 {
		t.Fatalf("route %s: %d routes", prefix, len(rs))
	}
	return rs[0]
}

// lineCode is the reply code BIRD 3 gives a line of show route ... all: 1007 for a route and its next
// hop, 1012 for an attribute.
func lineCode(l string) int {
	t := strings.TrimSpace(l)
	if !strings.HasPrefix(l, "\t") || strings.HasPrefix(t, "via ") || strings.HasPrefix(t, "dev ") {
		return 1007
	}
	return 1012
}

func TestStaticForRoutes(t *testing.T) {
	cases := []struct {
		name   string
		fam    int
		r      ctl.Route
		want   string // the static route
		why    string // why it can't be made
		leftIn string // an attribute reported as not carried
	}{
		{"IPv4 with communities", 4, route(t, "203.0.113.0/24", "via 192.0.2.1 on vb", "preference: 100", "source: BGP", "bgp_origin: IGP", "bgp_path: 64501 64500",
			"bgp_next_hop: 192.0.2.1", "bgp_med: 20", "bgp_local_pref: 100", "bgp_community: (64500,7) (64500,8)", "Internal route handling values: 0L 3G 0S id 4"),
			"", "", ""},
		{"IPv6 over a link-local next hop", 6, route(t, "2001:db8:100::/48", "via fe80::1 on vb", "bgp_origin: Incomplete", "bgp_path: 64500",
			"bgp_large_community: (64500, 1, 2)", "bgp_ext_community: (rt, 64500, 100)"),
			"", "", ""},
		{"an AS path with a set, the refusal", 4, route(t, "198.51.100.0/24", "via 192.0.2.1 on vb", "bgp_path: 64500 {64501 64502}"), "", "its AS path has a set or a confederation segment", ""},
		{"a plain path, its positive control", 4, route(t, "198.51.100.0/24", "via 192.0.2.1 on vb", "bgp_path: 64500 64501"), "", "", ""},
		{"an attribute not carried is said", 4, route(t, "192.0.2.0/24", "via 192.0.2.1 on vb", "bgp_path: 64500", "bgp_aggregator: 64500 192.0.2.9"), "", "", "bgp_aggregator"},
		{"a next hop of the other family is said", 4, route(t, "192.0.2.0/24", "via 2001:db8::1 on vb", "bgp_path: 64500"), "", "", "next hop of the other family"},
		{"an unreadable origin", 4, route(t, "192.0.2.0/24", "bgp_origin: weird", "bgp_path: 64500"), "", "its origin is weird", ""},
	}
	wants := map[string][]string{
		"IPv4 with communities": {"route 203.0.113.0/24 via 192.0.2.1%lo onlink {", "bgp_path = +empty+;", "bgp_path.prepend(64500); bgp_path.prepend(64501);", "bgp_origin = ORIGIN_IGP;",
			"bgp_med = 20;", "bgp_local_pref = 100;", "bgp_next_hop = 192.0.2.1;", "bgp_community.add((64500,7));", "bgp_community.add((64500,8));"},
		"IPv6 over a link-local next hop": {"route 2001:db8:100::/48 via fe80::1%lo onlink {", "bgp_origin = ORIGIN_INCOMPLETE;", "bgp_large_community.add((64500, 1, 2));", "bgp_ext_community.add((rt, 64500, 100));"},
		"a plain path, its positive control": {"route 198.51.100.0/24 via 192.0.2.1%lo onlink {", "bgp_path.prepend(64501); bgp_path.prepend(64500);"},
		"an attribute not carried is said":   {"route 192.0.2.0/24 via 192.0.2.1%lo onlink {"},
		"a next hop of the other family is said": {"route 192.0.2.0/24 blackhole {"},
	}
	for _, c := range cases {
		tr, why, left := staticFor(c.r, c.fam)
		if why != c.why {
			t.Errorf("%s: refused for %q, want %q", c.name, why, c.why)
			continue
		}
		for _, w := range wants[c.name] {
			if !strings.Contains(tr.line, w) {
				t.Errorf("%s: %q lacks %q", c.name, tr.line, w)
			}
		}
		if c.leftIn != "" && !strings.Contains(strings.Join(left, ","), c.leftIn) {
			t.Errorf("%s: left out %v, want %s", c.name, left, c.leftIn)
		}
		if c.leftIn == "" && why == "" && len(left) != 0 {
			t.Errorf("%s: left out %v, want nothing", c.name, left)
		}
	}
}

func TestDiffAttrs(t *testing.T) {
	before := []string{"bgp_local_pref: 100", "bgp_med: 20", "gateway: 192.0.2.1"}
	if d := diffAttrs(before, before); len(d) != 0 {
		t.Errorf("the same attributes differ: %v", d)
	}
	after := []string{"bgp_local_pref: 50", "fw_tag: 7", "gateway: 192.0.2.1"}
	got := strings.Join(diffAttrs(before, after), "|")
	if got != "bgp_local_pref: 100 -> 50|bgp_med: 20 -> unset|fw_tag: unset -> 7" {
		t.Errorf("diff: %s", got)
	}
}

// testBird is the throwaway BIRD, answering from what the test sets.
type testBird struct {
	cmds    []string
	out     string // `show route table out0 all` lines, as text with codes
	inCount int
	outCnt  int
}

func (b *testBird) Do(_ context.Context, cmd string) (ctl.Reply, error) {
	b.cmds = append(b.cmds, cmd)
	switch {
	case cmd == "show status":
		return ctl.Reply{{Code: 1, Text: "BIRD 3.4.0 ready."}, {Code: 13, Text: "Router ID is 192.0.2.254"}}, nil
	case strings.HasPrefix(cmd, "show route table in"):
		return ctl.Reply{{Code: 14, Text: fmt.Sprintf("%d of %d routes for %d networks in table in0", b.inCount, b.inCount, b.inCount)}}, nil
	case strings.HasPrefix(cmd, "show route table out") && strings.HasSuffix(cmd, "count"):
		return ctl.Reply{{Code: 14, Text: fmt.Sprintf("%d of %d routes for %d networks in table out0", b.outCnt, b.outCnt, b.outCnt)}}, nil
	case strings.HasPrefix(cmd, "show route table out"):
		var rep ctl.Reply
		for _, l := range strings.Split(strings.TrimSpace(b.out), "\n") {
			rep = append(rep, ctl.Line{Code: lineCode(l), Text: l})
		}
		return rep, nil
	}
	return ctl.Reply{{Code: 0, Text: ""}}, nil
}

func TestFilterTestCounts(t *testing.T) {
	r := newRig(t)
	e := effective(t, peerRows()...)
	r.commit(t, e)
	var proto string
	st, _ := r.s.Actual(context.Background())
	for n, o := range st.(State).Model.Names {
		if o.Path == routing.BGPPeerPath {
			proto = n
		}
	}
	if proto == "" {
		t.Fatal("no peer in the model")
	}
	in := func(prefix, lp, extra string) string {
		return prefix + "    unicast [" + proto + " 2026-11-15 22:34:55.448] (100) [AS64500i]\n\tvia 192.0.2.1 on vb\n\tbgp_origin: IGP\n\tbgp_path: 64500\n\tbgp_local_pref: " + lp + "\n" + extra
	}
	lines := func(s string) string { return s }
	// The running BIRD's import table: two IPv4 routes.
	running := &fakeCtl{answers: map[string]string{}}
	imp := in("203.0.113.0/24", "100", "") + in("198.51.100.0/24", "100", "")
	var rep ctl.Reply
	for _, l := range strings.Split(strings.TrimSpace(lines(imp)), "\n") {
		rep = append(rep, ctl.Line{Code: lineCode(l), Text: l})
	}
	r.s.o.Ctl = runningCtl{fakeCtl: running, rep: rep}
	r.p.pid = 4242
	tb := &testBird{inCount: 2, outCnt: 1,
		out: "203.0.113.0/24    unicast [src0 2026-11-15 22:35:00.000] * (200)\n\tvia 192.0.2.1 on lo\n\tbgp_origin: IGP\n\tbgp_path: 64500\n\tbgp_local_pref: 50\n"}
	dir := ""
	check := true
	r.s.o.StartTest = func(_ context.Context, d, conf string) (ctl.Conn, func(), error) {
		dir = d
		if !check {
			return tb, func() {}, nil
		}
		data, err := os.ReadFile(conf)
		if err != nil {
			return nil, nil, err
		}
		if !strings.Contains(string(data), "export filter "+proto+"_in4;") || !strings.Contains(string(data), "include") {
			t.Errorf("the test config has no pipe through the peer's import filter:\n%s", data)
		}
		routes, _ := os.ReadFile(filepath.Join(filepath.Dir(conf), "routes0.conf"))
		if !strings.Contains(string(routes), "route 203.0.113.0/24 via 192.0.2.1%lo onlink") || !strings.Contains(string(routes), "route 198.51.100.0/24") {
			t.Errorf("the routes file: %s", routes)
		}
		return tb, func() {}, nil
	}
	ctx := recon.WithActionEnv(context.Background(), &recon.ActionEnv{Running: func() *schema.Effective { return e }})
	out, err := r.s.filterTest(ctx, map[string]any{"examples": 5})
	if err != nil {
		t.Fatal(err)
	}
	if out["received"] != 2 || out["accepted"] != 1 || out["rejected"] != 1 || out["changed"] != 1 {
		t.Errorf("totals: %v", out)
	}
	peers := out["peers"].([]map[string]any)
	if len(peers) != 1 || peers[0]["family"] != "ipv4" {
		t.Fatalf("peers: %v", peers)
	}
	if ch := peers[0]["changed-examples"].([]map[string]any); len(ch) != 1 || ch[0]["prefix"] != "203.0.113.0/24" || fmt.Sprint(ch[0]["changes"]) != "[bgp_local_pref: 100 -> 50]" {
		t.Errorf("changed: %v", ch)
	}
	if rj := peers[0]["rejected-examples"].([]map[string]any); len(rj) != 1 || rj[0]["prefix"] != "198.51.100.0/24" {
		t.Errorf("rejected: %v", rj)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Errorf("the test's directory %s was left behind", dir)
	}
	if got := strings.Join(running.cmds, "|"); !strings.Contains(got, "show route import table "+proto+".ipv4 all") {
		t.Errorf("the running BIRD was asked: %s", got)
	}
	check = false
	// Positive control for the refusals below: this call worked. A peer that isn't there, a prefix of
	// the other family, BIRD stopped, and a stopped config are each refused or empty.
	if _, err := r.s.filterTest(ctx, map[string]any{"peer": "nobody"}); err == nil || !strings.Contains(err.Error(), "no BGP peer") {
		t.Errorf("an unknown peer: %v", err)
	}
	out, err = r.s.filterTest(ctx, map[string]any{"prefix": "2001:db8::/32"})
	if err != nil || out["received"] != 0 || len(out["peers"].([]map[string]any)) != 0 {
		t.Errorf("an IPv6 prefix on an IPv4-only peer: %v %v", out, err)
	}
	if _, err := r.s.filterTest(ctx, map[string]any{"prefix": "nonsense"}); err == nil {
		t.Errorf("a bad prefix was accepted")
	}
	r.p.pid = 0
	if _, err := r.s.filterTest(ctx, nil); err == nil || !strings.Contains(err.Error(), "isn't running") {
		t.Errorf("BIRD stopped: %v", err)
	}
	r.p.pid = 4242
	if _, err := r.s.filterTest(context.Background(), nil); err == nil {
		t.Errorf("a call with no engine was accepted")
	}
	noBGP := effective(t, row{routing.BGPInstancePath, m("name", "edge", "as", 64512)})
	ctx2 := recon.WithActionEnv(context.Background(), &recon.ActionEnv{Running: func() *schema.Effective { return noBGP }})
	if _, err := r.s.filterTest(ctx2, nil); err == nil || !strings.Contains(err.Error(), "needs BIRD") {
		t.Errorf("a config without peers: %v", err)
	}
}

// runningCtl answers the running BIRD's import-table command with a canned reply.
type runningCtl struct {
	*fakeCtl
	rep ctl.Reply
}

func (c runningCtl) Do(ctx context.Context, cmd string) (ctl.Reply, error) {
	c.cmds = append(c.cmds, cmd)
	if strings.HasPrefix(cmd, "show route") && strings.Contains(cmd, "import table") {
		if c.rep != nil && strings.HasSuffix(cmd, ".ipv4 all") {
			return c.rep, nil
		}
		return ctl.Reply{{Code: 8001, Text: "no such table"}}, &ctl.Err{Code: 8001, Text: "no such table"}
	}
	return c.fakeCtl.Do(ctx, cmd)
}

// A BIRD without an import table for the peer is said in the result, not an empty pass.
func TestFilterTestPeerWithoutImportTable(t *testing.T) {
	r := newRig(t)
	e := effective(t, peerRows()...)
	r.commit(t, e)
	r.p.pid = 4242
	r.s.o.Ctl = runningCtl{fakeCtl: &fakeCtl{answers: map[string]string{}}, rep: nil}
	r.s.o.StartTest = func(_ context.Context, d, conf string) (ctl.Conn, func(), error) {
		return &testBird{}, func() {}, nil
	}
	ctx := recon.WithActionEnv(context.Background(), &recon.ActionEnv{Running: func() *schema.Effective { return e }})
	out, err := r.s.filterTest(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out["received"] != 0 {
		t.Errorf("received %v", out["received"])
	}
	// Nothing came, and the IPv6 channel the peer also has says why in the warnings.
	if w := fmt.Sprint(out["warnings"]); !strings.Contains(w, "no import table") {
		t.Errorf("warnings: %v", w)
	}
}

// mrtCtl writes the file BIRD's dump command is told to, as BIRD does.
type mrtCtl struct{ *fakeCtl }

func (c mrtCtl) Do(ctx context.Context, cmd string) (ctl.Reply, error) {
	if strings.HasPrefix(cmd, "mrt dump table ") {
		c.cmds = append(c.cmds, cmd)
		q := strings.Split(cmd, `"`)
		if err := os.WriteFile(q[1], []byte("MRT dump of "+cmd), 0o644); err != nil {
			return nil, err
		}
		return ctl.Reply{{Code: 0, Text: ""}}, nil
	}
	return c.fakeCtl.Do(ctx, cmd)
}

func TestMRTDump(t *testing.T) {
	r := newRig(t)
	rows := append(peerRows(), row{routing.Table.Path, m("name", "main", "table-id", 254)}, row{routing.Table.Path, m("name", "spare", "table-id", 100)})
	e := effective(t, rows...)
	r.commit(t, e)
	r.p.pid = 4242
	fc := &fakeCtl{answers: map[string]string{}}
	r.s.o.Ctl = mrtCtl{fc}
	ctx := context.Background()
	byName := map[string]schema.EffRow{}
	for _, tr := range e.Rows(routing.Table.Path) {
		byName[tr.Get("name").Str()] = tr
	}
	main := byName["main"]
	out, err := r.s.mrtDump(ctx, State{}.Model, &main, "")
	_ = out
	if err == nil {
		t.Errorf("a dump with nothing applied was accepted")
	}
	st, _ := r.s.Actual(ctx)
	m0 := st.(State).Model
	out, err = r.s.mrtDump(ctx, m0, &main, "")
	if err != nil {
		t.Fatal(err)
	}
	files := out["files"].([]map[string]any)
	// The peer is IPv4 alone, so only master4 is BIRD's: the IPv6 table is not dumped.
	if len(files) != 1 || files[0]["table"] != "master4" || files[0]["family"] != "ipv4" {
		t.Fatalf("files: %v", files)
	}
	if f := files[0]["file"].(string); filepath.Dir(f) != filepath.Join(r.s.o.Dir, "mrt") || files[0]["bytes"].(int64) == 0 {
		t.Errorf("file: %v", files[0])
	} else if _, err := os.Stat(f); err != nil {
		t.Errorf("the dump isn't there: %v", err)
	}
	if got := strings.Join(fc.cmds, "|"); strings.Contains(got, "master6") {
		t.Errorf("the IPv6 table was dumped: %s", got)
	}
	// Refused, each beside the dump that worked: a table BIRD holds nothing for, and no table.
	spare := byName["spare"]
	if _, err := r.s.mrtDump(ctx, m0, &spare, ""); err == nil || !strings.Contains(err.Error(), "holds nothing") {
		t.Errorf("a table BIRD holds nothing for: %v", err)
	}
	if _, err := r.s.mrtDump(ctx, m0, nil, ""); err == nil || !strings.Contains(err.Error(), "needs a table") {
		t.Errorf("no table was accepted")
	}
	// The built-in main table, which has no row, as BGP and OSPF use it by default: the same dump
	// as the row numbered 254 above, found by name. Local and default are BIRD's to hold nothing for.
	bo, err := r.s.mrtDump(ctx, m0, nil, "main")
	if err != nil {
		t.Fatalf("the built-in main table: %v", err)
	}
	if bf := bo["files"].([]map[string]any); len(bf) != 1 || bf[0]["table"] != "master4" {
		t.Errorf("main by name: %v", bf)
	}
	for _, name := range []string{"local", "default"} {
		if _, err := r.s.mrtDump(ctx, m0, nil, name); err == nil || !strings.Contains(err.Error(), "holds nothing") {
			t.Errorf("built-in %s: %v", name, err)
		}
	}
	if _, err := r.s.mrtDump(ctx, m0, nil, "nonsense"); err == nil || !strings.Contains(err.Error(), "not a built-in") {
		t.Errorf("an unknown built-in name: %v", err)
	}
	if _, err := r.s.mrtDump(ctx, m0, &main, "main"); err == nil {
		t.Errorf("a table row and a table argument together were accepted")
	}
	// Through the action, with no row.
	if out, err := r.s.Action(ctx, routing.Table.Path, "mrt-dump", nil, "", map[string]any{"table": "main"}); err != nil || out["files"] == nil {
		t.Errorf("mrt-dump of main through Action: %v %v", out, err)
	}
	// Through the action: BIRD's mrt-dump reaches the subsystem, and the kernel's actions on the same
	// path are left to the subsystem that has them.
	if _, err := r.s.Action(ctx, routing.Table.Path, "show-routes", &main, "main", nil); !errors.Is(err, recon.ErrNoAction) {
		t.Errorf("show-routes on a table should be left to the routes subsystem: %v", err)
	}
	if out, err := r.s.Action(ctx, routing.Table.Path, "mrt-dump", &main, "main", nil); err != nil || out["files"] == nil {
		t.Errorf("mrt-dump through Action: %v %v", out, err)
	}
	r.p.pid = 0
	if _, err := r.s.Action(ctx, routing.Table.Path, "mrt-dump", &main, "main", nil); err == nil {
		t.Errorf("mrt-dump with BIRD stopped was accepted")
	}
}

// The next hop is written as the attribute a match-next-hop tests, for either family, and a chain that
// tests what a static route does not carry (its source, protocol or interface) is named. The control is a chain
// of plain matches, which is not.
func TestFilterTestSaysWhatItCannotSee(t *testing.T) {
	r6 := route(t, "2001:db8:100::/48", "via fe80::1 on vb", "bgp_path: 64500", "bgp_next_hop: 2001:db8::1 fe80::1")
	// The global address of a global and link-local pair is what a filter's bgp_next_hop reads (A-3839).
	if tr, _, _ := staticFor(r6, 6); !strings.Contains(tr.line, "bgp_next_hop = 2001:db8::1;") || strings.Contains(tr.line, "fe80") && strings.Contains(tr.line, "bgp_next_hop = fe80") {
		t.Errorf("the global address of a two-address next hop was not written: %q", tr.line)
	}
	// Three addresses are not a next hop this reader knows: none is written, and a link-local one first
	// is not taken for the next hop.
	for _, odd := range []string{"fe80::1 2001:db8::1", "2001:db8::1 fe80::1 2001:db8::2"} {
		r := route(t, "2001:db8:100::/48", "via fe80::1 on vb", "bgp_path: 64500", "bgp_next_hop: "+odd)
		if tr, _, _ := staticFor(r, 6); strings.Contains(tr.line, "bgp_next_hop") {
			t.Errorf("next hop %q was written: %q", odd, tr.line)
		}
	}
	r6 = route(t, "2001:db8:100::/48", "via fe80::1 on vb", "bgp_path: 64500", "bgp_next_hop: 2001:db8::1")
	if tr, _, _ := staticFor(r6, 6); !strings.Contains(tr.line, "bgp_next_hop = 2001:db8::1;") {
		t.Errorf("IPv6 next hop not written: %q", tr.line)
	}
	filters := "filter bgp_x_in4 {\n\tif fc_a_4(1, false) != 1 then reject;\n\taccept;\n}\n\n" +
		"function fc_a_4(int fw_localas; bool fw_out) -> int {\n\tif net.len > 24 then { return 2; }\n\tcase fc_b_4(fw_localas, fw_out) { 1: return 1; }\n\treturn 3;\n}\n\n" +
		"function fc_b_4(int fw_localas; bool fw_out) -> int {\n\tif source ~ [ RTS_BGP ] && ifname = \"wan0\" then { return 1; }\n\treturn 3;\n}\n\n" +
		"filter bgp_y_in4 {\n\tif fc_c_4(1, false) != 1 then reject;\n\taccept;\n}\n\n" +
		"function fc_c_4(int fw_localas; bool fw_out) -> int {\n\tif net.len > 24 then { return 2; }\n\treturn 1;\n}\n\n"
	if got := strings.Join(unseenMatches(filters, "bgp_x_in4"), ","); got != "match-protocol,match-interface" {
		t.Errorf("a chain reaching them through a jump: %q", got)
	}
	if got := unseenMatches(filters, "bgp_y_in4"); len(got) != 0 {
		t.Errorf("a plain chain was named: %v", got)
	}
}
