package bird

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/bird/ctl"
	"flintwall.org/flintwall/internal/schema/routing"
)

// reload3_4_0 is the reply BIRD 3.4.0 gives to `reload filters all` on a box with a BGP peer for each family and an
// RPKI cache, as the lab's BIRD printed it (testdata/reload-filters-3.4.0.txt): the direct protocol and the cache
// answer "reload failed" on every reload, as they have no import table and no reload hook. The names are placeholders.
func reload3_4_0(t *testing.T, names map[string]string) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/reload-filters-3.4.0.txt")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(raw), "\r\n", "\n")
	for k, v := range names {
		s = strings.ReplaceAll(s, "{"+k+"}", v)
	}
	return strings.TrimRight(s, "\n")
}

// The reply of 3.4.0 names the direct protocol and every RPKI cache as "reload failed" on every reload. A
// filter-only apply restarts only the BGP peers of the model that name themselves, never those two (a restart would
// withdraw the connected routes and empty the ROA tables). Controls: both peers (IPv4 and IPv6) are restarted when
// their lines say so, and a name that is no protocol of the model at all is left alone.
func TestR8FilterApplyRestartsOnlyBGPPeers(t *testing.T) {
	r := newRig(t)
	rows := append(dualStack(), row{routing.RPKIPath, m("name", "cache", "remote", "192.0.2.50")})
	r.commit(t, effective(t, rows...))
	var peers []string
	cache := ""
	for n, o := range r.s.applied().Names {
		switch o.Path {
		case routing.BGPPeerPath:
			peers = append(peers, n)
		case routing.RPKIPath:
			cache = n
		}
	}
	slices.Sort(peers)
	if len(peers) != 2 || cache == "" {
		t.Fatalf("the model has peers %v and cache %q", peers, cache)
	}
	// The two peers keep no import table and the neighbours offer no route refresh (the case): their lines
	// say "reload failed" as the direct protocol's and the caches' do.
	reply := reload3_4_0(t, map[string]string{"peer4": peers[0], "peer6": peers[1], "cache": cache, "cache2": cache + "b"})
	for _, p := range peers {
		reply = strings.Replace(reply, "0015-"+p+": reloading", "8006-"+p+": reload failed", 1)
	}
	r.c.answers["reload filters"] = reply
	changed := slices.Clone(rows)
	changed[1].fields["set-local-pref"] = 200
	r.c.cmds = nil
	if _, err := r.pass(t, effective(t, changed...)); err != nil {
		t.Fatal(err)
	}
	var restarted []string
	for _, c := range r.c.cmds {
		if strings.HasPrefix(c, "restart ") {
			restarted = append(restarted, c)
		}
	}
	want := []string{fmt.Sprintf("restart %q", peers[0]), fmt.Sprintf("restart %q", peers[1])}
	if !slices.Equal(restarted, want) {
		t.Errorf("restarted %q, want only the two peers %q (not direct_main or %s)", restarted, want, cache)
	}
	if !slices.Contains(r.c.cmds, "reload filters all") {
		t.Errorf("no reload was sent: %q", r.c.cmds)
	}
	// Control: the reply as the lab's BIRD gives it with import tables kept (the peers reloaded) restarts nothing, though
	// the direct protocol and the cache still say "reload failed".
	r.c.answers["reload filters"] = reload3_4_0(t, map[string]string{"peer4": peers[0], "peer6": peers[1], "cache": cache, "cache2": cache + "b"})
	changed[1].fields["set-local-pref"] = 300
	r.c.cmds = nil
	if _, err := r.pass(t, effective(t, changed...)); err != nil {
		t.Fatal(err)
	}
	for _, c := range r.c.cmds {
		if strings.HasPrefix(c, "restart ") {
			t.Errorf("a reply with the peers reloaded restarted %s", c)
		}
	}
	if !slices.Contains(r.c.cmds, "reload filters all") {
		t.Errorf("the control sent no reload: %q", r.c.cmds)
	}
}

// The parse: reloadFailed names every protocol of the reply, the model's peers or not, so the filtering is
// the apply's and the reply file is read whole (the control for the test above: the names are in it).
func TestR8ReloadReplyNamesTheDirectProtocolAndTheCache(t *testing.T) {
	text := reload3_4_0(t, map[string]string{"peer4": "bgp_a", "peer6": "bgp_b", "cache": "rpki_c"})
	var rep ctl.Reply
	for _, l := range strings.Split(text, "\n") {
		var code int
		fmt.Sscanf(l[:4], "%d", &code)
		rep = append(rep, ctl.Line{Code: code, Text: l[5:]})
	}
	got := reloadFailed(rep)
	for _, n := range []string{"direct_main", "rpki_c"} {
		if !slices.Contains(got, n) {
			t.Errorf("the reply's reload failed lines are %q, without %s", got, n)
		}
	}
}

// A session's refresh-in and resend-out are BIRD 3.4.0's `reload bgp in` and `reload bgp out` (the commands
// before were syntax errors there), each for the one peer, both families' peers alike. An RPKI cache has no reload action.
func TestR8SessionRefreshActions(t *testing.T) {
	r := newRig(t)
	r.commit(t, effective(t, dualStack()...))
	r.p.pid = 4242
	for _, c := range []struct{ sel, proto string }{{"isp", "bgp_" + strings.ToLower(rid(2))}, {"isp6", ""}} {
		if c.proto == "" {
			for n, o := range r.s.applied().Names {
				if o.Path == routing.BGPPeerPath && o.Name == c.sel {
					c.proto = n
				}
			}
		}
		for _, a := range []struct{ name, want string }{{"refresh-in", `reload bgp in %q`}, {"resend-out", `reload bgp out %q`}} {
			r.c.cmds = nil
			out, err := r.s.Action(context.Background(), routing.BGPSessionPath, a.name, nil, c.sel, nil)
			want := fmt.Sprintf(a.want, c.proto)
			if err != nil || out["command"] != want || !slices.Equal(r.c.cmds, []string{want}) {
				t.Errorf("%s %s: %v, command %v, sent %q, want %s", a.name, c.sel, err, out["command"], r.c.cmds, want)
			}
		}
	}
	for _, a := range routing.RPKI.Actions {
		t.Errorf("an RPKI cache has the action %q, which BIRD 3.4.0 has no command for", a.Name)
	}
	if _, err := r.s.Action(context.Background(), routing.RPKIPath, "reload", nil, "x", nil); err == nil {
		t.Errorf("a reload of a cache was accepted")
	}
}

// A commit that gives another interface of an OSPF instance bfd restarts the daemon on the tested version,
// alone and in one commit with another interface losing it; the control is the commit that only takes it away, which is
// a configure there. An instance of OSPFv2 and one of OSPFv3 alike.
func TestR8BFDOnForASecondInterfaceRestartsTheDaemon(t *testing.T) {
	for _, ver := range []string{"2", "3"} {
		rows := func(a, b bool) []row {
			return []row{
				{routing.OSPFInstancePath, m("name", "v"+ver, "version", ver)},
				{routing.OSPFAreaPath, m("name", "b0", "instance", rid(0), "area-id", "0")},
				{routing.OSPFInterfacePath, m("area", rid(1), "interfaces", []any{"lan0"}, "use-bfd", a)},
				{routing.OSPFInterfacePath, m("area", rid(1), "interfaces", []any{"lan1"}, "use-bfd", b)},
			}
		}
		for _, c := range []struct {
			name         string
			from, to     [2]bool
			want         string
			daemonStarts bool
		}{
			{"a second one gains bfd", [2]bool{true, false}, [2]bool{true, true}, "restart", true},
			{"one loses, another gains", [2]bool{true, false}, [2]bool{false, true}, "restart", true},
			{"control: one of two loses bfd", [2]bool{true, true}, [2]bool{true, false}, "configure", false},
			{"control: both lose bfd", [2]bool{true, true}, [2]bool{false, false}, "configure", false},
		} {
			r := newRig(t)
			r.c.answers["show status"] = "0001 BIRD 3.4.0\n0013 Daemon is up and running"
			r.commit(t, effective(t, rows(c.from[0], c.from[1])...))
			stops := r.p.stops
			ops := r.commit(t, effective(t, rows(c.to[0], c.to[1])...))
			if kinds(ops) != c.want || (r.p.stops == stops+1) != c.daemonStarts {
				t.Errorf("OSPFv%s, %s: %s, daemon stopped %d times, want %s", ver, c.name, kinds(ops), r.p.stops-stops, c.want)
			}
		}
	}
}

// bigROAs streams n ROAs a line each, as a full cache's table is, and is no Do: a reply of this size is more than Do holds.
type bigROAs struct {
	*fakeCtl
	n int
}

func (c bigROAs) Stream(ctx context.Context, cmd string, fn func(ctl.Line) error) error {
	c.fakeCtl.cmds = append(c.fakeCtl.cmds, cmd)
	if !strings.HasPrefix(cmd, "show route table fw_roa") {
		return nil
	}
	fam := strings.TrimPrefix(cmd, "show route table fw_roa")
	if err := fn(ctl.Line{Code: 1007, Text: "Table fw_roa" + fam + ":"}); err != nil {
		return err
	}
	for i := 0; i < c.n; i++ {
		var pfx string
		if fam == "4" {
			pfx = fmt.Sprintf("%d.%d.%d.0/24", 11+i>>16&0x7f, i>>8&255, i&255)
		} else {
			pfx = fmt.Sprintf("2001:db8:%x:%x::/64", i>>16, i&0xffff)
		}
		if err := fn(ctl.Line{Code: 1007, Text: fmt.Sprintf("%s-%d AS64496 [rpki_x 2026-11-28 10:00:00+0000] * (100)", pfx, 24)}); err != nil {
			return err
		}
	}
	return nil
}

func (c bigROAs) Do(ctx context.Context, cmd string) (ctl.Reply, error) {
	if strings.HasPrefix(cmd, "show route table fw_roa") {
		return nil, ctl.ErrTooLong
	}
	return c.fakeCtl.Do(ctx, cmd)
}

// The ROAs the filter test copies are read as they arrive, so a table larger than a reply Do holds (here Do
// is given no way to answer it) is all there in the test daemon's file, both families.
func TestR8CopyROAsReadsAReplyLargerThanDoHolds(t *testing.T) {
	r := newRig(t)
	const n = 5000
	r.s.o.Ctl = bigROAs{fakeCtl: &fakeCtl{answers: map[string]string{}}, n: n}
	for _, fam := range []int{4, 6} {
		path := t.TempDir() + "/roa.conf"
		got, err := r.s.copyROAs(context.Background(), fam, path)
		if err != nil || got != n {
			t.Fatalf("IPv%d: copied %d, %v", fam, got, err)
		}
		raw, _ := os.ReadFile(path)
		if lines := strings.Count(string(raw), "\n"); lines != n || !strings.Contains(string(raw), "max 24 as 64496;") {
			t.Errorf("IPv%d: the file has %d lines, want %d:\n%.200s", fam, lines, n, raw)
		}
	}
	// The control: a connection that can't stream and can't answer says so and copies nothing.
	r.s.o.Ctl = &fakeCtl{answers: map[string]string{}, errs: map[string]error{"show route table": ctl.ErrTooLong}}
	path := t.TempDir() + "/roa.conf"
	if got, err := r.s.copyROAs(context.Background(), 4, path); err == nil || got != 0 {
		t.Errorf("a reply that can't be read: %d, %v", got, err)
	}
}

