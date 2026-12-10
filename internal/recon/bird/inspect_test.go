package bird

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/bird/ctl"
	"flintwall.org/flintwall/internal/schema/routing"
)

// streamCtl answers a command from a canned list of route prefixes and counts the lines it was asked
// to hand over, so a read that should stop early can be told from one that read it all.
type streamCtl struct {
	fakeCtl
	routes map[string][]string // command prefix to the route prefixes
	errs   map[string]error
	handed int
}

func (c *streamCtl) Stream(_ context.Context, cmd string, fn func(ctl.Line) error) error {
	c.cmds = append(c.cmds, cmd)
	for p, err := range c.errs {
		if strings.HasPrefix(cmd, p) {
			return err
		}
	}
	for p, rs := range c.routes {
		if strings.HasPrefix(cmd, p) {
			for _, r := range rs {
				c.handed++
				if err := fn(ctl.Line{Code: 1007, Text: r + "    unicast [bgp_x 2026-11-19 10:00:00] * (100) [AS64500i]"}); err != nil {
					return err
				}
			}
			return nil
		}
	}
	return nil
}

func inspectRig(t *testing.T, c *streamCtl) *rig {
	r := newRig(t)
	c.fakeCtl.answers = map[string]string{}
	r.s.o.Ctl = c
	r.commit(t, effective(t, peerRows()...))
	r.p.pid = 1
	return r
}

func inspect(t *testing.T, r *rig, args map[string]any) (map[string]any, error) {
	t.Helper()
	return r.s.Action(context.Background(), routing.BGPSessionPath, "show-routes", nil, "isp", args)
}

func prefixesOf(out map[string]any) []string {
	var ps []string
	for _, r := range out["routes"].([]map[string]any) {
		ps = append(ps, r["prefix"].(string))
	}
	return ps
}

// Received and sent read the table of each family the peer carries; an IPv6 peer is not
// shown nothing. Controls: the IPv4 table still answers for an IPv4 peer.
func TestInspectorReadsBothFamiliesTables(t *testing.T) {
	c := &streamCtl{routes: map[string][]string{
		"show route import table": {"192.0.2.0/24"},
	}, errs: map[string]error{}}
	r := inspectRig(t, c)
	out, err := inspect(t, r, map[string]any{"view": "received"})
	if err != nil || fmt.Sprint(prefixesOf(out)) != "[192.0.2.0/24 192.0.2.0/24]" {
		// both families answer the canned list, which shows both were asked
		t.Fatalf("received: %v %v", out, err)
	}
	var v4, v6 bool
	for _, cmd := range c.cmds {
		v4 = v4 || strings.HasSuffix(cmd, ".ipv4 all")
		v6 = v6 || strings.HasSuffix(cmd, ".ipv6 all")
	}
	if !v4 || !v6 {
		t.Errorf("tables asked for: %v", c.cmds)
	}
	// family=ipv6 asks only for the IPv6 table and lists only IPv6 routes.
	c.cmds = nil
	c.routes = map[string][]string{"show route export table": {"2001:db8::/32", "192.0.2.0/24"}}
	out, err = inspect(t, r, map[string]any{"view": "sent", "family": "ipv6"})
	if err != nil || fmt.Sprint(prefixesOf(out)) != "[2001:db8::/32]" || len(c.cmds) != 1 || !strings.HasSuffix(c.cmds[0], ".ipv6 all") {
		t.Errorf("sent ipv6: %v %v %v", out, err, c.cmds)
	}
	// An IPv6-only peer: the IPv4 table's error is ignored when the IPv6 table answers; both failing is an error.
	c.errs["show route import table"] = &ctl.Err{Code: 8001, Text: "no such table"}
	c.routes = map[string][]string{}
	if _, err := inspect(t, r, map[string]any{"view": "received"}); err == nil {
		t.Error("both tables failing gave no error")
	}
	delete(c.errs, "show route import table")
	c.errs["show route import table "+r.s.protoNameForTest("isp")+".ipv4"] = &ctl.Err{Code: 8001, Text: "no such table"}
	c.routes = map[string][]string{"show route import table": {"2001:db8:1::/48"}}
	out, err = inspect(t, r, map[string]any{"view": "received"})
	if err != nil || fmt.Sprint(prefixesOf(out)) != "[2001:db8:1::/48]" {
		t.Errorf("an IPv6 peer's received routes: %v %v", out, err)
	}
}

// Only BIRD's own answer to a command (no such table, for the family a peer does not carry) is dropped
// when the other family answered. A read that ended some other way (a closed socket, a timeout) half way leaves a
// short list that says so, and a list whose first read failed that way is an error. Controls: BIRD's own answer
// beside an answering family leaves a whole list, with no mark.
func TestInspectorMarksAListCutByAFailedRead(t *testing.T) {
	c := &streamCtl{routes: map[string][]string{}, errs: map[string]error{}}
	r := inspectRig(t, c)
	name := r.s.protoNameForTest("isp")
	// Control: BIRD says the IPv4 table is not there and the IPv6 table answers: whole, unmarked.
	c.errs["show route import table "+name+".ipv4"] = &ctl.Err{Code: 8001, Text: "no such table"}
	c.routes["show route import table "+name+".ipv6"] = []string{"2001:db8:1::/48", "2001:db8:2::/48"}
	out, err := inspect(t, r, map[string]any{"view": "received"})
	if err != nil || out["incomplete"] != nil || len(prefixesOf(out)) != 2 {
		t.Fatalf("control: %v %v", out, err)
	}
	// The IPv4 table answers and the IPv6 read is cut by a closed socket: the IPv4 routes, marked incomplete.
	delete(c.errs, "show route import table "+name+".ipv4")
	c.routes["show route import table "+name+".ipv4"] = []string{"192.0.2.0/24"}
	c.errs["show route import table "+name+".ipv6"] = io.ErrUnexpectedEOF
	delete(c.routes, "show route import table "+name+".ipv6")
	out, err = inspect(t, r, map[string]any{"view": "received"})
	if err != nil || out["incomplete"] != true || fmt.Sprint(prefixesOf(out)) != "[192.0.2.0/24]" || !strings.Contains(fmt.Sprint(out["error"]), "unexpected EOF") {
		t.Errorf("a read cut half way: %v %v", out, err)
	}
	// The first read cut, nothing answered: an error, not an empty list that reads as whole.
	c.errs["show route import table "+name+".ipv4"] = io.ErrUnexpectedEOF
	delete(c.routes, "show route import table "+name+".ipv4")
	if out, err := inspect(t, r, map[string]any{"view": "received"}); err == nil {
		t.Errorf("a cut first read gave a list: %v", out)
	}
}

func (s *Subsystem) protoNameForTest(peer string) string {
	for n, o := range s.applied().Names {
		if o.Path == routing.BGPPeerPath && o.Name == peer {
			return n
		}
	}
	return ""
}

// limit and after page a long list, and the read stops at the limit instead of taking the whole reply.
func TestInspectorPagesAndStopsAtLimit(t *testing.T) {
	var all []string
	for i := 0; i < 500; i++ {
		all = append(all, fmt.Sprintf("198.51.100.%d/32", i%250+1), fmt.Sprintf("2001:db8:%x::/48", i))
	}
	// distinct prefixes only
	seen := map[string]bool{}
	var uniq []string
	for _, p := range all {
		if !seen[p] {
			seen[p] = true
			uniq = append(uniq, p)
		}
	}
	c := &streamCtl{routes: map[string][]string{"show route protocol": uniq}, errs: map[string]error{}}
	r := inspectRig(t, c)
	c.handed = 0
	out, err := inspect(t, r, map[string]any{"limit": 10})
	if err != nil || len(prefixesOf(out)) != 10 || out["truncated"] != true {
		t.Fatalf("limit: %v %v", out, err)
	}
	if c.handed > 12 {
		t.Errorf("the read went on after the limit: %d lines handed over for 10 routes", c.handed)
	}
	next := out["next-after"].(string)
	out2, err := inspect(t, r, map[string]any{"limit": 10, "after": next})
	if err != nil || len(prefixesOf(out2)) != 10 || prefixesOf(out2)[0] != uniq[10] {
		t.Errorf("after %s: %v %v (want to start at %s)", next, prefixesOf(out2), err, uniq[10])
	}
	// family filter applies to the routes of a both-family view.
	out3, err := inspect(t, r, map[string]any{"family": "ipv6", "limit": 5})
	for _, p := range prefixesOf(out3) {
		if !strings.Contains(p, ":") {
			t.Errorf("an IPv4 route %s in an ipv6 listing", p)
		}
	}
	if err != nil || len(prefixesOf(out3)) != 5 {
		t.Errorf("ipv6 listing: %v %v", prefixesOf(out3), err)
	}
	// A prefix that was never seen is an error, not an empty page that reads as the end.
	if _, err := inspect(t, r, map[string]any{"after": "203.0.113.0/24"}); err == nil {
		t.Error("an after that never appears gave no error")
	}
}

// A lookup with a blank address used to index an empty slice and panic. Controls: an IPv4 and an IPv6
// address, and a prefix, are sent.
func TestLookupBlankAddressIsRefused(t *testing.T) {
	c := &streamCtl{routes: map[string][]string{}, errs: map[string]error{}}
	r := inspectRig(t, c)
	for _, a := range []string{"", "   ", "x; configure", "192.0.2.1 extra"} {
		_, err := r.s.Action(context.Background(), routing.BGPSessionPath, "lookup", nil, "isp", map[string]any{"address": a})
		if err == nil {
			t.Errorf("address %q was accepted", a)
		}
	}
	for _, a := range []string{"192.0.2.1", "2001:db8::1", "198.51.100.0/24", "2001:db8::/32"} {
		c.cmds = nil
		if _, err := r.s.Action(context.Background(), routing.BGPSessionPath, "lookup", nil, "isp", map[string]any{"address": a}); err != nil {
			t.Errorf("address %q refused: %v", a, err)
		}
		if len(c.cmds) != 1 || c.cmds[0] != "show route for "+a+" all" {
			t.Errorf("commands for %s: %v", a, c.cmds)
		}
	}
}
