package commit_test

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/testbox"
)

// W-ADDR-1 at commit: a literal this commit adds that is a held address (a DHCP lease, a PPP session's
// address) or inside a delegated prefix needs acknowledging, on both families. A literal beside it that is
// neither is not warned about (the control), and one the running config already had is not said again.
func TestACommitWarnsOfALiteralThatGoesStale(t *testing.T) {
	ctx := context.Background()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	val := func(p, f string, v any) schema.Value {
		x, err := reg.Object(p).Field(f).Type.Normalize(v)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g,
		HeldAddresses: func() map[netip.Addr]string { return map[netip.Addr]string{netip.MustParseAddr("198.51.100.9"): "ppp0"} },
		Dynamic: func(c *schema.Config, _ map[schema.PoolName]map[string]uint32, _ bool) schema.Layer {
			l := schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{}, Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}
			lease := schema.RowKey{Path: "/ip/address", ID: "dhcp4-1"}
			l.Rows[lease] = schema.NewRow("dhcp4-1", "").With("address", val("/ip/address", "address", "203.0.113.50/24")).With("interface", val("/ip/address", "interface", "wan0"))
			l.RowOwners[lease] = "dhcp-client:wan0"
			for _, r := range c.Rows("/ipv6/address") {
				if r.Get("from-pool").Str() == "isp" {
					l.Fields[schema.RowKey{Path: "/ipv6/address", ID: r.ID}] = map[string]schema.LayerValue{"address": {Value: val("/ipv6/address", "address", "2001:db8:5:1::1/64"), Owner: "ipv6-pool:isp"}}
				}
			}
			return l
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, err := e.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	a := testbox.Admin("alice")
	put := func(rows ...[2]any) *commit.Report {
		t.Helper()
		c, err := e.NewCandidate(a)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if _, _, err := e.Add(a, c.ID, r[0].(string), r[1].(map[string]any), commit.Placement{}); err != nil {
				t.Fatalf("%v: %v", r, err)
			}
		}
		rep, err := e.Commit(ctx, commit.Request{Actor: a, Candidate: c.ID, Message: "test", DryRun: true})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	stale := func(rep *commit.Report) []string {
		var out []string
		for _, p := range rep.Problems {
			if p.Code == "W-ADDR-1" {
				out = append(out, p.Shown)
			}
		}
		slices.Sort(out)
		return out
	}
	entry := func(addr string) [2]any {
		return [2]any{"/firewall/alias-list/entry", map[string]any{"alias": "a", "address": addr}}
	}
	base := [2]any{"/firewall/alias-list", map[string]any{"name": "a", "type": "host"}}
	pool := [2]any{"/ipv6/pool", map[string]any{"name": "isp"}}
	piece := [2]any{"/ipv6/address", map[string]any{"address": "::1/64", "interface": "lan0", "from-pool": "isp"}}
	rep := put(base, pool, piece, entry("203.0.113.50"), entry("203.0.113.51"), entry("198.51.100.9"), entry("2001:db8:5:1::77"), entry("2001:db8:6::77"))
	if got := stale(rep); !slices.Equal(got, []string{"198.51.100.9", "2001:db8:5:1::77", "203.0.113.50"}) {
		t.Fatalf("the literals warned about: %v (status %s)", got, rep.Status)
	}
	if rep.Status != commit.StatusNeedsAck {
		t.Errorf("status %s: an unacknowledged W-ADDR-1 must hold the commit", rep.Status)
	}
	if got := stale(put(base, pool, piece, entry("203.0.113.51"), entry("2001:db8:6::77"))); len(got) != 0 {
		t.Errorf("literals that go nowhere: %v", got)
	}
	// Applied with the warning acknowledged, the literal is the running config's: the next commit that
	// leaves it alone does not warn of it again, and one that adds another does warn of that one.
	c, err := e.NewCandidate(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range [][2]any{base, entry("203.0.113.50")} {
		if _, _, err := e.Add(a, c.ID, r[0].(string), r[1].(map[string]any), commit.Placement{}); err != nil {
			t.Fatal(err)
		}
	}
	if rep, err := e.Commit(ctx, commit.Request{Actor: a, Candidate: c.ID, Message: "first", Acknowledge: []string{"W-ADDR-1"}}); err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("the first commit: %v %+v", err, rep)
	}
	c2, _ := e.NewCandidate(a)
	if _, _, err := e.Add(a, c2.ID, "/firewall/alias-list/entry", map[string]any{"alias": "a", "address": "203.0.113.52"}, commit.Placement{}); err != nil {
		t.Fatal(err)
	}
	if rep, err := e.Commit(ctx, commit.Request{Actor: a, Candidate: c2.ID, Message: "second", DryRun: true}); err != nil || len(stale(rep)) != 0 {
		t.Errorf("the second commit warned of the running config's literal: %v %v", err, stale(rep))
	}
	c3, _ := e.NewCandidate(a)
	if _, _, err := e.Add(a, c3.ID, "/firewall/alias-list/entry", map[string]any{"alias": "a", "address": "198.51.100.9"}, commit.Placement{}); err != nil {
		t.Fatal(err)
	}
	if rep, err := e.Commit(ctx, commit.Request{Actor: a, Candidate: c3.ID, Message: "third", DryRun: true}); err != nil || !slices.Equal(stale(rep), []string{"198.51.100.9"}) {
		t.Errorf("a new stale literal: %v %v", err, stale(rep))
	}
}
