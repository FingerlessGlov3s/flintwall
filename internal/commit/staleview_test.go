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

// /system/addresses/stale-literals lists the literals W-ADDR-1 is about in the running config, whole: a
// held address and an address inside a delegated prefix, in both families. The literals beside them that
// are neither (the controls) are not listed, and an object the reader may not read is left out of it.
func TestTheStaleLiteralsViewListsWhatTheWarningSays(t *testing.T) {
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
		HeldAddresses: func() map[netip.Addr]string {
			return map[netip.Addr]string{netip.MustParseAddr("198.51.100.9"): "ppp0"}
		},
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
	list := func(who commit.Actor) []string {
		t.Helper()
		rows, err := e.ViewRows(ctx, who, "/system/addresses/stale-literals", nil)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rows {
			if r["advice"] == "" || r["id"] == "" || r["object"] != "/firewall/alias-list/entry" || r["field"] != "address" {
				t.Errorf("a row without its parts: %v", r)
			}
			out = append(out, r["value"].(string))
		}
		slices.Sort(out)
		return out
	}
	if got := list(a); len(got) != 0 {
		t.Fatalf("an empty config lists %v", got)
	}
	c, err := e.NewCandidate(a)
	if err != nil {
		t.Fatal(err)
	}
	add := func(p string, f map[string]any) {
		t.Helper()
		if _, _, err := e.Add(a, c.ID, p, f, commit.Placement{}); err != nil {
			t.Fatal(err)
		}
	}
	add("/firewall/alias-list", map[string]any{"name": "a", "type": "host"})
	add("/ipv6/pool", map[string]any{"name": "isp"})
	add("/ipv6/address", map[string]any{"address": "::1/64", "interface": "lan0", "from-pool": "isp"})
	for _, ad := range []string{"203.0.113.50", "203.0.113.51", "198.51.100.9", "2001:db8:5:1::77", "2001:db8:6::77"} {
		add("/firewall/alias-list/entry", map[string]any{"alias": "a", "address": ad})
	}
	dry, err := e.Commit(ctx, commit.Request{Actor: a, Candidate: c.ID, Message: "literals", DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	var ack []string
	for _, p := range dry.Problems {
		if p.Severity == schema.SevWarning && !slices.Contains(ack, p.Code) {
			ack = append(ack, p.Code)
		}
	}
	if rep, err := e.Commit(ctx, commit.Request{Actor: a, Candidate: c.ID, Message: "literals", Acknowledge: ack}); err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("commit: %v %+v", err, rep)
	}
	if got := list(a); !slices.Equal(got, []string{"198.51.100.9", "2001:db8:5:1::77", "203.0.113.50"}) {
		t.Errorf("the view lists %v", got)
	}
	// The same literals, once the commit has been made, are not warned of again: the view is the way to find them.
	lim := a
	lim.Allow = func(path, verb string) bool { return path != "/firewall/alias-list/entry" }
	if got := list(lim); len(got) != 0 {
		t.Errorf("a reader who may not read the entries is shown %v", got)
	}
}
