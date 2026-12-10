package netdev

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A lookup-only-in-table rule's terminal-state comes from an index of the terminal
// routes (the table and family), and a failed read of the kernel's routes is "unknown", not "wanted". Both
// families: the IPv4 terminal is in place and the IPv6 one is missing, and the two rows differ for it.
// Controls: a table with no wanted terminal says so, and a working read carries no "unknown".
func TestRuleTerminalStateIsIndexedAndAFailedReadIsUnknown(t *testing.T) {
	_, rt, ru := fakeSubsystems(t)
	_ = rt
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		for i, id := range []string{"01J00000000000000000000A01", "01J00000000000000000000A02", "01J00000000000000000000A03"} {
			r := schema.NewRow(id, "a00000"+string(rune('1'+i)))
			for k, v := range map[string]any{"action": "lookup-only-in-table", "table": "main"} {
				val, err := o["/routing/rule"].Field(k).Type.Normalize(v)
				if err != nil {
					t.Fatal(err)
				}
				r = r.With(k, val)
			}
			b.Put("/routing/rule", r)
		}
	})
	rows := e.Rows("/routing/rule")
	ru.k.lastRules.Store(&RulesDesired{Rules: []RuleSpec{
		{Owner: rows[0].ID, Family: 4, Table: 100, Pref: 100},
		{Owner: rows[1].ID, Family: 6, Table: 100, Pref: 101},
		{Owner: rows[2].ID, Family: 4, Table: 200, Pref: 102},
	}})
	ru.k.lastRoutes.Store(&RoutesDesired{Routes: []RouteSpec{{Table: 100, Metric: terminalMetric, Dst: netip.MustParsePrefix("0.0.0.0/0"), Type: "blackhole"}}})
	links := map[string]LinkInfo{}
	fakeKernel(t, links, nil, []KernelRoute{{Key: "t", Table: 100, Metric: terminalMetric, Dst: netip.MustParsePrefix("0.0.0.0/0")}}, nil)
	got := ru.StatusRows(t.Context(), "/routing/rule", rows)
	want := []string{"in place", "missing", "no terminal in what's wanted"}
	for i, w := range want {
		if got[i].Err != nil || got[i].Status["terminal-state"] != w {
			t.Errorf("row %d: %v, %v; want %q", i, got[i].Status["terminal-state"], got[i].Err, w)
		}
	}
	fakeKernel(t, links, nil, nil, nil)
	statusKernelRoutesFail(t, errors.New("netlink busy"))
	got = ru.StatusRows(t.Context(), "/routing/rule", rows)
	for i := 0; i < 2; i++ {
		if s, _ := got[i].Status["terminal-state"].(string); !strings.HasPrefix(s, "unknown") {
			t.Errorf("row %d with a failed route read: %q, want unknown", i, s)
		}
	}
	if got[2].Status["terminal-state"] != "no terminal in what's wanted" {
		t.Errorf("a table with no wanted terminal: %v", got[2].Status["terminal-state"])
	}
}

func statusKernelRoutesFail(t *testing.T, err error) {
	t.Helper()
	old := statusKernel.routes
	t.Cleanup(func() { statusKernel.routes = old })
	statusKernel.routes = func(map[string]LinkInfo, bool) ([]KernelRoute, error) { return nil, err }
}
