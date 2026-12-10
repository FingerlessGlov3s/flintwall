package netdev

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// fakeKernel puts a kernel of its own under the three listing hooks, for one test.
func fakeKernel(t *testing.T, links map[string]LinkInfo, rules []RuleInfo, routes []KernelRoute, failure error) {
	t.Helper()
	old := statusKernel
	t.Cleanup(func() { statusKernel = old })
	statusKernel.links = func() (map[string]LinkInfo, error) {
		if failure != nil {
			return nil, failure
		}
		return links, nil
	}
	statusKernel.rules = func() ([]RuleInfo, error) {
		if failure != nil {
			return nil, failure
		}
		return append([]RuleInfo(nil), rules...), nil
	}
	statusKernel.routes = func(map[string]LinkInfo, bool) ([]KernelRoute, error) {
		if failure != nil {
			return nil, failure
		}
		return routes, nil
	}
}

func fakeSubsystems(t *testing.T) (*Links, *Routes, *Rules) {
	t.Helper()
	set, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	var l *Links
	var r *Routes
	var u *Rules
	for _, s := range set.Subsystems {
		switch v := s.(type) {
		case *Links:
			l = v
		case *Routes:
			r = v
		case *Rules:
			u = v
		}
	}
	return l, r, u
}

// The listing hooks of links, routes and rules run without a lab: each row of a listing has the
// status the row asked alone has, in the listing's order, and a read that fails gives every row its own
// error. The expected statuses are of the row asked alone, which does not go through the listing hook.
// The fake kernel has IPv4 and IPv6 in each (an address family on the loopback rows' links, a route and
// a rule of each family). Control: the listing with a read that works carries no error at all.
func TestStatusListingHooksAnswerAsEachRowAskedAlone(t *testing.T) {
	links := map[string]LinkInfo{
		"fw0": {Index: 5, Name: "fw0", Kind: "dummy", MTU: 1500, Up: true, Running: true},
		"fw1": {Index: 6, Name: "fw1", Kind: "dummy", MTU: 1400, Up: true, Running: true},
	}
	rules := []RuleInfo{
		{RuleSpec: RuleSpec{Family: 4, Pref: 100, Table: 100, Src: netip.MustParsePrefix("192.0.2.0/24")}},
		{RuleSpec: RuleSpec{Family: 6, Pref: 101, Table: 100, Src: netip.MustParsePrefix("2001:db8:1::/48")}},
	}
	routes := []KernelRoute{
		{Key: "a", Table: 254, Dst: netip.MustParsePrefix("192.0.2.0/24"), Metric: 10, Hops: []KernelHop{{Dev: "fw0", Weight: 1}}},
		{Key: "b", Table: 254, Dst: netip.MustParsePrefix("2001:db8:1::/48"), Metric: 10, Hops: []KernelHop{{Dev: "fw1", Weight: 1}}},
	}
	lk, rt, ru := fakeSubsystems(t)
	rowsOf := func(path string, fields func(i int) map[string]any, n int) []schema.EffRow {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			for i := 0; i < n; i++ {
				id := fmt.Sprintf("01J%023d", i)
				r := row(t, o[path], id, fields(i))
				if o[path].Kind == schema.Ordered {
					r = schema.NewRow(id, fmt.Sprintf("a%06d", i))
					for k, v := range fields(i) {
						val, err := o[path].Field(k).Type.Normalize(v)
						if err != nil {
							t.Fatal(err)
						}
						r = r.With(k, val)
					}
				}
				b.Put(path, r)
			}
		})
		return e.Rows(path)
	}
	cases := []struct {
		name string
		path string
		rows []schema.EffRow
		list func(rows []schema.EffRow) []recon.RowStatus
		one  func(r schema.EffRow) (map[string]any, error)
	}{
		{"loopback", "/interface/loopback", rowsOf("/interface/loopback", func(i int) map[string]any { return map[string]any{"name": fmt.Sprintf("fw%d", i)} }, 2),
			func(rows []schema.EffRow) []recon.RowStatus {
				return lk.StatusRows(t.Context(), "/interface/loopback", rows)
			},
			func(r schema.EffRow) (map[string]any, error) { return lk.Status(t.Context(), r) }},
		{"route v4", "/ip/route", rowsOf("/ip/route", func(i int) map[string]any {
			return map[string]any{"dst-address": []string{"192.0.2.0/24", "198.51.100.0/24"}[i], "gateway": []any{[]string{"192.0.2.1", "198.51.100.1"}[i] + "%" + fmt.Sprintf("fw%d", i)}}
		}, 2),
			func(rows []schema.EffRow) []recon.RowStatus { return rt.StatusRows(t.Context(), "/ip/route", rows) },
			func(r schema.EffRow) (map[string]any, error) { return rt.Status(t.Context(), r) }},
		{"route v6", "/ipv6/route", rowsOf("/ipv6/route", func(i int) map[string]any {
			return map[string]any{"dst-address": []string{"2001:db8:1::/48", "2001:db8:2::/48"}[i], "gateway": []any{[]string{"2001:db8:1::1", "2001:db8:2::1"}[i] + "%" + fmt.Sprintf("fw%d", i)}}
		}, 2),
			func(rows []schema.EffRow) []recon.RowStatus { return rt.StatusRows(t.Context(), "/ipv6/route", rows) },
			func(r schema.EffRow) (map[string]any, error) { return rt.Status(t.Context(), r) }},
		{"rule", "/routing/rule", rowsOf("/routing/rule", func(i int) map[string]any {
			return map[string]any{"action": "lookup", "table": "main", "src-address": []string{"192.0.2.0/24", "2001:db8:1::/48"}[i]}
		}, 2),
			func(rows []schema.EffRow) []recon.RowStatus { return ru.StatusRows(t.Context(), "/routing/rule", rows) },
			func(r schema.EffRow) (map[string]any, error) { return ru.Status(t.Context(), r) }},
	}
	for _, c := range cases {
		if len(c.rows) != 2 {
			t.Fatalf("%s: %d rows", c.name, len(c.rows))
		}
		fakeKernel(t, links, rules, routes, nil)
		got := c.list(c.rows)
		if len(got) != len(c.rows) {
			t.Fatalf("%s: %d answers for %d rows", c.name, len(got), len(c.rows))
		}
		for i, r := range c.rows {
			want, err := c.one(r)
			if err != nil || got[i].Err != nil {
				t.Fatalf("%s row %d: alone %v, listing %v", c.name, i, err, got[i].Err)
			}
			if !reflect.DeepEqual(want, got[i].Status) {
				t.Errorf("%s row %d: listing %v, alone %v", c.name, i, got[i].Status, want)
			}
		}
		// The deny: a read that fails is every row's own error, none a status. The control is above.
		boom := errors.New("the kernel read failed")
		fakeKernel(t, links, rules, routes, boom)
		for i, a := range c.list(c.rows) {
			if a.Err == nil || a.Status != nil {
				t.Errorf("%s row %d: a failed read gave status %v, err %v", c.name, i, a.Status, a.Err)
			}
		}
	}
}

// A listing of many rule rows does not carry the kernel's whole rule list in each row. 1,000
// rows over 2,000 kernel rules was 1,000 copies of 2,000 strings; now none. A row asked alone, and a
// small listing, have the list: the controls. The encoded size is logged as the measurement.
func TestARuleListingDoesNotRepeatTheWholeRuleListInEachRow(t *testing.T) {
	_, _, ru := fakeSubsystems(t)
	var rules []RuleInfo
	for i := 0; i < 1000; i++ {
		rules = append(rules, RuleInfo{RuleSpec: RuleSpec{Family: 4, Pref: 20000 + i, Table: 100, HasMark: true, Mark: uint32(i + 1)}},
			RuleInfo{RuleSpec: RuleSpec{Family: 6, Pref: 20000 + i, Table: 100, Src: netip.MustParsePrefix(fmt.Sprintf("2001:db8:300:%x::/64", i))}})
	}
	fakeKernel(t, nil, rules, nil, nil)
	build := func(n int) []schema.EffRow {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			for i := 0; i < n; i++ {
				id := fmt.Sprintf("01J%023d", i)
				r := schema.NewRow(id, fmt.Sprintf("a%06d", i))
				for k, v := range map[string]any{"action": "lookup", "table": "main", "src-address": fmt.Sprintf("2001:db8:300:%x::/64", i)} {
					val, err := o["/routing/rule"].Field(k).Type.Normalize(v)
					if err != nil {
						t.Fatal(err)
					}
					r = r.With(k, val)
				}
				b.Put("/routing/rule", r)
			}
		})
		return e.Rows("/routing/rule")
	}
	size := func(n int) (int, int) {
		out := ru.StatusRows(t.Context(), "/routing/rule", build(n))
		b, _ := json.Marshal(out)
		return len(b), len(out[0].Status["kernel-rule-list"].([]string))
	}
	big, listed := size(1000)
	t.Logf("1000 rows, 2000 kernel rules: response %d bytes, %d rules in a row", big, listed)
	if big > 2<<20 || listed != 0 {
		t.Errorf("1000 rows: %d bytes, %d rules in each row", big, listed)
	}
	if _, n := size(ruleListRows); n != 2000 {
		t.Errorf("a listing of %d rows has %d rules in a row, want all 2000", ruleListRows, n)
	}
	if _, n := size(ruleListRows + 1); n != 0 {
		t.Errorf("a listing of %d rows has %d rules in a row, want none", ruleListRows+1, n)
	}
	alone, err := ru.Status(t.Context(), build(50)[0])
	if err != nil || len(alone["kernel-rule-list"].([]string)) != 2000 {
		t.Errorf("a row asked alone: %v, %d rules", err, len(alone["kernel-rule-list"].([]string)))
	}
}
