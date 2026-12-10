package api_test

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/testbox"
)

// pagedViews answers every view it is given with rows that change on every read, in an order that changes on
// every read: a counter that falls, a rotation of the producer's order, and the fields the registry says name a
// row left fixed. The keys are decimal numbers of mixed lengths (8 .. 12 must not come as 10, 11, 12, 8, 9).
type pagedViews struct {
	paths []string
	objs  map[string]*schema.Object
	n     int
	mu    sync.Mutex
	reads int
	// keyMoves makes the control: the key itself changes with the read, which no paging can survive.
	keyMoves bool
}

func (p *pagedViews) Name() string                                      { return "pagedviews" }
func (p *pagedViews) DependsOn() []string                               { return nil }
func (p *pagedViews) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (p *pagedViews) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (p *pagedViews) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (p *pagedViews) Check(context.Context, []recon.Op) error           { return nil }
func (p *pagedViews) Apply(context.Context, []recon.Op) error           { return nil }
func (p *pagedViews) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (p *pagedViews) ViewPaths() []string                               { return p.paths }

func statusOf(o *schema.Object, name string) schema.StatusField {
	for _, s := range o.Status {
		if s.Name == name {
			return s
		}
	}
	return schema.StatusField{Name: name}
}

// keySample is a value of the field's type that is the number n's: a decimal number where the type takes one,
// else an address, a prefix or a time, which are n-th of their kind. decimal says which.
func keySample(f schema.StatusField, n int) (any, bool) {
	cands := []any{n, strconv.Itoa(n), fmt.Sprintf("10.%d.%d.%d", n>>16&255, n>>8&255, n&255), fmt.Sprintf("2001:db8::%x", n),
		fmt.Sprintf("10.%d.%d.0/24", n>>8&255, n&255), time.Date(2026, 1, 1, 0, 0, n, 0, time.UTC).Format(time.RFC3339)}
	if f.Name == "sequence" {
		return n, true // the connection log's sequence numbers are numbers
	}
	if f.Type == nil {
		return strconv.Itoa(n), true
	}
	for i, c := range cands {
		nv, keep := schema.NormalizeStatusValue(f.Type, c)
		if keep && schema.CheckStatusValue(f.Type, nv) == nil {
			return c, i < 2
		}
	}
	return strconv.Itoa(n), false
}

func (p *pagedViews) View(_ context.Context, path string, _ map[string]string) ([]map[string]any, error) {
	p.mu.Lock()
	p.reads++
	tick := p.reads
	p.mu.Unlock()
	o := p.objs[path]
	keyFields := o.ViewKeyFrom
	if len(keyFields) == 0 {
		keyFields = []string{o.ViewKey}
	}
	rows := make([]map[string]any, 0, p.n)
	for i := 1; i <= p.n; i++ {
		r := map[string]any{}
		for _, f := range keyFields {
			// Fixed for the row's life, and of a kind the field's type takes (an address is not a bare number).
			n := i
			if p.keyMoves {
				n = i + tick
			}
			r[f], _ = keySample(statusOf(o, f), n)
		}
		// Everything else moves: a counter that falls and one that rises.
		for _, s := range o.Status {
			if _, isKey := r[s.Name]; !isKey && s.Name != "id" {
				r[s.Name] = tick*1000 - i
			}
		}
		rows = append(rows, r)
	}
	// The producer's order moves too.
	k := tick % len(rows)
	return append(slices.Clone(rows[k:]), rows[:k]...), nil
}

// engineAnswers are the views the engine itself builds, which a stand-in producer cannot replace. The log is
// read from logd by its own producer, tested with the log's own client; the firewall history is built by the core
// from the connection log and that same log (internal/fwhist, with its own tests).
var engineAnswers = map[string]bool{"/system/health": true, "/system/health/history": true, "/system/drift": true,
	"/system/addresses/stale-literals": true, "/log": true, "/firewall/history": true}

func TestEveryViewIsPagedThroughTheAPIWhileItsRowsChange(t *testing.T) {
	// Views the test registry already has (the session and allocation ones) are read by their own tests; the rest
	// are answered here. Which are which is read from a box, not assumed.
	probe := newBoxWith(t, testbox.With{})
	objs := map[string]*schema.Object{}
	var more []*schema.Object
	var paths []string
	for _, o := range all.Objects() {
		if o.View && o.Kind == schema.Collection && probe.Registry.Object(o.Path) == nil && !engineAnswers[o.Path] {
			objs[o.Path] = o
			more = append(more, o)
			paths = append(paths, o.Path)
		}
	}
	sort.Strings(paths)
	// Self-paged views have their own producer tests (the connection table, the leases, the log); here they are
	// read through the same API with a producer that does not use the page request.
	pv := &pagedViews{paths: paths, objs: objs, n: 45}
	b := newBoxWith(t, testbox.With{Objects: more, Subsystems: []recon.Subsystem{pv}})
	if len(paths) < 22 {
		t.Fatalf("only %d views are under test: %v", len(paths), paths)
	}
	for _, path := range paths {
		o := objs[path]
		key := o.ViewKey
		for _, order := range []struct{ name, sort string }{{"default", ""}, {"ascending by the key", key}, {"descending by the key", "-" + key}} {
			if order.sort != "" && !slices.Contains(o.Sort, key) {
				continue
			}
			seen := map[string]int{}
			var order2 []string
			after := ""
			for page := 0; page < 30; page++ {
				q := "?limit=10"
				if order.sort != "" {
					q += "&sort=" + url.QueryEscape(order.sort)
				}
				if after != "" {
					q += "&after=" + url.QueryEscape(after)
				}
				r := b.call("GET", "/rest"+path+q, nil, nil)
				if r.status != 200 {
					t.Fatalf("%s %s: %d %s", path, order.name, r.status, r.body)
				}
				doc := r.json(t)
				for _, row := range doc["rows"].([]any) {
					id := fmt.Sprint(row.(map[string]any)[key])
					seen[id]++
					order2 = append(order2, id)
				}
				if doc["more"] != true {
					break
				}
				after = doc["next"].(string)
			}
			if len(seen) != 45 {
				t.Errorf("%s (%s): %d of 45 rows read", path, order.name, len(seen))
			}
			for id, n := range seen {
				if n != 1 {
					t.Errorf("%s (%s): row %s read %d times", path, order.name, id, n)
				}
			}
			// The expected order is the keys' own, from outside the code: 1 .. 45 as numbers, or the reverse.
			decimal := len(o.ViewKeyFrom) <= 1
			kf := o.ViewKeyFrom
			if len(kf) == 0 {
				kf = []string{o.ViewKey}
			}
			for _, f := range kf {
				_, d := keySample(statusOf(o, f), 1)
				decimal = decimal && d
			}
			if decimal {
				want := make([]string, 45)
				for i := range want {
					want[i] = strconv.Itoa(i + 1)
				}
				if order.sort[:min(1, len(order.sort))] == "-" {
					slices.Reverse(want)
				}
				if !slices.Equal(order2, want) {
					t.Errorf("%s (%s): order %v", path, order.name, order2)
				}
			}
		}
	}
	// The control: a view whose key itself moves between two reads cannot be paged, and the test says so. A
	// test that passes for it could not fail.
	moving := &pagedViews{paths: []string{"/system/snapshot"}, objs: objs, n: 45, keyMoves: true}
	b2 := newBoxWith(t, testbox.With{Objects: []*schema.Object{objs["/system/snapshot"]}, Subsystems: []recon.Subsystem{moving}})
	seen := map[string]int{}
	after := ""
	for page := 0; page < 30; page++ {
		q := "?limit=10"
		if after != "" {
			q += "&after=" + url.QueryEscape(after)
		}
		doc := b2.call("GET", "/rest/system/snapshot"+q, nil, nil).json(t)
		for _, row := range doc["rows"].([]any) {
			seen[fmt.Sprint(row.(map[string]any)["name"])]++
		}
		if doc["more"] != true {
			break
		}
		after = doc["next"].(string)
	}
	ok := len(seen) == 45
	for _, n := range seen {
		ok = ok && n == 1
	}
	if ok {
		t.Error("rows whose key moved were all read once: the test cannot fail")
	}
}

// A view with no field that names a row is refused a limit, not paged by a made identity (A-3976); the same
// view read whole is answered as it was.
func TestAViewWithNoKeyIsNotPaged(t *testing.T) {
	o := &schema.Object{Path: "/test/nokey", Title: "No key", Help: "A view with no key.", Kind: schema.Collection, View: true,
		Status: []schema.StatusField{{Name: "state", Type: schema.String(16), Help: "State."}}}
	pv := &pagedViews{paths: []string{o.Path}, objs: map[string]*schema.Object{o.Path: {ViewKey: "state", Status: o.Status}}, n: 3}
	b := newBoxWith(t, testbox.With{Objects: []*schema.Object{o}, Subsystems: []recon.Subsystem{pv}})
	for _, q := range []string{"?limit=2", "?after=x", "?sort=state"} {
		if r := b.call("GET", "/rest/test/nokey"+q, nil, nil); r.status != 400 || !strings.Contains(string(r.body), "E-PAGE-1") {
			t.Errorf("%s: %d %s", q, r.status, r.body)
		}
	}
	r := b.call("GET", "/rest/test/nokey", nil, nil)
	if r.status != 200 || len(r.json(t)["rows"].([]any)) != 3 || r.json(t)["more"] != false {
		t.Errorf("read whole: %d %s", r.status, r.body)
	}
}

// Every product view that is listed has a field that names a row, and the registry the product builds says so
// when one does not (A-3976). Controls: the check refuses a stand-in that has none, and accepts one that has.
func TestEveryListedViewHasAKeyAndTheRegistryRefusesOneWithout(t *testing.T) {
	for _, o := range all.Objects() {
		if o.View && o.Kind == schema.Collection && o.ViewKey == "" && o.Key == "" {
			t.Errorf("%s is a listed view with no key", o.Path)
		}
		if o.View && o.Kind == schema.Collection && len(o.ViewKeyFrom) > 0 && o.ViewKey != "id" {
			t.Errorf("%s: a key made of fields is the id", o.Path)
		}
	}
	bad := &schema.Object{Path: "/test/nokey", Title: "x", Help: "x", Kind: schema.Collection, View: true}
	if err := schema.CheckViewKeys([]*schema.Object{bad}); err == nil {
		t.Error("a listed view with no key was accepted")
	}
	good := *bad
	good.ViewKey = "id"
	if err := schema.CheckViewKeys([]*schema.Object{&good}); err != nil {
		t.Errorf("a listed view with a key was refused: %v", err)
	}
}

// A config collection read as the kernel's (?view=kernel, the route table) is paged though it has no declared
// key: its producer names its rows. Control: the same read of a listed view with no key at all is refused
// (TestAViewWithNoKeyIsNotPaged), so the two are told apart.
func TestAKernelViewOfAConfigCollectionIsStillPaged(t *testing.T) {
	o := &schema.Object{Path: "/test/kroutes", Title: "Kernel routes", Help: "A config collection with a kernel view.", Kind: schema.Collection, KernelView: true,
		Fields: []schema.Field{{Name: "name", Type: schema.String(32), Help: "Name."}}}
	pv := &pagedViews{paths: []string{o.Path}, objs: map[string]*schema.Object{o.Path: {ViewKey: "name", Status: []schema.StatusField{{Name: "name", Type: schema.String(32), Help: "Name."}}}}, n: 5}
	b := newBoxWith(t, testbox.With{Objects: []*schema.Object{o}, Subsystems: []recon.Subsystem{pv}})
	r := b.call("GET", "/rest/test/kroutes?view=kernel&limit=2", nil, nil)
	if r.status != 200 || r.json(t)["more"] != true || len(r.json(t)["rows"].([]any)) != 2 {
		t.Errorf("the kernel view of a config collection: %d %s", r.status, r.body)
	}
}

// A-5403, lab 8 finding 3. ?view=kernel on a menu with no kernel view is refused, 400 with E-VIEW-KERNEL and the words
// the CLI's print kernel uses, not answered with no rows as if the kernel's table were empty, paged or not. The control
// is the same read of a menu that has one (a producer answering both, so only the declaration differs), which answers.
func TestKernelViewOfAMenuWithoutOneIsRefused(t *testing.T) {
	status := []schema.StatusField{{Name: "name", Type: schema.String(32), Help: "Name."}}
	with := &schema.Object{Path: "/test/kroutes", Title: "Kernel routes", Help: "A config collection with a kernel view.", Kind: schema.Collection, KernelView: true,
		Fields: []schema.Field{{Name: "name", Type: schema.String(32), Help: "Name."}}}
	without := &schema.Object{Path: "/test/zones", Title: "Zones", Help: "A config collection with no kernel view.", Kind: schema.Collection,
		Fields: []schema.Field{{Name: "name", Type: schema.String(32), Help: "Name."}}}
	pv := &pagedViews{paths: []string{with.Path, without.Path}, objs: map[string]*schema.Object{with.Path: {ViewKey: "name", Status: status}, without.Path: {ViewKey: "name", Status: status}}, n: 3}
	b := newBoxWith(t, testbox.With{Objects: []*schema.Object{with, without}, Subsystems: []recon.Subsystem{pv}})
	for _, q := range []string{"?view=kernel", "?view=kernel&limit=2"} {
		r := b.call("GET", "/rest/test/zones"+q, nil, nil)
		if r.status != 400 || !strings.Contains(string(r.body), "E-VIEW-KERNEL") || !strings.Contains(string(r.body), schema.NoKernelView("/test/zones")) {
			t.Errorf("%s on a menu with no kernel view: %d %s", q, r.status, r.body)
		}
		if c := b.call("GET", "/rest/test/kroutes"+q, nil, nil); c.status != 200 || len(c.json(t)["rows"].([]any)) == 0 {
			t.Errorf("control, %s on a menu with one: %d %s", q, c.status, c.body)
		}
	}
}

// A-5432, lab 9 finding 6. A view the target does not have is refused, not answered as if none were asked: an unknown
// word is 400 E-VIEW-UNKNOWN on a list, a singleton and one row; the kernel's table asked of a singleton or of one row
// is 400 E-VIEW-KERNEL, as on a list without one. The controls answer 200: no view, and each view the target has.
func TestAViewTheTargetHasNotIsRefused(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	for _, c := range []struct {
		path string
		want int
		code string
	}{
		{"/rest/test/link?view=bogus", 400, "E-VIEW-UNKNOWN"},
		{"/rest/test/link?view=kernel", 400, "E-VIEW-KERNEL"},
		{"/rest/system/identity?view=kernel", 400, "E-VIEW-KERNEL"},
		{"/rest/system/identity?view=bogus", 400, "E-VIEW-UNKNOWN"},
		{"/rest/system/identity?view=status", 400, "E-VIEW-UNKNOWN"},
		{"/rest/test/link/wan0?view=kernel", 400, "E-VIEW-KERNEL"},
		{"/rest/test/link/wan0?view=bogus", 400, "E-VIEW-UNKNOWN"},
		// Controls.
		{"/rest/test/link", 200, ""},
		{"/rest/test/link?view=status", 200, ""},
		{"/rest/test/link?view=effective", 200, ""},
		{"/rest/system/identity", 200, ""},
		{"/rest/system/identity?view=effective", 200, ""},
		{"/rest/test/link/wan0", 200, ""},
		{"/rest/test/link/wan0?view=effective", 200, ""},
		{"/rest/test/link/wan0/status", 200, ""},
	} {
		r := b.call("GET", c.path, nil, nil)
		if r.status != c.want || (c.code != "" && !strings.Contains(string(r.body), `"`+c.code+`"`)) {
			t.Errorf("GET %s: %d %s, want %d %s", c.path, r.status, r.body, c.want, c.code)
		}
	}
}
