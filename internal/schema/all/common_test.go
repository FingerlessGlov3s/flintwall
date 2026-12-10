package all

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// The forms as the web UI reads them: the served schema, as JSON, so a condition is checked on the values a form
// holds, as the page checks it (form.ts applies).
type formField struct {
	Name string `json:"name"`
	Type struct {
		Kind   string `json:"kind"`
		Values []any  `json:"values"`
	} `json:"type"`
	Default  any        `json:"default"`
	Required bool       `json:"required"`
	Computed bool       `json:"computed"`
	Advanced bool       `json:"advanced"`
	Paging   string     `json:"paging"`
	Group    string     `json:"group"`
	When     []formWhen `json:"when"`
	ShowWhen []formWhen `json:"show-when"`
}

type formWhen struct {
	Field string `json:"field"`
	Is    []any  `json:"is"`
	IsNot []any  `json:"is-not"`
}

func asForm(t *testing.T, fs []schema.FieldMeta) []formField {
	t.Helper()
	b, err := json.Marshal(fs)
	if err != nil {
		t.Fatal(err)
	}
	var out []formField
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func same(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func holds(fs []formField, vals map[string]any, ws []formWhen) bool {
	for _, w := range ws {
		v, ok := vals[w.Field]
		if !ok {
			if k := slices.IndexFunc(fs, func(f formField) bool { return f.Name == w.Field }); k >= 0 {
				v = fs[k].Default
			}
		}
		if len(w.Is) > 0 && !slices.ContainsFunc(w.Is, func(x any) bool { return same(x, v) }) {
			return false
		}
		if slices.ContainsFunc(w.IsNot, func(x any) bool { return same(x, v) }) {
			return false
		}
	}
	return true
}

// opensWith is the most fields that are not required a form shows before Show advanced, disabled and comment not
// counted: on a new row at its defaults, and with each value of each field another's condition names.
func opensWith(fs []formField) (int, []string) {
	fs = slices.DeleteFunc(slices.Clone(fs), func(f formField) bool { return f.Computed || f.Paging != "" })
	scen := []map[string]any{{}}
	for _, f := range fs {
		for _, w := range append(slices.Clone(f.When), f.ShowWhen...) {
			k := slices.IndexFunc(fs, func(x formField) bool { return x.Name == w.Field })
			if k < 0 {
				continue
			}
			d := fs[k]
			vals := d.Type.Values
			if d.Type.Kind == "bool" {
				vals = []any{true, false}
			}
			for _, v := range vals {
				scen = append(scen, map[string]any{d.Name: v})
			}
		}
	}
	best, bestNames := 0, []string(nil)
	for _, s := range scen {
		var names []string
		for _, f := range fs {
			if f.Advanced || f.Required || slices.Contains(alwaysCommon, f.Name) {
				continue
			}
			if holds(fs, s, f.When) && holds(fs, s, f.ShowWhen) {
				names = append(names, f.Name)
			}
		}
		if len(names) > best {
			best, bestNames = len(names), names
		}
	}
	return best, bestNames
}

type form struct {
	what   string
	path   string
	fields []formField
}

func forms(t *testing.T) []form {
	t.Helper()
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	var out []form
	for _, m := range reg.Meta() {
		if !m.View {
			out = append(out, form{what: m.Path, path: m.Path, fields: asForm(t, m.Fields)})
		}
		for _, a := range m.Actions {
			if len(a.Args) == 0 {
				continue
			}
			args := asForm(t, a.Args)
			if a.Upload {
				args = slices.DeleteFunc(args, func(f formField) bool { return slices.Contains([]string{"offset", "data", "done", "sha256"}, f.Name) })
			}
			out = append(out, form{what: m.Path + " " + a.Name, path: m.Path, fields: args})
		}
	}
	return out
}

// No form opens flooded (A-4850): every object's form and every action's arguments show at most commonCap fields
// that are not required before Show advanced, or the few the exceptions allow.
func TestNoFormOpensFlooded(t *testing.T) {
	n := 0
	for _, f := range forms(t) {
		if _, ok := formExceptions[f.what]; ok {
			continue
		}
		limit := commonCap
		if e, ok := capExceptions[f.what]; ok {
			limit = e.cap
		}
		if got, names := opensWith(f.fields); got > limit {
			t.Errorf("%s opens with %d fields before Show advanced, over %d: %s", f.what, got, limit, strings.Join(names, " "))
		}
		n++
	}
	if n < 300 {
		t.Errorf("only %d forms counted: the walk missed some", n)
	}
	// Control: a planted form of commonCap+1 plain fields is counted over, and one advanced among them is not.
	plant := make([]formField, commonCap+1)
	for i := range plant {
		plant[i].Name = fmt.Sprintf("f%d", i)
	}
	if got, _ := opensWith(plant); got != commonCap+1 {
		t.Errorf("control: a planted form of %d fields counted %d", commonCap+1, got)
	}
	plant[0].Advanced = true
	plant = append(plant, formField{Name: "comment"}, formField{Name: "x", Required: true})
	if got, _ := opensWith(plant); got != commonCap {
		t.Errorf("control: advanced, comment and required counted: %d", got)
	}
	// Control: a field shown only for one value of another is counted under that value.
	cond := []formField{{Name: "type"}, {Name: "a", When: []formWhen{{Field: "type", Is: []any{"x"}}}}, {Name: "b", When: []formWhen{{Field: "type", Is: []any{"x"}}}}}
	cond[0].Type.Kind, cond[0].Type.Values = "enum", []any{"x", "y"}
	if got, _ := opensWith(cond); got != 3 {
		t.Errorf("control: a condition's scenario counted %d, want 3", got)
	}
	// Every exception is a real form that needs it.
	for p := range capExceptions {
		if _, ok := common[p]; !ok {
			t.Errorf("cap exception %s has no common list", p)
		}
	}
}

// The owner's ping (A-4851): you press ping with an address, and maybe where from; everything else is advanced.
func TestToolArgsCommon(t *testing.T) {
	want := map[string][]string{
		"/tool/ping run":       {"address", "count", "src-address", "interface", "use-dns", "do-not-fragment"},
		"/tool/traceroute run": {"address", "protocol", "src-address", "interface", "use-dns"},
	}
	got := map[string][]string{}
	for _, f := range forms(t) {
		if _, ok := want[f.what]; !ok {
			continue
		}
		for _, x := range f.fields {
			if !x.Advanced {
				got[f.what] = append(got[f.what], x.Name)
			}
		}
	}
	for k, w := range want {
		g := got[k]
		slices.Sort(g)
		w = slices.Clone(w)
		slices.Sort(w)
		if !slices.Equal(g, w) {
			t.Errorf("%s: common %v, want %v", k, g, w)
		}
	}
}

// advancedOnlyGroups are the named sections allowed to hold only advanced fields, and why: each is tuning a box
// keeps at its defaults, shown, under its own name, when Show advanced is on. A generic section of leftovers
// is not one of them: there is none.
var advancedOnlyGroups = map[string]string{}

func init() {
	why := map[string][]string{
		"protocol timers, retries and keepalives": {"Timers", "Keepalive", "Reconnect", "Restarts", "Watchdog", "Graceful restart", "Lifetime", "Lifetimes", "Removal", "Delivery", "GARP", "Events"},
		"kernel, driver and hardware tuning": {"CPU", "Coalescing", "Driver", "Energy", "Wake", "Offload", "Queues", "Byte queue limits", "Threads", "Performance", "Sockets", "Fragments",
			"Neighbours", "Multipath", "ICMP", "MTU", "Marks", "VRF", "Flow label", "Extension headers", "Metrics", "Kernel", "NCM", "Outer header", "Binding", "Registration", "QoS", "Addresses", "DNS"},
		"queue discipline parameters, each for one type":       {"FQ-CoDel", "FQ", "PIE and FQ-PIE", "FQ-PIE only", "CoDel", "SFQ", "Leaf CAKE", "Classify", "Ingress"},
		"limits and protections a box keeps at their defaults": {"Limits", "Hardening", "Penalties", "Guard", "Isolation", "Supervisor", "API", "Storage", "Health", "Logging"},
		"protocol options and compatibility switches": {"Algorithms", "Capabilities", "Compatibility", "Compression", "Multilink", "LCP", "IPCP", "IPv6CP", "Discovery", "Session",
			"Tunnel", "Underlay", "Next hop", "Tables", "BFD", "NSSA", "Virtual link", "Virtual MAC", "Recursion", "Selection", "Helpers", "Implicit rows", "Transport", "Path",
			"Routes", "NAT64", "Multicast", "Filter", "Replicator", "keepalived", "Updates", "Download", "Keys"},
		"identity and options a client sends, which servers and resolvers rarely need":                                                          {"Identity", "Server identity", "Servers", "Authentication", "Options", "Boot", "DNS names", "Clients"},
		"caches, statistics and lists beside the main feature":                                                                                  {"Cache", "Statistics", "Leases", "Blocklists", "Lease names", "Custom"},
		"the matches a rule rarely sets (states, flags, marks, sizes, limits), its protocol and ports being in General, Source and Destination": {"More matches"},
	}
	for reason, groups := range why {
		for _, g := range groups {
			advancedOnlyGroups[g] = reason
		}
	}
}

// advancedOnly is the groups of a form whose every field is advanced.
func advancedOnly(fs []formField) []string {
	by := map[string][]formField{}
	var order []string
	for _, f := range fs {
		if f.Computed {
			continue
		}
		g := f.Group
		if g == "" {
			g = "General"
		}
		if _, ok := by[g]; !ok {
			order = append(order, g)
		}
		by[g] = append(by[g], f)
	}
	var out []string
	for _, g := range order {
		if !slices.ContainsFunc(by[g], func(f formField) bool { return !f.Advanced }) {
			out = append(out, g)
		}
	}
	return out
}

// No form has a section of leftovers (A-4852): no group is named Advanced, and a group that holds only advanced
// fields is a named one the table justifies.
func TestNoLeftoverAdvancedSection(t *testing.T) {
	for _, f := range forms(t) {
		for _, x := range f.fields {
			if strings.EqualFold(x.Group, "advanced") {
				t.Errorf("%s %s is in a section named %q: put it in the section it belongs to", f.what, x.Name, x.Group)
			}
		}
		for _, g := range advancedOnly(f.fields) {
			if _, ok := advancedOnlyGroups[g]; !ok {
				t.Errorf("%s: section %q holds only advanced fields and the table does not say why", f.what, g)
			}
		}
	}
	// Control: a planted all-advanced section of a name the table lacks is found; one with a common field is not.
	plant := []formField{{Name: "a", Group: "Leftovers", Advanced: true}, {Name: "b", Group: "General"}}
	if got := advancedOnly(plant); !slices.Equal(got, []string{"Leftovers"}) {
		t.Errorf("control: %v", got)
	}
	plant[1].Group = "Leftovers"
	if got := advancedOnly(plant); len(got) != 0 {
		t.Errorf("control: a section with a common field counted: %v", got)
	}
}

// A common table names real, optional fields: a planted bad name or a required field fails the build.
func TestCommonTablesNameRealThings(t *testing.T) {
	plant := func(name string, set, undo func()) {
		t.Helper()
		set()
		defer undo()
		if _, err := Registry(); err == nil {
			t.Errorf("%s: the registry built", name)
		}
	}
	keep := slices.Clone(common["/ip/address"])
	plant("field", func() { common["/ip/address"] = append(slices.Clone(keep), "nope") }, func() { common["/ip/address"] = keep })
	plant("required", func() { common["/ip/address"] = append(slices.Clone(keep), "address") }, func() { common["/ip/address"] = keep })
	plant("path", func() { common["/no/such"] = []string{"x"} }, func() { delete(common, "/no/such") })
	plant("action", func() { commonArgs["/tool/ping nope"] = []string{"count"} }, func() { delete(commonArgs, "/tool/ping nope") })
	plant("both tables", func() { common["/ip/address"] = append(slices.Clone(keep), "broadcast") }, func() { common["/ip/address"] = keep })
	if _, err := Registry(); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// A test core built from the product's declarations draws them as the product does; an object of its own is left
// as it is (the control).
func TestSectionedMarksTheProductsOwn(t *testing.T) {
	own := &schema.Object{Path: "/test/own", Fields: []schema.Field{{Name: "x"}}}
	var ping *schema.Object
	for _, o := range Objects() {
		if o.Path == "/tool/ping" {
			ping = o
		}
	}
	copied := *ping // a copy a test changed is drawn as the product's too
	got := Sectioned([]*schema.Object{&copied, own})
	if got[1] != own {
		t.Error("an object of the test's own was replaced")
	}
	adv := map[string]bool{}
	for _, a := range got[0].Actions {
		if a.Name == "run" {
			for _, f := range a.Args {
				adv[f.Name] = f.Advanced
			}
		}
	}
	if !adv["interval"] || adv["count"] {
		t.Errorf("ping's run as the product draws it: interval advanced %v, count advanced %v", adv["interval"], adv["count"])
	}
	// The declaration itself is not changed.
	for _, a := range ping.Actions {
		for _, f := range a.Args {
			if f.Advanced {
				t.Errorf("the declaration of ping %s was marked", f.Name)
			}
		}
	}
}
