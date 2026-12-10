package fw

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// effectiveOf builds an effective view of rows by path, with zone numbers, for a test that compiles.
func effectiveOf(t testing.TB, rows map[string][]map[string]any) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	zones := map[string]string{}
	ids := map[schema.PoolName]map[string]uint32{schema.PoolZone: {}, schema.PoolRoutingMark: {}, schema.PoolPacketMark: {}, schema.PoolConnMark: {}}
	n := 0
	put := func(path string, f map[string]any) {
		n++
		o := reg.Object(path)
		id := schema.NewID()
		if o.Kind == schema.Singleton {
			id = schema.SingletonID
		}
		row := schema.NewRow(id, "")
		if o.Kind == schema.Ordered {
			row = schema.NewRow(id, string(rune('a'+n)))
		}
		for k, v := range f {
			if s, ok := v.(string); ok && (k == "from" || k == "to") && zones[s] != "" {
				v = zones[s]
			}
			if ss, ok := v.([]string); ok {
				as := make([]any, len(ss))
				for i, x := range ss {
					as[i] = x
				}
				v = as
			}
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", path, k, v, err)
			}
			row = row.With(k, val)
		}
		b.Put(path, row)
		if path == fwschema.ZonePath {
			zones[f["name"].(string)] = id
			ids[schema.PoolZone][id] = uint32(len(zones))
		}
	}
	for _, z := range rows[fwschema.ZonePath] {
		put(fwschema.ZonePath, z)
	}
	for path, list := range rows {
		if path == fwschema.ZonePath {
			continue
		}
		for _, f := range list {
			put(path, f)
		}
	}
	return &schema.Effective{Registry: reg, Config: b.Done(), IDs: ids}
}

// A rule with unresolved-hostname=match-everything that denies by an alias of hostnames
// matches everything while a name has no answer and none kept (A-2100 keeps that as the rule's
// advanced setting; the default is TestUnresolvedHostnameRuleSetting's), and the same name
// resolved narrows it to the addresses. The controls are the resolved alias, whose rule does name its
// sets on both families, and an alias of literal addresses that never waits. A name that has never
// answered raises an alarm. A restart with the resolver down keeps the last good answer.
func TestHostnameAliasDenyFailsClosed(t *testing.T) {
	rows := func(entries ...string) map[string][]map[string]any {
		return map[string][]map[string]any{
			fwschema.ZonePath: {{"name": "LAN", "interfaces": []string{"lan0"}}, {"name": "WAN", "interfaces": []string{"wan0"}}},
			fwschema.AliasPath: {
				{"name": "blocked", "type": "host", "entries": entries},
			},
			fwschema.RulePath: {
				{"name": "d", "from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"25"}, "dst-alias": "blocked", "action": "drop", "unresolved-hostname": "match-everything"},
			},
		}
	}
	// ruleLine is the compiled line for the port 25 rule.
	ruleLine := func(f *Firewall, e *schema.Effective) string {
		t.Helper()
		d, err := f.Compile(e)
		if err != nil {
			t.Fatal(err)
		}
		var body []string
		for _, l := range strings.Split(d.Text, "\n") {
			if strings.Contains(l, "th dport 25 ") {
				body = append(body, l)
			}
		}
		if len(body) > 0 {
			return strings.Join(body, "\n")
		}
		t.Fatalf("no line for the rule in:\n%s", d.Text)
		return ""
	}
	var fail atomic.Bool
	lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
		if fail.Load() {
			return nil, errors.New("no resolver")
		}
		if network == "ip4" {
			return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("2001:db8::7")}, nil
	}
	root := t.TempDir()
	open := func() *Firewall {
		f, err := New(Options{Root: root, Lookup: lookup, Now: time.Now})
		if err != nil {
			t.Fatal(err)
		}
		f.Aliases.retry = 10 * time.Millisecond
		return f
	}
	wait := func(f *Firewall, e *schema.Effective, want func(string) bool) string {
		n := 200
		if !want("") && !want("@l_blocked_v4 @l_blocked_v6") {
			n = 15 // expecting no change: a short look is enough
		}
		t.Helper()
		for i := 0; i < n; i++ {
			f.Aliases.Refresh(context.Background(), e.Config, func() {})
			if l := ruleLine(f, e); want(l) {
				return l
			}
			time.Sleep(20 * time.Millisecond)
		}
		return ruleLine(f, e)
	}
	narrow := func(l string) bool { return strings.Contains(l, "@l_blocked_v4") && strings.Contains(l, "@l_blocked_v6") }
	matchAll := func(l string) bool { return !strings.Contains(l, "@l_blocked") }
	rowRows := func(host string) map[string][]map[string]any {
		r := rows()
		r[fwschema.EntryPath] = []map[string]any{{"alias": "blocked", "address": host}}
		return r
	}
	e := effectiveOf(t, rows("blocked.example.test"))

	// Not resolved yet: it matches everything (the dst-alias match is left out), on both families.
	fail.Store(true)
	f := open()
	if l := ruleLine(f, e); !matchAll(l) {
		t.Errorf("a hostname with no answer yet: the deny names its sets, so it matches nothing: %s", l)
	}
	if l := wait(f, e, func(l string) bool { return false }); !matchAll(l) {
		t.Errorf("the resolver down: the deny narrowed: %s", l)
	}
	if len(f.Aliases.Alerts()) == 0 {
		t.Errorf("a name that has never resolved raises no alarm")
	}

	// Resolved: the control. The deny is narrowed to the answer.
	fail.Store(false)
	if l := wait(f, e, narrow); !narrow(l) {
		t.Errorf("the control: a resolved name's deny doesn't name its sets on both families: %s", l)
	}
	if len(f.Aliases.Alerts()) != 0 {
		t.Errorf("an alarm is left after the name resolved: %v", f.Aliases.Alerts())
	}

	// A restart with the resolver down keeps the last good answer rather than matching everything.
	fail.Store(true)
	f2 := open()
	if l := ruleLine(f2, e); !narrow(l) {
		t.Errorf("after a restart the kept answer isn't used: %s", l)
	}
	if v4, v6 := f2.Aliases.Contents(e.Config, "blocked"); len(v4) != 1 || len(v6) != 1 {
		t.Errorf("kept addresses after a restart: %v %v", v4, v6)
	}

	// Literal addresses never wait, with a resolver that isn't there: the other control.
	lit := effectiveOf(t, rows("192.0.2.9", "2001:db8::9"))
	f3, err := New(Options{Root: t.TempDir(), Lookup: lookup, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	if l := ruleLine(f3, lit); !narrow(l) {
		t.Errorf("an alias of literal addresses waits for a resolver: %s", l)
	}

	// A name taken out of the config takes its alarm along: with the resolver down and the entry swapped
	// for a literal address, the alarm for the old name clears on the next pass.
	fail.Store(true)
	f5 := open()
	f5.Aliases.Refresh(context.Background(), effectiveOf(t, rows("gone.example.test")).Config, func() {})
	time.Sleep(100 * time.Millisecond)
	f5.Aliases.Refresh(context.Background(), effectiveOf(t, rows("gone.example.test")).Config, func() {})
	if len(f5.Aliases.Alerts()) == 0 {
		t.Fatalf("control: the unresolved name raised no alarm")
	}
	f5.Aliases.Refresh(context.Background(), lit.Config, func() {})
	if got := f5.Aliases.Alerts(); len(got) != 0 {
		t.Errorf("the alarm outlived the name: %v", got)
	}

	// An entry row whose address is changed to another name starts again: the kept answer is the old
	// name's, and the row keeps its id. The control is the same row, unchanged, which keeps its answer.
	base := effectiveOf(t, rowRows("kept.example.test"))
	fail.Store(false)
	f6 := open()
	wait(f6, base, narrow)
	fail.Store(true)
	f7 := open() // a restart with the resolver down
	if l := ruleLine(f7, base); !narrow(l) {
		t.Errorf("control: an unchanged entry row lost its kept answer: %s", l)
	}
	var id string
	for _, r := range base.Config.Rows(fwschema.EntryPath) {
		id = r.ID
	}
	b := base.Config.Edit()
	row, _ := base.Config.Row(fwschema.EntryPath, id)
	v, err := base.Registry.Object(fwschema.EntryPath).Field("address").Type.Normalize("other.example.test")
	if err != nil {
		t.Fatal(err)
	}
	b.Put(fwschema.EntryPath, row.With("address", v))
	changed := &schema.Effective{Registry: base.Registry, Config: b.Done(), IDs: base.IDs}
	if l := ruleLine(f7, changed); !matchAll(l) {
		t.Errorf("an entry row changed to another name takes the old name's kept answer: %s", l)
	}
}

// A lookup still running when its name leaves the config must not raise the name's alarm when it ends
// (the flake in TestHostnameAliasDenyFailsClosed: "the alarm outlived the name"). The lookup is held until
// the name has gone, then fails; the control is the same lookup of a name still in the config, which
// does raise the alarm.
func TestHostnameAlarmDoesNotComeBackAfterTheNameLeft(t *testing.T) {
	rows := func(entries ...string) map[string][]map[string]any {
		return map[string][]map[string]any{
			fwschema.AliasPath: {{"name": "blocked", "type": "host", "entries": entries}},
		}
	}
	for _, stays := range []bool{true, false} {
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			return nil, errors.New("no resolver")
		}
		f, err := New(Options{Root: t.TempDir(), Lookup: lookup, Now: time.Now})
		if err != nil {
			t.Fatal(err)
		}
		with := effectiveOf(t, rows("gone.example.test"))
		f.Aliases.Refresh(context.Background(), with.Config, func() {})
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("the lookup never started")
		}
		next := with
		if !stays {
			next = effectiveOf(t, rows("192.0.2.9"))
		}
		f.Aliases.Refresh(context.Background(), next.Config, func() {})
		close(release)
		deadline := time.Now().Add(5 * time.Second)
		for {
			f.Aliases.mu.Lock()
			busy := false
			for _, st := range f.Aliases.fqdn {
				busy = busy || st.busy
			}
			f.Aliases.mu.Unlock()
			if !busy {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the lookup never ended")
			}
			time.Sleep(5 * time.Millisecond)
		}
		got := f.Aliases.Alerts()
		if stays && len(got) == 0 {
			t.Errorf("control: a name still in the config raised no alarm")
		}
		if !stays && len(got) != 0 {
			t.Errorf("the alarm came back after the name left: %v", got)
		}
	}
}

// T-ALIAS-12, A-2100: what a hostname with no answer and none kept does is the rule's unresolved-hostname. The
// default leaves the name out of a positive drop or reject, which then uses the rest of the alias (its
// sets named, holding nothing of the name); match-everything leaves the alias match out, as D-38 has
// it. Negated aliases and accepts stay on the safe side whatever the setting, and an alias also missing
// a feed denies everything either way. Each case's line is read on both families, the status note says
// which way the rule went, the simulator agrees with the compiler, and the alarm is raised.
func TestUnresolvedHostnameRuleSetting(t *testing.T) {
	lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
		return nil, errors.New("no resolver")
	}
	type tc struct {
		what    string
		entries []string
		rule    map[string]any
		nested  bool   // the rule names a nested alias of the host alias and a feed never fetched
		want    string // "narrow": both sets named; "all": no alias match; "none": no line at all
		note    string
		sim     bool // whether the simulator says the rule matches a packet to an address not in the alias
		v4, v6  int  // what the alias holds, without the name
	}
	name := []string{"blocked.example.test"}
	cases := []tc{
		{"default drop", name, map[string]any{"action": "drop"}, false, "narrow", "matches nothing for them (unresolved-hostname=match-nothing)", false, 0, 0},
		{"default reject", name, map[string]any{"action": "reject"}, false, "narrow", "matches nothing for them (unresolved-hostname=match-nothing)", false, 0, 0},
		{"default raw drop", name, map[string]any{"action": "drop", "stage": "raw"}, false, "narrow", "matches nothing for them", false, 0, 0},
		{"match-everything drop", name, map[string]any{"action": "drop", "unresolved-hostname": "match-everything"}, false, "all", "denies every address in their place until they answer (unresolved-hostname=match-everything)", true, 0, 0},
		{"default negated drop", name, map[string]any{"action": "drop", "neg": true}, false, "all", "the alias is negated, so this rule denies every address", true, 0, 0},
		{"match-everything negated drop", name, map[string]any{"action": "drop", "neg": true, "unresolved-hostname": "match-everything"}, false, "all", "the alias is negated, so this rule denies every address", true, 0, 0},
		{"default accept", name, map[string]any{"action": "accept"}, false, "none", "so this rule matches nothing for them until they answer", false, 0, 0},
		{"default negated accept", name, map[string]any{"action": "accept", "neg": true}, false, "none", "the alias is negated, so this rule matches nothing until they answer", false, 0, 0},
		{"default drop, name and addresses", append([]string{"192.0.2.9", "2001:db8::9"}, name...), map[string]any{"action": "drop"}, false, "narrow", "matches nothing for them", false, 1, 1},
		{"default drop, nested with a feed missing", name, map[string]any{"action": "drop"}, true, "all", "lacks other outside data too", true, 0, 0},
		// A nested alias of one with a name and addresses lacks only the name, and holds the addresses.
		{"default drop, nested of a name and addresses", append([]string{"192.0.2.9", "2001:db8::9"}, name...), map[string]any{"action": "drop", "wrap": true}, false, "narrow", "matches nothing for them", false, 1, 1},
	}
	for _, c := range cases {
		t.Run(c.what, func(t *testing.T) {
			target := "blocked"
			aliases := []map[string]any{{"name": "blocked", "type": "host", "entries": c.entries}}
			if c.rule["wrap"] == true {
				aliases = append(aliases, map[string]any{"name": "wrap", "type": "nested", "members": []string{"blocked"}})
				target = "wrap"
			}
			if c.nested {
				aliases = append(aliases, map[string]any{"name": "feed", "type": "url-refresh", "url": "https://feed.example.test/list"},
					map[string]any{"name": "both", "type": "nested", "members": []string{"blocked", "feed"}})
				target = "both"
			}
			r := map[string]any{"name": "d", "from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"25"}}
			for k, v := range c.rule {
				if k != "neg" && k != "wrap" {
					r[k] = v
				}
			}
			r["dst-alias"] = target
			if c.rule["neg"] == true {
				r["dst-alias"] = "!" + target
			}
			e := effectiveOf(t, map[string][]map[string]any{
				fwschema.ZonePath:  {{"name": "LAN", "interfaces": []string{"lan0"}}, {"name": "WAN", "interfaces": []string{"wan0"}}},
				fwschema.AliasPath: aliases,
				fwschema.RulePath:  {r},
			})
			f, err := New(Options{Root: t.TempDir(), Lookup: lookup, Now: time.Now})
			if err != nil {
				t.Fatal(err)
			}
			f.Aliases.retry = 10 * time.Millisecond
			d, err := f.Compile(e)
			if err != nil {
				t.Fatal(err)
			}
			var lines []string
			for _, l := range strings.Split(d.Text, "\n") {
				if strings.Contains(l, "th dport 25 ") {
					lines = append(lines, l)
				}
			}
			all := strings.Join(lines, "\n")
			set4, set6 := "@l_"+target+"_v4", "@l_"+target+"_v6"
			switch c.want {
			case "narrow":
				if !strings.Contains(all, set4) || !strings.Contains(all, set6) {
					t.Errorf("the rule should name the alias's sets on both families:\n%s", all)
				}
			case "all":
				if len(lines) == 0 || strings.Contains(all, "@l_"+target) {
					t.Errorf("the rule should leave the alias match out, so it denies everything else it matches:\n%s", all)
				}
			case "none":
				if len(lines) != 0 {
					t.Errorf("the rule should not compile at all:\n%s", all)
				}
			}
			if v4, v6 := f.Aliases.Contents(e.Config, "blocked"); len(v4) != c.v4 || len(v6) != c.v6 {
				t.Errorf("the alias holds %v and %v, want %d and %d: the name has no answer, so nothing of it", v4, v6, c.v4, c.v6)
			}
			var id string
			for _, row := range e.Config.Rows(fwschema.RulePath) {
				id = row.ID
			}
			notes := strings.Join(d.Out.Unresolved[id], "; ")
			if !strings.Contains(notes, c.note) || !strings.Contains(notes, "blocked.example.test") {
				t.Errorf("the status note %q doesn't say %q", notes, c.note)
			}
			// The simulator, for an address the alias doesn't hold, on each family: a walk of the table the
			// compiler made (A-2263), forwarded from lan0 out of wan0.
			row, _ := e.Config.Row(fwschema.RulePath, id)
			lk := f.simLookup(e.Config, World{})
			tbl := &Compiled{Out: d.Out, Contents: d.Contents}
			simMatches := func(p Packet) bool {
				t.Helper()
				p.In, p.Out = "lan0", "wan0"
				sim, err := EvaluateTable(e.Config, tbl, p, lk)
				if err != nil {
					t.Fatal(err)
				}
				return sim.Rule == "d"
			}
			for _, dst := range []string{"198.51.100.25", "2001:db8:5::25"} {
				src := "192.0.2.1"
				if strings.Contains(dst, ":") {
					src = "2001:db8:1::1"
				}
				p := Packet{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Proto: "tcp", SPort: 40000, DPort: 25}
				got := simMatches(p)
				if got != c.sim {
					t.Errorf("the simulator says the rule matches %s: %v, want %v", dst, got, c.sim)
				}
				if u := simUnresolved(row, "d", fwschema.Get(&fwschema.Rule, row, "action").Str(), p, lk); len(u) == 0 || !strings.Contains(u[0], c.note) {
					t.Errorf("the simulator's note %v doesn't say %q", u, c.note)
				}
			}
			// An address the alias holds beside the name: a positive deny matches it with either value.
			if c.v4 > 0 && c.rule["neg"] != true {
				for _, dst := range []string{"192.0.2.9", "2001:db8::9"} {
					src := "192.0.2.1"
					if strings.Contains(dst, ":") {
						src = "2001:db8:1::1"
					}
					p := Packet{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Proto: "tcp", SPort: 40000, DPort: 25}
					if !simMatches(p) {
						t.Errorf("the simulator says the deny doesn't match %s, which the alias holds", dst)
					}
					// And the lookup itself, which a table without the alias's contents asks: it holds the address.
					if ans := lk.Alias(target, p.Dst); !ans.Match {
						t.Errorf("the simulator's lookup says alias %s doesn't hold %s: %+v", target, dst, ans)
					}
				}
			}
			// The never-resolved alarm, whichever way the rule went.
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) && len(f.Aliases.Alerts()) == 0 {
				f.Aliases.Refresh(context.Background(), e.Config, func() {})
				time.Sleep(20 * time.Millisecond)
			}
			found := false
			for _, al := range f.Aliases.Alerts() {
				found = found || al.Kind == "alias-hostname-failed:blocked.example.test"
			}
			if !found {
				t.Errorf("no never-resolved alarm: %v", f.Aliases.Alerts())
			}
		})
	}
}

// A timed entry's clock starts when it is applied, not when a candidate holding it is first
// compiled. A preview forty minutes before the commit leaves the entry its whole hour; the control is
// an entry applied at the first moment, which runs out an hour after it. An entry gone from the
// applied config loses its clock.
func TestTimedEntryClockStartsAtApply(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f, err := New(Options{Root: t.TempDir(), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"192.0.2.5", "2001:db8::5"} {
		rows := map[string][]map[string]any{
			fwschema.ZonePath:  {{"name": "LAN", "interfaces": []string{"lan0"}}},
			fwschema.AliasPath: {{"name": "temp", "type": "host"}},
		}
		e := effectiveOf(t, rows)
		b := e.Config.Edit()
		reg := e.Registry
		o := reg.Object(fwschema.EntryPath)
		row := schema.NewRow(schema.NewID(), "a")
		for k, v := range map[string]any{"alias": "temp", "address": addr, "timeout": "1h"} {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			row = row.With(k, val)
		}
		b.Put(fwschema.EntryPath, row)
		c := b.Done()
		holds := func() bool { v4, v6 := f.Aliases.Contents(c, "temp"); return len(v4)+len(v6) > 0 }

		// Previewed at 00:00 (a compile, which doesn't apply it): it counts, and no clock runs.
		now = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		if !holds() {
			t.Fatalf("%s: a new entry isn't in its alias", addr)
		}
		if len(f.Aliases.st.Seen) != 0 {
			t.Fatalf("%s: a compile started a clock: %v", addr, f.Aliases.st.Seen)
		}
		// Applied forty minutes later: an hour from then, not from the preview.
		now = now.Add(40 * time.Minute)
		f.Aliases.startClocks(timedEntries(c))
		now = now.Add(50 * time.Minute) // 01:30: 90 minutes after the preview, 50 after the apply
		f.Aliases.cgen = 0
		if !holds() {
			t.Errorf("%s: the entry ran out 50 minutes after it was applied", addr)
		}
		now = now.Add(15 * time.Minute) // 65 minutes after the apply
		f.Aliases.mu.Lock()
		f.Aliases.gen++
		f.Aliases.mu.Unlock()
		if holds() {
			t.Errorf("%s: the control: the entry is still there 65 minutes after it was applied", addr)
		}
		// An applied config without it forgets the clock.
		f.Aliases.startClocks(nil)
		if len(f.Aliases.st.Seen) != 0 {
			t.Errorf("%s: a clock is kept for an entry no config holds: %v", addr, f.Aliases.st.Seen)
		}
	}
}
