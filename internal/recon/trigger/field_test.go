package trigger

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
	tr "flintwall.org/flintwall/internal/trigger"
)

// statusCore answers RowStatus with a fixed reading, for the row its selector names.
type statusCore struct {
	st  map[string]any
	cfg *schema.Config
	sel string // the only selector it answers, if set
}

func (c statusCore) Running() (int, *schema.Config) {
	if c.cfg == nil {
		return 0, schema.EmptyConfig()
	}
	return 0, c.cfg
}
func (c statusCore) RowStatus(_ context.Context, _ commit.Actor, path, sel string) (map[string]any, error) {
	if c.sel != "" && sel != c.sel {
		return nil, &commit.Error{Kind: commit.ErrNotFound, Problems: []schema.Problem{{Code: "E-ROW", Message: path + ": no row " + sel}}}
	}
	return c.st, nil
}
func (statusCore) ViewRows(context.Context, commit.Actor, string, map[string]string) ([]map[string]any, error) {
	return nil, nil
}
func (statusCore) ManagedWrite(context.Context, commit.Actor, string, string, map[string]any) (*commit.ManagedResult, error) {
	return nil, nil
}
func (statusCore) RunAction(context.Context, commit.Actor, string, string, string, map[string]any) (map[string]any, error) {
	return nil, nil
}
func (statusCore) RaiseAlarm(string, string) {}
func (statusCore) Secrets() *store.Secrets   { return nil }

// A condition with no field reads the field the commit's check resolved from the object's schema:
// status, for an ethernet port. A port the kernel doesn't have (unplugged, or a hot-replugged NIC)
// reads only running and present: the condition reads absent, never running=no as if that were
// the port's status, which made a no-link trigger clear and come back on the lab. The control: a
// port with no link reads no-link.
func TestConditionFieldComesFromTheSchema(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	mk := func(o *schema.Object, id string, f map[string]any) schema.Row {
		r := schema.NewRow(id, "")
		for k, v := range f {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s: %v", k, err)
			}
			r = r.With(k, val)
		}
		return r
	}
	const tid, cid = "01J000000000000000000000T1", "01J000000000000000000000C1"
	b := schema.EmptyConfig().Edit()
	b.Put(system.TriggerPath, mk(reg.Object(system.TriggerPath), tid, map[string]any{"name": "lan-down"}))
	b.Put(system.TriggerConditionPath, mk(reg.Object(system.TriggerConditionPath), cid,
		map[string]any{"trigger": tid, "object": "/interface/ethernet/eth3", "state": "no-link"}))
	s, err := New(Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.Desired(&schema.Effective{Registry: reg, Config: b.Done()})
	if err != nil {
		t.Fatal(err)
	}
	cd := d.(State)["lan-down"].Conds[0]
	if cd.Field != "status" {
		t.Fatalf("the condition watches %q, want status", cd.Field)
	}
	ctx := context.Background()
	if r := s.read(ctx, statusCore{st: map[string]any{"running": false, "present": false}}, cd); !r.Absent {
		t.Errorf("a port the kernel doesn't have reads %+v, want absent", r)
	}
	if r := s.read(ctx, statusCore{st: map[string]any{"running": false, "status": "no-link"}}, cd); r.Absent || r.Value != "no-link" {
		t.Errorf("a port with no link reads %+v, want no-link", r)
	}
}

type failSender struct{ ok bool }

func (f *failSender) Send(context.Context, tr.Request) tr.Result {
	if f.ok {
		return tr.Result{Status: 200}
	}
	return tr.Result{Error: "connection reset by peer"}
}

// A delivery that fails says so in the log, with the reason and when it's tried again, and stays
// queued; the control is the same delivery succeeding, logged as delivered and gone from the queue.
func TestWebhookAttemptsAreLogged(t *testing.T) {
	var buf bytes.Buffer
	now := time.Date(2026, 11, 8, 3, 17, 36, 0, time.UTC)
	snd := &failSender{}
	s, err := New(Options{Dir: t.TempDir(), Sender: snd, Now: func() time.Time { return now },
		Log: slog.New(slog.NewTextHandler(&buf, nil)), Core: func() Core { return statusCore{} }})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Enqueue(tr.Delivery{ID: "d1", Trigger: "lan-down", URL: "http://192.0.2.130:8080/fw", Method: "POST",
		Created: now, Deadline: now.Add(time.Hour), Next: now}); err != nil {
		t.Fatal(err)
	}
	s.SendDue(context.Background())
	if l := buf.String(); !strings.Contains(l, "a webhook attempt failed") || !strings.Contains(l, "connection reset by peer") || !strings.Contains(l, "next-attempt-in=10s") {
		t.Errorf("the failed attempt's log: %q", l)
	}
	if s.Pending("lan-down") != 1 {
		t.Fatal("a failed delivery left the queue")
	}
	buf.Reset()
	snd.ok, now = true, now.Add(10*time.Second)
	s.SendDue(context.Background())
	if l := buf.String(); !strings.Contains(l, "a webhook was delivered") || s.Pending("lan-down") != 0 {
		t.Errorf("delivered: %q, %d pending", l, s.Pending("lan-down"))
	}
}

// A condition naming a row by a name the API can't select by, a WireGuard peer's (keyed by its
// public key), reads the row the commit's check resolved, by its id: on the lab it read absent, and
// a handshake-age trigger never went active. The control: the same condition with no such row in
// the running config reads absent.
func TestConditionReadsTheResolvedRow(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	const peerID = "01J000000000000000000000P4"
	o := reg.Object("/interface/wireguard/peer")
	r := schema.NewRow(peerID, "")
	for k, v := range map[string]any{"name": "p4"} {
		val, err := o.Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatal(err)
		}
		r = r.With(k, val)
	}
	b := schema.EmptyConfig().Edit()
	b.Put("/interface/wireguard/peer", r)
	s, err := New(Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	cd := cond{Condition: tr.Condition{Object: "/interface/wireguard/peer/p4", Field: "last-handshake-age"}, path: "/interface/wireguard/peer", name: "p4"}
	core := statusCore{st: map[string]any{"last-handshake-age": 70}, cfg: b.Done(), sel: peerID}
	if got := s.read(context.Background(), core, cd); got.Absent || got.Value != "70" {
		t.Fatalf("by the resolved id: %+v", got)
	}
	core.cfg = schema.EmptyConfig()
	if got := s.read(context.Background(), core, cd); !got.Absent {
		t.Fatalf("with no such row: %+v", got)
	}
}

// routeCore answers the route view as the engine does: for the destination and table it is asked
// about, from a table of routes, and it counts what it was asked for.
type routeCore struct {
	statusCore
	routes  []map[string]any
	queries []map[string]string
	paths   []string
}

func (c *routeCore) ViewRows(_ context.Context, _ commit.Actor, path string, q map[string]string) ([]map[string]any, error) {
	c.queries = append(c.queries, q)
	c.paths = append(c.paths, path)
	var out []map[string]any
	for _, r := range c.routes {
		// Each family's view lists its own family's routes only.
		if fmt.Sprint(r["dst-address"]) != "" && ipfam.RoutePathFor(fmt.Sprint(r["dst-address"])) != path {
			continue
		}
		if (q["dst-address"] == "" || r["dst-address"] == q["dst-address"]) && (q["table"] == "" || r["table"] == q["table"]) {
			out = append(out, r)
		}
	}
	return out, nil
}

// A route condition reads the interface of the active route for its destination,
// asking the view for that destination and table only, never the whole table. IPv4 and IPv6; the
// controls are a route with a higher metric, which is not the active one, a route in another table,
// and a destination with no route, which reads absent.
func TestRouteConditionReadsTheActiveRoutesInterface(t *testing.T) {
	core := &routeCore{routes: []map[string]any{
		{"dst-address": "0.0.0.0/0", "table": "main", "active": true, "immediate-interface": "wan0"},
		{"dst-address": "0.0.0.0/0", "table": "main", "active": false, "immediate-interface": "wan1"},
		{"dst-address": "0.0.0.0/0", "table": "backup", "active": true, "immediate-interface": "wan2"},
		{"dst-address": "::/0", "table": "main", "active": true, "immediate-interface": "wan1"},
		{"dst-address": "203.0.113.0/24", "table": "main", "active": true, "immediate-interface": "lan0"},
	}}
	s, err := New(Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	read := func(dst, table string) string {
		t.Helper()
		cd := cond{path: ipfam.RoutePathFor(dst), dst: dst, table: table}
		cd.Object = cd.path
		r := s.read(context.Background(), core, cd)
		if r.Absent {
			return "absent"
		}
		return r.Value
	}
	for _, c := range []struct{ dst, table, want string }{
		{"0.0.0.0/0", "main", "wan0"},
		{"::/0", "main", "wan1"},
		{"0.0.0.0/0", "backup", "wan2"},
		{"198.51.100.0/24", "main", "absent"},
		{"2001:db8::/32", "main", "absent"},
	} {
		if got := read(c.dst, c.table); got != c.want {
			t.Errorf("%s in %s reads %q, want %q", c.dst, c.table, got, c.want)
		}
	}
	for _, q := range core.queries {
		if q["dst-address"] == "" || q["table"] == "" {
			t.Errorf("the whole route table was asked for: %v", q)
		}
	}
	// Each family is asked of its own table, and both were asked.
	for i, q := range core.queries {
		if want := ipfam.RoutePathFor(q["dst-address"]); core.paths[i] != want {
			t.Errorf("%s was asked of %s, want %s", q["dst-address"], core.paths[i], want)
		}
	}
	if !slices.Contains(core.paths, "/ip/route") || !slices.Contains(core.paths, "/ipv6/route") {
		t.Errorf("the tables asked: %v, want both", core.paths)
	}
}

// ROUTE-VIA-1. via-interface is true when the named interface is any next hop of the active route,
// and the negated form when it is none. IPv4 and IPv6 defaults; the controls are a single-hop route
// (read as before), a higher-metric route whose hop is not counted, an interface that is no hop, and a
// destination with no route (only the negated form is true).
func TestRouteConditionMatchesAnyNextHop(t *testing.T) {
	core := &routeCore{routes: []map[string]any{
		{"dst-address": "0.0.0.0/0", "table": "main", "active": true, "immediate-interface": "wan0", "hop-interfaces": []string{"wan0", "wan1"}},
		{"dst-address": "0.0.0.0/0", "table": "main", "active": false, "immediate-interface": "wan2", "hop-interfaces": []string{"wan2"}},
		{"dst-address": "::/0", "table": "main", "active": true, "immediate-interface": "wan0", "hop-interfaces": []string{"wan0", "wan1"}},
		{"dst-address": "203.0.113.0/24", "table": "main", "active": true, "immediate-interface": "lan0", "hop-interfaces": []string{"lan0"}},
	}}
	s, err := New(Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		dst, via string
		want     bool
	}{
		{"0.0.0.0/0", "wan0", true}, {"0.0.0.0/0", "wan1", true}, {"0.0.0.0/0", "wan2", false}, {"0.0.0.0/0", "wan3", false},
		{"0.0.0.0/0", "!wan0", false}, {"0.0.0.0/0", "!wan1", false}, {"0.0.0.0/0", "!wan2", true}, {"0.0.0.0/0", "!wan3", true},
		{"::/0", "wan0", true}, {"::/0", "wan1", true}, {"::/0", "wan2", false},
		{"::/0", "!wan0", false}, {"::/0", "!wan1", false}, {"::/0", "!wan2", true},
		{"203.0.113.0/24", "lan0", true}, {"203.0.113.0/24", "!lan0", false}, {"203.0.113.0/24", "wan0", false}, {"203.0.113.0/24", "!wan0", true},
		{"198.51.100.0/24", "wan0", false}, {"198.51.100.0/24", "!wan0", true},
		{"2001:db8::/32", "wan0", false}, {"2001:db8::/32", "!wan0", true},
	} {
		cd := cond{path: ipfam.RoutePathFor(c.dst), dst: c.dst, table: "main"}
		cd.Object, cd.State = cd.path, c.via
		if got := tr.Matches(cd.Condition, s.read(context.Background(), core, cd), false); got != c.want {
			t.Errorf("%s via-interface=%s is %v, want %v", c.dst, c.via, got, c.want)
		}
	}
}

// errCore answers RowStatus with a fixed error or a status that carries a removed field.
type errCore struct {
	statusCore
	err error
}

func (c errCore) RowStatus(context.Context, commit.Actor, string, string) (map[string]any, error) {
	return c.st, c.err
}

// A-4033: a status that could not be read, and a field the core removed for not fitting its type, are
// held (Unread), and a row that is not there is absent. The control is the last case.
func TestAnUnreadStatusIsHeldAndANotFoundRowIsAbsent(t *testing.T) {
	s, err := New(Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	cd := cond{Condition: tr.Condition{Object: "/routing/rpki/cache1", Field: "state"}, path: "/routing/rpki", name: "cache1"}
	ctx := context.Background()
	if r := s.read(ctx, errCore{err: errors.New("the daemon did not answer")}, cd); r.Unread == "" || r.Absent {
		t.Errorf("a failed read: %+v", r)
	}
	if r := s.read(ctx, errCore{st: map[string]any{"status-faults": []string{"state"}}}, cd); r.Unread == "" || r.Absent {
		t.Errorf("a value removed for not fitting its type: %+v", r)
	}
	if r := s.read(ctx, errCore{st: map[string]any{"status-faults": []string{"other"}}}, cd); !r.Absent || r.Unread != "" {
		t.Errorf("a field that is just not there: %+v", r)
	}
	nf := &commit.Error{Kind: commit.ErrNotFound}
	if r := s.read(ctx, errCore{err: nf}, cd); !r.Absent || r.Unread != "" {
		t.Errorf("a row that is not there: %+v", r)
	}
	if r := s.read(ctx, errCore{st: map[string]any{"state": "up"}}, cd); r.Absent || r.Unread != "" || r.Value != "up" {
		t.Errorf("a value that was read: %+v", r)
	}
}
