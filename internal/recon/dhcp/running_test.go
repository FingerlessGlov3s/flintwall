package dhcp

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/wan"
	"flintwall.org/flintwall/internal/wan/hook"
)

// runProc is dhcpcd as pid files: Start writes one, Stop removes it, as Actual reads them.
type runProc struct {
	Proc
	dir string
}

func (p runProc) pid(key string) string {
	return filepath.Join(p.dir, "dhcpcd-"+strings.ReplaceAll(key, "/", "-")+".pid")
}
func (p runProc) Running(key string) (int, bool) {
	_, err := os.Stat(p.pid(key))
	return 100, err == nil
}
func (p runProc) Start(in Instance) error   { return os.WriteFile(p.pid(in.Key), []byte("100"), 0o600) }
func (p runProc) Stop(key string) error     { os.Remove(p.pid(key)); return nil }
func (p runProc) HasIface(string) bool      { return true }
func (p runProc) IfIndex(string) int        { return 1 }
func (p runProc) StartedOn(string) int      { return 1 }
func (p runProc) WriteDUID(string) error    { return nil }
func (p runProc) ReadDUID() string          { return "" }
func (p runProc) Quiet(string)              {}
func (p runProc) Defaults() map[string]bool { return nil }

type runRig struct {
	s    *Subsystem
	rt   *wan.Runtime
	sink *expiringSink
	now  time.Time
	reg  *schema.Registry
}

func newRunRig(t *testing.T) *runRig {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir, err := store.OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &runRig{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC), reg: effective(t, nil).Registry}
	r.rt = wan.New(r.reg, log, func() time.Time { return r.now })
	cl, err := NewClients(r.rt, dir, log)
	if err != nil {
		t.Fatal(err)
	}
	r.rt.Add(cl)
	run := t.TempDir()
	r.sink = &expiringSink{now: func() time.Time { return r.now }, entries: map[string]time.Time{}}
	r.s = &Subsystem{o: Options{Paths: Paths{RunDir: run}}, rt: r.rt, Clients: cl, proc: runProc{dir: run}, aliases: r.sink}
	return r
}

// cfg is a config of DHCP client rows; held names the interfaces whose row a trigger holds off.
func (r *runRig) cfg(t *testing.T, v4, v6 []map[string]any, held ...string) *schema.Effective {
	t.Helper()
	e := effective(t, map[string][]map[string]any{"/ip/dhcp-client": v4, "/ipv6/dhcp-client": v6,
		"/ipv6/pool": {{"name": "isp"}, {"name": "isp2"}}})
	if len(held) == 0 {
		return e
	}
	e.Managed = schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{}}
	for _, path := range []string{"/ip/dhcp-client", "/ipv6/dhcp-client"} {
		yes, err := r.reg.Object(path).Field("disabled").Type.Normalize(true)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range e.Rows(path) {
			for _, h := range held {
				if row.Get("interface").Str() == h {
					e.Managed.Fields[schema.RowKey{Path: path, ID: row.ID}] = map[string]schema.LayerValue{"disabled": {Value: yes, Owner: "trigger"}}
				}
			}
		}
	}
	return e
}

// apply is a pass: the build, then the plan against what runs, then the apply.
func (r *runRig) apply(t *testing.T, e *schema.Effective) []string {
	t.Helper()
	d, err := r.s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	a, err := r.s.Actual(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ops := r.s.Plan(d, a)
	if err := r.s.Apply(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, op := range ops {
		kinds = append(kinds, op.Kind+" "+op.Object)
	}
	return kinds
}

func env4(addr string) map[string]string {
	return map[string]string{"reason": "BOUND", "protocol": "dhcp", "new_ip_address": addr, "new_subnet_cidr": "24",
		"new_routers": strings.TrimSuffix(addr, "100") + "1", "new_dhcp_lease_time": "86400"}
}

func (r *runRig) leased(key string) bool {
	s, _ := r.s.Clients.Snapshot(key)
	return s.L4 != nil || s.L6 != nil
}

func (r *runRig) own(a string) bool {
	r.s.Clients.mu.Lock()
	defer r.s.Clients.mu.Unlock()
	for _, p := range r.s.Clients.ownPrefixes(schema.EmptyConfig(), r.now) {
		if p.Contains(netip.MustParseAddr(a)) {
			return true
		}
	}
	return false
}

// A-3612: the dynamic layer built for a config that is not the running one (a dry run, a
// lockout check, a view) in which the running client is removed, disabled or held leaves its lease on
// record: the layer for the running config built after it is the one built before it, address and
// default route, IPv4 and IPv6 with the delegation. The control is the running layer itself, which
// holds both addresses, and the pools, which still have the delegation.
func TestALayerForACandidateLeavesTheRunningLease(t *testing.T) {
	r := newRunRig(t)
	v4 := []map[string]any{{"interface": "wan0"}}
	v6 := []map[string]any{{"interface": "wan1", "pool-name": "isp"}}
	running := r.cfg(t, v4, v6)
	r.s.Clients.Hook(hook.Message{Owner: Key("wan0", 4), Env: env4("192.0.2.100")})
	r.s.Clients.Hook(hook.Message{Owner: Key("wan1", 6), Env: reply6("2001:db8:ff::10", "2001:db8:100::", 56)})

	before := r.rt.Layer(running.Config, nil, true)
	text := layerText(before)
	for _, want := range []string{"192.0.2.100/24", `192.0.2.1%wan0`, "2001:db8:100::/56"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the control: the running layer has no %s:\n%s", want, text)
		}
	}
	for name, cand := range map[string]*schema.Effective{
		"removed":  r.cfg(t, nil, nil),
		"disabled": r.cfg(t, []map[string]any{{"interface": "wan0", "disabled": true}}, []map[string]any{{"interface": "wan1", "pool-name": "isp", "disabled": true}}),
		"held":     r.cfg(t, v4, v6, "wan0", "wan1"),
	} {
		got := r.rt.Layer(cand.HeldConfig(), nil, false)
		if strings.Contains(layerText(got), "192.0.2.100") {
			t.Errorf("%s: the candidate's own layer has the lease of a client it does not run", name)
		}
		if _, err := r.s.Desired(cand); err != nil {
			t.Fatal(err)
		}
		after := r.rt.Layer(running.Config, nil, true)
		if !reflect.DeepEqual(before, after) {
			t.Errorf("%s: the running layer changed after a build for a candidate:\nbefore\n%s\nafter\n%s", name, text, layerText(after))
		}
		for _, k := range []string{Key("wan0", 4), Key("wan1", 6)} {
			if !r.leased(k) {
				t.Errorf("%s: %s lost its lease to a build for a candidate", name, k)
			}
		}
		if p := r.rt.Pools(running.Config)["isp"]; p.Prefix != netip.MustParsePrefix("2001:db8:100::/56") {
			t.Errorf("%s: the pool lost its delegation: %+v", name, p)
		}
	}
}

// A-3612: a candidate that adds an address inside the delegation sees the delegation refused, in its own
// pools; the delegation on record stays. The control: the same config as the running one's build drops it.
func TestACandidatesOverlapDoesNotTakeTheDelegation(t *testing.T) {
	r := newRunRig(t)
	v6 := []map[string]any{{"interface": "wan1", "pool-name": "isp"}}
	running := r.cfg(t, nil, v6)
	over := effective(t, map[string][]map[string]any{"/ipv6/dhcp-client": v6, "/ipv6/pool": {{"name": "isp"}},
		"/ipv6/address": {{"address": "2001:db8:100:5::1/64", "interface": "ether2"}}})
	r.s.Clients.Hook(hook.Message{Owner: Key("wan1", 6), Env: reply6("", "2001:db8:100::", 56)})
	want := netip.MustParsePrefix("2001:db8:100::/56")

	if p := wan.PoolsFor(over.Config, []wan.Feeder{r.s.Clients}, r.now, false)["isp"]; p.Prefix.IsValid() {
		t.Errorf("the candidate's own pools have a delegation its address overlaps: %+v", p)
	}
	if p := r.rt.Pools(running.Config)["isp"]; p.Prefix != want {
		t.Fatalf("a candidate's overlap took the running delegation: %+v", p)
	}
	r.rt.Layer(over.Config, nil, false)
	if p := r.rt.Pools(running.Config)["isp"]; p.Prefix != want {
		t.Fatalf("a candidate's layer took the running delegation: %+v", p)
	}
	// The control: built as the running config, the overlap drops it.
	r.rt.Layer(over.Config, nil, true)
	if p := r.rt.Pools(running.Config)["isp"]; p.Prefix.IsValid() {
		t.Errorf("the control: the running config's overlap left the delegation: %+v", p)
	}
}

// A-3612: the lease of a removed or disabled client is dropped by the apply that stops
// its dhcpcd, its history row ending with the reason, IPv4 and IPv6; a client held by a trigger is
// stopped and keeps its lease; a client still enabled beside them keeps its lease and its open row; a
// client with a lease on record and no dhcpcd running is dropped by the apply too. A dry run of the same
// change (a build that is not the running one, planned and not applied) drops nothing.
func TestARemovedClientsLeaseIsDroppedByTheApply(t *testing.T) {
	r := newRunRig(t)
	on4 := []map[string]any{{"interface": "wan0"}, {"interface": "wan2"}, {"interface": "wan4"}}
	on6 := []map[string]any{{"interface": "wan1", "pool-name": "isp"}, {"interface": "wan3", "pool-name": "isp2"}}
	first := r.cfg(t, on4, on6)
	first.Running = true
	if ops := r.apply(t, first); len(ops) != 5 {
		t.Fatalf("the first pass: %v", ops)
	}
	r.s.Clients.Hook(hook.Message{Owner: Key("wan0", 4), Env: env4("192.0.2.100")})
	r.s.Clients.Hook(hook.Message{Owner: Key("wan2", 4), Env: env4("198.51.100.100")})
	r.s.Clients.Hook(hook.Message{Owner: Key("wan4", 4), Env: env4("203.0.113.100")})
	r.s.Clients.Hook(hook.Message{Owner: Key("wan1", 6), Env: reply6("2001:db8:ff::10", "2001:db8:100::", 56)})
	r.s.Clients.Hook(hook.Message{Owner: Key("wan3", 6), Env: reply6("2001:db8:ee::10", "2001:db8:200::", 56)})
	// A lease on record for a client whose dhcpcd is not running (its interface went).
	r.s.Clients.Hook(hook.Message{Owner: Key("wan9", 6), Env: reply6("2001:db8:99::10", "", 0)})

	// wan0 removed, wan1 disabled, wan4 held by a trigger; wan2 and wan3 stay; wan9 has no row.
	next := r.cfg(t, on4[1:], []map[string]any{{"interface": "wan1", "pool-name": "isp", "disabled": true}, on6[1]}, "wan4")
	dry, err := r.s.Desired(next)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := r.s.Actual(context.Background())
	if len(r.s.Plan(dry, a)) == 0 {
		t.Fatal("the dry run plans nothing")
	}
	for _, k := range []string{Key("wan0", 4), Key("wan1", 6), Key("wan4", 4), Key("wan9", 6)} {
		if !r.leased(k) {
			t.Errorf("a dry run's plan dropped %s's lease", k)
		}
	}

	next.Running = true
	ops := r.apply(t, next)
	t.Logf("applied: %v", ops)
	for _, k := range []string{Key("wan0", 4), Key("wan1", 6), Key("wan9", 6)} {
		if r.leased(k) {
			t.Errorf("%s keeps its lease after the apply that removed or disabled it", k)
		}
	}
	for _, a := range []string{"192.0.2.100", "2001:db8:ff::10", "2001:db8:99::10"} {
		if r.own(a) {
			t.Errorf("%s still counts as the box's own after its client went", a)
		}
	}
	for _, k := range []string{Key("wan2", 4), Key("wan3", 6), Key("wan4", 4)} {
		if !r.leased(k) {
			t.Errorf("%s lost its lease (enabled, or held: kept until its own end)", k)
		}
	}
	if _, on := r.s.proc.Running(Key("wan4", 4)); !on {
		// stopped, as a held client is
	} else {
		t.Error("the held client's dhcpcd still runs")
	}
	h4, h6 := r.s.Clients.Histories()
	open := map[string]bool{}
	for _, h := range h4 {
		open[h.Interface] = h.Ended.IsZero()
		if h.Interface == "wan0" && h.EndReason == "" {
			t.Error("the removed client's history row ended with no reason")
		}
	}
	for _, h := range h6 {
		open[h.Interface] = h.Ended.IsZero()
	}
	if open["wan0"] || open["wan1"] || !open["wan2"] || !open["wan3"] || !open["wan4"] {
		t.Errorf("open history rows: %v (want wan0 and wan1 ended; wan2, wan3 and the held wan4 open)", open)
	}
}

// A-4002: a dry run, or a commit refused before its apply, builds Desired for a candidate; the
// loop that keeps each delegated prefix in its aliases keeps following the running config. A candidate
// that names another alias, and one without the client, leave the entry where it is. The control: the
// same change built as the running config moves it. IPv6 only: an IPv4 lease joins no alias.
func TestADryRunDoesNotMoveADelegatedPrefix(t *testing.T) {
	r := newRunRig(t)
	in := func(alias string) []map[string]any {
		return []map[string]any{{"interface": "wan0", "pool-name": "isp", "prefix-aliases": []any{alias}}}
	}
	running := r.cfg(t, nil, in("delegated"))
	running.Running = true
	if _, err := r.s.Desired(running); err != nil {
		t.Fatal(err)
	}
	r.s.Clients.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("2001:db8:ff::5", "2001:db8:100::", 56)})
	r.s.syncAliases(r.now)
	want := "/ipv6/dhcp-client wan0|delegated|2001:db8:100::/56"
	if got := strings.Join(r.sink.live(), ","); got != want {
		t.Fatalf("the control: after the bind the aliases hold %q, want %q", got, want)
	}
	for name, cand := range map[string]*schema.Effective{"another alias": r.cfg(t, nil, in("other")), "no client": r.cfg(t, nil, nil)} {
		if _, err := r.s.Desired(cand); err != nil {
			t.Fatal(err)
		}
		r.s.syncAliases(r.now)
		if got := strings.Join(r.sink.live(), ","); got != want {
			t.Errorf("%s: a candidate's build moved the delegated prefix: %q, want %q", name, got, want)
		}
	}
	moved := r.cfg(t, nil, in("other"))
	moved.Running = true
	if _, err := r.s.Desired(moved); err != nil {
		t.Fatal(err)
	}
	r.s.syncAliases(r.now)
	if got := strings.Join(r.sink.live(), ","); got != "/ipv6/dhcp-client wan0|other|2001:db8:100::/56" {
		t.Errorf("the control: the running config's change did not move it: %q", got)
	}
}

func layerText(l schema.Layer) string {
	var out []string
	for k, r := range l.Rows {
		var f []string
		for _, n := range r.Names() {
			f = append(f, n+"="+r.Get(n).String())
		}
		out = append(out, k.Path+" "+k.ID+": "+strings.Join(f, " "))
	}
	for k, fs := range l.Fields {
		for n, v := range fs {
			out = append(out, k.Path+" "+k.ID+" "+n+"="+v.Value.String())
		}
	}
	return strings.Join(out, "\n")
}
