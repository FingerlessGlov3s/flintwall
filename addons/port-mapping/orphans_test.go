package main

import (
	"context"
	"flintwall.org/flintwall/sdk/addon"
	sdkfake "flintwall.org/flintwall/sdk/addon/fake"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/addons/port-mapping/table"
)

// A-2490: the box can hold entries of the addon's that no instance does, such as after its state
// file went. Reconcile withdraws those and leaves what an instance holds, for both families: an IPv4
// mapping and an IPv6 pinhole its instance published are the controls and must stay, and the
// orphans of each family go. It runs at start, not at every pass, and again when the event
// connection has dropped; a refused withdraw leaves it due.
func TestOrphanedEntriesAreWithdrawn(t *testing.T) {
	f, m, _ := setupActive(t)
	ctx := context.Background()
	f.Kernel[addr6Path] = append(f.Kernel[addr6Path], map[string]any{"address": "2001:db8:1::1/64", "interface": "lo"})
	f.Rows[instancePath][0]["ipv6-pinholes"] = true
	body := func(proto string, port int, to string) map[string]any {
		return map[string]any{"map": "PM1", "protocol": proto, "external-port": float64(port), "to-address": to}
	}
	// Entries from before: nothing in any instance holds them.
	f.Published[entryPath+"/lost4"] = body("tcp", 7000, "192.0.2.50")
	f.Published[entryPath+"/lost6"] = body("tcp", 7001, "2001:db8:1::50")
	// Another path's row is never touched.
	f.Published["/firewall/other/keep"] = map[string]any{"x": 1}

	if err := m.pass(ctx); err != nil {
		t.Fatal(err)
	}
	if len(entries(f)) != 0 {
		t.Fatalf("at start the orphans stayed: %v", entries(f))
	}
	if _, ok := f.Published["/firewall/other/keep"]; !ok {
		t.Fatal("a row under another path was withdrawn")
	}
	if m.reconcileDue.Load() {
		t.Fatal("still due after a clean reconcile")
	}

	// The controls: what an instance publishes is held and stays.
	in := m.instances["I1"].in
	for _, rq := range []table.Request{
		{Proto: "tcp", Source: netip.MustParseAddr("127.0.0.1"), Internal: netip.MustParseAddr("127.0.0.1"), InternalPort: 6881, SuggestedExternal: 6881, Lifetime: time.Hour},
		{Proto: "tcp", Source: netip.MustParseAddr("2001:db8:1::20"), Internal: netip.MustParseAddr("2001:db8:1::20"), InternalPort: 6882, SuggestedExternal: 6882, Lifetime: time.Hour},
	} {
		if _, c := in.Map(rq); c != table.OK {
			t.Fatalf("map %v: code %v", rq.Internal, c)
		}
	}
	if len(entries(f)) != 2 {
		t.Fatalf("the controls didn't publish: %v", entries(f))
	}

	// An orphan appearing later waits for the next reconcile: the pass alone doesn't look.
	f.Published[entryPath+"/late4"] = body("udp", 7002, "192.0.2.51")
	f.Published[entryPath+"/late6"] = body("udp", 7003, "2001:db8:1::51")
	m.pass(ctx)
	if len(entries(f)) != 4 {
		t.Fatalf("a pass withdrew entries with no reconcile due: %d", len(entries(f)))
	}
	// The connection dropped: due again, but the box refuses the withdraw, so it stays due.
	m.reconcileDue.Store(true)
	f.Refuse = 503
	m.pass(ctx)
	if !m.reconcileDue.Load() || len(entries(f)) != 4 {
		t.Fatalf("a refused withdraw: due=%v entries=%d", m.reconcileDue.Load(), len(entries(f)))
	}
	m.pass(ctx)
	if m.reconcileDue.Load() {
		t.Fatal("still due after the retry")
	}
	left := entries(f)
	if len(left) != 2 {
		t.Fatalf("after the reconcile: %v", left)
	}
	for _, e := range left {
		if p := e["external-port"]; p != float64(6881) && p != float64(6882) {
			t.Errorf("an orphan stayed: %v", e)
		}
	}
	if st := f.Statuses; len(st) == 0 {
		t.Error("no status reported")
	}
}

// A-2490: when the event connection drops, as when the core restarts, the next pass checks the box's
// list again. The addon holds the connection through watch; the fake closes it from its end.
func TestReconcileIsDueAfterTheConnectionDrops(t *testing.T) {
	f, m, _ := setupActive(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	if err := m.pass(ctx); err != nil {
		t.Fatal(err)
	}
	if m.reconcileDue.Load() {
		t.Fatal("still due after the first pass")
	}
	go m.watch(ctx)
	wait := func(what string, ok func() bool) {
		t.Helper()
		for i := 0; i < 200; i++ {
			if ok() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out: %s", what)
	}
	wait("the event connection", f.Connected)
	if m.reconcileDue.Load() {
		t.Fatal("due while connected")
	}
	f.Published[entryPath+"/lost"] = map[string]any{"map": "PM1", "protocol": "tcp", "external-port": float64(7000), "to-address": "192.0.2.50"}
	f.DropConnection()
	wait("reconcile due after the drop", m.reconcileDue.Load)
	wait("the poke", func() bool { return len(m.poke) > 0 })
	if err := m.pass(ctx); err != nil {
		t.Fatal(err)
	}
	if len(entries(f)) != 0 || m.reconcileDue.Load() {
		t.Fatalf("after the reconnect: %d entries, due=%v", len(entries(f)), m.reconcileDue.Load())
	}
}

// A publish the addon gave up on (the box answered after the client's timeout, or the answer was
// lost) may still land: the mapping is refused and forgotten, so the entry is an orphan. The next
// passes look at the box's list for a while and withdraw it. Controls: a publish that
// succeeds is held and stays, and with no failed publish nothing is looked at after the first pass.
func TestUnansweredPublishIsReconciled(t *testing.T) {
	f := sdkfake.New()
	f.Rows[instancePath] = []map[string]any{{"id": "I1", "name": "lan", "port-map": "PM1", "wan": "wan0", "interfaces": []any{"lo"}}}
	f.Rows[rulePath] = []map[string]any{}
	f.Rows[wgPath] = []map[string]any{}
	f.Kernel[addrPath] = []map[string]any{{"address": "127.0.0.1/8", "interface": "lo"}, {"address": "203.0.113.1/24", "interface": "wan0"}}
	f.PublishAt[entryPath] = "map=PM1"
	lose := false
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if lose && r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/rest/managed") {
			f.ServeHTTP(httptest.NewRecorder(), r) // applied, and the answer never reaches the addon
			http.Error(w, "timed out", http.StatusGatewayTimeout)
			return
		}
		f.ServeHTTP(w, r)
	}))
	defer api.Close()
	m := newManager(addon.NewHTTP(http.DefaultClient, api.URL), t.TempDir(), freePort(t))
	defer m.srv.close()
	sayRole(m, "active")
	<-m.poke
	clock := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	m.now = func() time.Time { return clock }
	ctx := context.Background()
	if err := m.pass(ctx); err != nil {
		t.Fatal(err)
	}
	in := m.instances["I1"].in
	req := func(port uint16) table.Request {
		return table.Request{Proto: "tcp", Source: netip.MustParseAddr("127.0.0.1"), Internal: netip.MustParseAddr("127.0.0.1"), InternalPort: port, SuggestedExternal: port, Lifetime: time.Hour}
	}
	if _, c := in.Map(req(6881)); c != table.OK || len(entries(f)) != 1 {
		t.Fatalf("control: code %v, %d entries", c, len(entries(f)))
	}
	m.pass(ctx)
	if m.reconcileDue.Load() {
		t.Fatal("due after a publish that was answered")
	}
	lose = true
	if _, c := in.Map(req(6882)); c == table.OK {
		t.Fatal("an unanswered publish was reported as made")
	}
	lose = false
	if len(entries(f)) != 2 || !m.reconcileDue.Load() {
		t.Fatalf("%d entries, due=%v", len(entries(f)), m.reconcileDue.Load())
	}
	m.pass(ctx)
	if len(entries(f)) != 1 || entries(f)[0]["external-port"] != float64(6881) {
		t.Fatalf("the orphan stayed or the held entry went: %v", entries(f))
	}
	if !m.reconcileDue.Load() {
		t.Fatal("a late apply is not looked for any more")
	}
	clock = clock.Add(recheckFor + time.Second)
	m.pass(ctx)
	if m.reconcileDue.Load() {
		t.Fatal("still due after the recheck window")
	}
}
