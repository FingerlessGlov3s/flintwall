package dhcpd

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// The scans the index replaced, kept as the independent expected result: each reads every row of
// the config for the one lease it is asked about.
func staticForScan(e *schema.Effective, l Lease) []schema.EffRow {
	var out []schema.EffRow
	path := dhcpsrv.LeasePath
	if l.Family == 6 {
		path = dhcpsrv.Lease6Path
	}
	for _, r := range enabledRows(e.Rows(path)) {
		if r.Get("server").Str() != l.Server {
			continue
		}
		switch {
		case l.Family == 4 && r.Get("mac-address").Str() != "" && r.Get("mac-address").Str() == l.MAC,
			l.Family == 4 && r.Get("client-id").Str() != "" && r.Get("client-id").Str() == l.ClientID,
			l.Family == 4 && r.Get("agent-circuit-id").Str() != "" && hex.EncodeToString([]byte(r.Get("agent-circuit-id").Str())) == l.CircuitID,
			l.Family == 6 && r.Get("duid").Str() != "" && r.Get("duid").Str() == l.DUID,
			l.Family == 6 && r.Get("mac-address").Str() != "" && r.Get("mac-address").Str() == l.MAC:
			out = append(out, r)
		}
	}
	return out
}

func serverOnScan(e *schema.Effective, l Lease) bool {
	path := dhcpsrv.ServerPath
	if l.Family == 6 {
		path = dhcpsrv.Server6Path
	}
	for _, r := range enabledRows(e.Rows(path)) {
		if r.Get("name").Str() == l.Server {
			return true
		}
	}
	return false
}

// followAliasesScan is the alias pass as it was before the index: the entries it asks the sink
// for, with how long each should last.
func followAliasesScan(e *schema.Effective, leases []Lease) map[string]time.Duration {
	servers := map[string]schema.EffRow{}
	for _, path := range []string{dhcpsrv.ServerPath, dhcpsrv.Server6Path} {
		for _, r := range e.Rows(path) {
			servers[path+"/"+r.Get("name").Str()] = r
		}
	}
	want := map[string]time.Duration{}
	for _, l := range leases {
		if l.State != "bound" {
			continue
		}
		path := dhcpsrv.ServerPath
		if l.Family == 6 {
			path = dhcpsrv.Server6Path
		}
		srv, ok := servers[path+"/"+l.Server]
		if !ok {
			continue
		}
		left := time.Until(l.Expires())
		if l.Expires().IsZero() {
			left = 0
		} else {
			left += time.Duration(l.Valid/8) * time.Second
		}
		owner := fmt.Sprintf("dhcp-lease:%d:%s", l.Family, l.Server)
		for _, a := range strs(srv.Get("aliases")) {
			want[a+"|"+l.Address+"|"+owner] = left
		}
		for _, sl := range staticForScan(e, l) {
			for _, a := range strs(sl.Get("aliases")) {
				want[a+"|"+l.Address+"|"+owner] = left
			}
		}
	}
	for _, sl := range enabledRows(e.Rows(dhcpsrv.LeasePath)) {
		if sl.Get("alias-mode").Str() == "always" && sl.Get("address").Str() != "" {
			for _, a := range strs(sl.Get("aliases")) {
				want[a+"|"+sl.Get("address").Str()+"|dhcp-lease:4:"+sl.Get("server").Str()] = 0
			}
		}
	}
	return want
}

// mixedEffective is a small config built to be awkward: servers on and off, static leases that
// match a lease by one identifier, by two at once, by none, on another server, disabled, and with
// the identifier left empty.
func mixedEffective(t *testing.T) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	cb := schema.EmptyConfig().Edit()
	n := 0
	put := func(path string, f map[string]any) {
		o := reg.Object(path)
		n++
		r := schema.NewRow(fmt.Sprintf("01J%023d", n), "")
		for k, v := range f {
			fd := o.Field(k)
			if fd == nil {
				t.Fatalf("%s has no field %s", path, k)
			}
			if ss, ok := v.([]string); ok {
				as := make([]any, len(ss))
				for i, s := range ss {
					as[i] = s
				}
				v = as
			}
			val, err := fd.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", path, k, v, err)
			}
			r = r.With(k, val)
		}
		cb.Put(path, r)
	}
	put(dhcpsrv.ServerPath, map[string]any{"name": "lan", "interface": "vlan10", "aliases": []string{"lanhosts"}})
	put(dhcpsrv.ServerPath, map[string]any{"name": "guest", "interface": "vlan11"})
	put(dhcpsrv.ServerPath, map[string]any{"name": "off", "interface": "vlan12", "disabled": true, "aliases": []string{"offhosts"}})
	put(dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "vlan10", "addresses": true, "aliases": []string{"lanhosts6"}})
	put(dhcpsrv.Server6Path, map[string]any{"name": "off6", "interface": "vlan12", "addresses": true, "disabled": true})
	// IPv4 static leases.
	put(dhcpsrv.LeasePath, map[string]any{"server": "lan", "address": "192.0.2.10", "mac-address": "02:00:00:00:00:01", "aliases": []string{"byname"}})
	put(dhcpsrv.LeasePath, map[string]any{"server": "lan", "address": "192.0.2.11", "client-id": "01:02:00:00:00:00:02", "aliases": []string{"byid"}})
	put(dhcpsrv.LeasePath, map[string]any{"server": "lan", "address": "192.0.2.12", "agent-circuit-id": "eth1", "aliases": []string{"bycircuit"}})
	// matches the lease below by MAC and by client-id: one row, listed once
	put(dhcpsrv.LeasePath, map[string]any{"server": "lan", "address": "192.0.2.13", "mac-address": "02:00:00:00:00:04", "client-id": "01:02:00:00:00:00:04", "aliases": []string{"both"}})
	put(dhcpsrv.LeasePath, map[string]any{"server": "guest", "address": "198.51.100.10", "mac-address": "02:00:00:00:00:01", "aliases": []string{"otherserver"}})
	put(dhcpsrv.LeasePath, map[string]any{"server": "lan", "address": "192.0.2.14", "mac-address": "02:00:00:00:00:05", "disabled": true, "aliases": []string{"disabledrow"}})
	put(dhcpsrv.LeasePath, map[string]any{"server": "lan", "address": "192.0.2.15", "mac-address": "02:00:00:00:00:06", "alias-mode": "always", "aliases": []string{"always"}})
	// IPv6 static leases.
	put(dhcpsrv.Lease6Path, map[string]any{"server": "lan6", "address": "::10", "duid": "00:01:00:01:aa:bb:cc:dd:02:00:00:00:00:01", "aliases": []string{"d6"}})
	put(dhcpsrv.Lease6Path, map[string]any{"server": "lan6", "address": "::11", "mac-address": "02:00:00:00:00:02", "aliases": []string{"m6"}})
	put(dhcpsrv.Lease6Path, map[string]any{"server": "off6", "address": "::12", "mac-address": "02:00:00:00:00:02", "aliases": []string{"off6row"}})
	return &schema.Effective{Registry: reg, Config: cb.Done()}
}

func mixedLeases() []Lease {
	var out []Lease
	far := time.Now().Add(time.Hour)
	mk := func(l Lease) {
		l.State, l.Valid, l.CLTT = "bound", 3600, far.Add(-time.Hour)
		out = append(out, l)
	}
	for _, srv := range []string{"lan", "guest", "off", "nobody", ""} {
		for i, c := range []struct{ mac, cid, circ string }{
			{"02:00:00:00:00:01", "", ""}, {"02:00:00:00:00:02", "01:02:00:00:00:00:02", ""}, {"", "", "65746831"},
			{"02:00:00:00:00:04", "01:02:00:00:00:00:04", ""}, {"02:00:00:00:00:04", "", ""}, {"", "01:02:00:00:00:00:04", ""},
			{"02:00:00:00:00:05", "", ""}, {"02:00:00:00:00:06", "", ""}, {"02:00:00:00:00:99", "", ""}, {"", "", ""},
		} {
			mk(Lease{Family: 4, Address: fmt.Sprintf("192.0.2.%d", 100+i), Type: "address", Server: srv, MAC: c.mac, ClientID: c.cid, CircuitID: c.circ})
		}
	}
	for _, srv := range []string{"lan6", "off6", "nobody", ""} {
		for i, c := range []struct{ mac, duid string }{
			{"", "00:01:00:01:aa:bb:cc:dd:02:00:00:00:00:01"}, {"02:00:00:00:00:02", ""}, {"02:00:00:00:00:02", "00:01:00:01:aa:bb:cc:dd:02:00:00:00:00:01"},
			{"02:00:00:00:00:77", "00:01:00:01:aa:bb:cc:dd:ff"}, {"", ""},
		} {
			mk(Lease{Family: 6, Address: fmt.Sprintf("2001:db8::%x", 0x100+i), Type: "address", Server: srv, MAC: c.mac, DUID: c.duid})
		}
	}
	return out
}

func ids(rows []schema.EffRow) []string {
	var out []string
	for _, r := range rows {
		out = append(out, r.ID)
	}
	return out
}

// The index finds the static leases a lease comes from, and the servers that are on, as reading
// every row for each lease did, for IPv4 and IPv6 leases, in the same order. The leases are
// built to hit every way a row can match or not; the counts below are the controls.
func TestStaticIndexMatchesTheScan(t *testing.T) {
	e := mixedEffective(t)
	idx := buildStaticIndex(e)
	matched := map[int]int{}
	on, off := 0, 0
	for _, l := range mixedLeases() {
		want, got := ids(staticForScan(e, l)), ids(idx.staticFor(l))
		if !slices.Equal(want, got) {
			t.Errorf("%+v: scan %v, index %v", l, want, got)
		}
		matched[len(want)]++
		if w, g := serverOnScan(e, l), idx.serverOn(l); w != g {
			t.Errorf("%+v: server on: scan %v, index %v", l, w, g)
		}
		if serverOnScan(e, l) {
			on++
		} else {
			off++
		}
	}
	// Controls: leases with none, one and two rows exist, so the comparison is not of empty lists.
	if matched[0] == 0 || matched[1] == 0 || matched[2] == 0 || on == 0 || off == 0 {
		t.Errorf("the test leases do not cover the cases: rows matched %v, servers on %d off %d", matched, on, off)
	}
}

// The alias pass asks for the same entries, for the same time, as the scan did.
func TestFollowAliasesMatchesTheScan(t *testing.T) {
	e := mixedEffective(t)
	leases := mixedLeases()
	s := &Subsystem{aliasEntries: map[string]bool{}}
	sink := &countSink{}
	s.followAliases(e, leases, sink)
	want := followAliasesScan(e, leases)
	if len(want) < 10 {
		t.Fatalf("the expected set is too small to mean anything: %v", want)
	}
	if len(sink.entries) != len(want) {
		t.Errorf("entries: got %d, want %d", len(sink.entries), len(want))
	}
	for k, w := range want {
		g, ok := sink.entries[k]
		if !ok {
			t.Errorf("missing %s", k)
			continue
		}
		if d := g - w; d > 2*time.Second || d < -2*time.Second {
			t.Errorf("%s lasts %v, want %v", k, g, w)
		}
	}
	for k := range sink.entries {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected %s", k)
		}
	}
	// Controls: the always-on entry is there, and a disabled static lease's alias is not. (A disabled
	// server's own aliases still apply to its leases, as they did before the index.)
	if _, ok := want["always|192.0.2.15|dhcp-lease:4:lan"]; !ok {
		t.Error("the always entry is not in the expected set")
	}
	for k := range want {
		if strings.HasPrefix(k, "disabledrow|") {
			t.Errorf("%s is in the expected set, but its row is off", k)
		}
	}
}

// The alias pass at a scale the scan could not do in a test: the index and the scan agree on the
// generated config of the benchmarks, and the lease table is its own source of leases.
func TestFollowAliasesMatchesTheScanAtScale(t *testing.T) {
	e := scaleEffective(t, 300)
	tb, _ := scaleTable(t, 3000)
	leases := tb.All()
	s := &Subsystem{aliasEntries: map[string]bool{}}
	sink := &countSink{}
	s.followAliases(e, leases, sink)
	want := followAliasesScan(e, leases)
	if len(want) < 500 {
		t.Fatalf("expected set too small: %d", len(want))
	}
	if len(sink.entries) != len(want) {
		t.Fatalf("entries: got %d, want %d", len(sink.entries), len(want))
	}
	for k := range want {
		if _, ok := sink.entries[k]; !ok {
			t.Fatalf("missing %s", k)
		}
	}
}

// --- the lease table

func keysOf(ls []Lease) []string {
	var out []string
	for _, l := range ls {
		out = append(out, fmt.Sprintf("%d/%s", l.Family, l.Address))
	}
	return out
}

// All is in key order, as the strings sort, for both families, and follows every change.
func TestTableAllFollowsChanges(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	tb := newLeaseTable("", 100, func() time.Time { return now })
	add := func(fam int, addr string) {
		tb.mu.Lock()
		tb.upsertLocked(Lease{Family: fam, Address: addr, Type: "address", State: "bound", MAC: "02:00:00:00:00:01", Valid: 60, CLTT: now}, false)
		tb.mu.Unlock()
	}
	for _, a := range []string{"10.0.0.9", "10.0.0.10", "10.0.0.2"} {
		add(4, a)
	}
	add(6, "2001:db8::2")
	add(6, "2001:db8::10")
	want := []string{"4/10.0.0.10", "4/10.0.0.2", "4/10.0.0.9", "6/2001:db8::10", "6/2001:db8::2"}
	if got := keysOf(tb.All()); !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	// A change after a read is in the next read, and a read's slice is its own.
	first := tb.All()
	first[0].Address = "scribbled"
	add(4, "10.0.0.1")
	tb.mu.Lock()
	tb.removeLocked(6, "2001:db8::10", "released")
	tb.mu.Unlock()
	want = []string{"4/10.0.0.1", "4/10.0.0.10", "4/10.0.0.2", "4/10.0.0.9", "6/2001:db8::2"}
	if got := keysOf(tb.All()); !slices.Equal(got, want) {
		t.Fatalf("after changes: got %v want %v", got, want)
	}
	// A sync that drops one is a change too.
	tb.sync(4, []Lease{{Family: 4, Address: "10.0.0.10", Type: "address", State: "bound", MAC: "02:00:00:00:00:01", Valid: 60, CLTT: now}})
	want = []string{"4/10.0.0.10", "6/2001:db8::2"}
	if got := keysOf(tb.All()); !slices.Equal(got, want) {
		t.Fatalf("after sync: got %v want %v", got, want)
	}
	if v := tb.view(); !slices.Equal(keysOf(v), want) {
		t.Errorf("view: %v", keysOf(v))
	}
}

func bindMsg4(i int, at time.Time) HookMessage {
	m := renewMsg4(i, at)
	m.Args = []string{"hook", "lease4_renew"}
	return m
}

// The state file is written at most once per saveEvery, holds the table as it is then, and is
// there for the next start; with no delay it is written at every change, as it was.
func TestStateFileIsDebounced(t *testing.T) {
	serverOf := func(int, uint32) string { return "lan" }
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	file := filepath.Join(dir, "dhcp-leases.json")
	tb := newLeaseTable(dir, 100, func() time.Time { return now })
	tb.saveEvery = time.Hour
	for i := 0; i < 20; i++ {
		tb.apply(bindMsg4(i, now), serverOf)
	}
	if _, err := stateStat(file); err == nil {
		t.Fatal("the file was written at a change, with a delay set")
	}
	tb.flush()
	if _, err := os.Stat(file + ".tmp"); err == nil {
		t.Error("a temporary file was left")
	}
	re := newLeaseTable(dir, 100, func() time.Time { return now })
	if got, want := keysOf(re.All()), keysOf(tb.All()); len(want) != 20 || !slices.Equal(got, want) {
		t.Fatalf("after a restart: %d leases %v, want %d", len(got), got, len(want))
	}
	if len(re.History()) != 20 {
		t.Errorf("history after a restart: %d", len(re.History()))
	}
	// Flushed and unchanged: nothing is written. Removed, it stays removed.
	removeState(file)
	tb.flush()
	if _, err := stateStat(file); err == nil {
		t.Error("an unchanged table was written")
	}
	// A message that changes nothing is no change.
	tb.apply(HookMessage{Kind: "kea4", Args: []string{"hook", "lease4_unknown"}}, serverOf)
	tb.flush()
	if _, err := stateStat(file); err == nil {
		t.Error("a message that changed nothing caused a write")
	}
	tb.apply(bindMsg4(99, now), serverOf)
	tb.flush()
	if _, err := stateStat(file); err != nil {
		t.Errorf("a change was not written by flush: %v", err)
	}
	// With no delay, each change is written at once.
	dir2 := t.TempDir()
	imm := newLeaseTable(dir2, 100, func() time.Time { return now })
	imm.apply(bindMsg4(1, now), serverOf)
	if _, err := os.Stat(filepath.Join(dir2, "dhcp-leases.json")); err != nil {
		t.Errorf("no delay, but not written: %v", err)
	}
}

// The timer writes the file by itself, once, after a burst.
func TestStateFileIsWrittenByTheTimer(t *testing.T) {
	serverOf := func(int, uint32) string { return "lan" }
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	tb := newLeaseTable(dir, 100, func() time.Time { return now })
	tb.saveEvery = 30 * time.Millisecond
	for i := 0; i < 50; i++ {
		tb.apply(bindMsg4(i, now), serverOf)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if re := newLeaseTable(dir, 100, func() time.Time { return now }); len(re.All()) == 50 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the timer did not write the table")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A write that fails is said, the table stays behind, and the next try writes it: nothing is
// dropped silently.
func TestFailedWriteIsSaidAndRetried(t *testing.T) {
	serverOf := func(int, uint32) string { return "lan" }
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	base := t.TempDir()
	dir := filepath.Join(base, "gone")
	tb := newLeaseTable(dir, 100, func() time.Time { return now })
	var mu sync.Mutex
	var said []string
	tb.warn = func(msg string, args ...any) { mu.Lock(); said = append(said, msg); mu.Unlock() }
	tb.saveEvery = time.Hour
	tb.apply(bindMsg4(1, now), serverOf)
	tb.flush()
	mu.Lock()
	n := len(said)
	mu.Unlock()
	if n != 1 || !strings.Contains(said[0], "failed") {
		t.Fatalf("a failed write was said %d times: %v", n, said)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tb.flush()
	re := newLeaseTable(dir, 100, func() time.Time { return now })
	if len(re.All()) != 1 {
		t.Errorf("the retry did not write the lease: %v", keysOf(re.All()))
	}
}

// A resync that finds Kea's store as the table has it changes nothing and writes nothing, for both
// families; one that finds a difference writes.
func TestUnchangedSyncWritesNothing(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	dir := t.TempDir()
	file := filepath.Join(dir, "dhcp-leases.json")
	tb := newLeaseTable(dir, 100, func() time.Time { return now })
	var a, b []Lease
	for _, k := range scaleKea4(40) {
		a = append(a, fromKea4(k))
	}
	for _, k := range scaleKea6(40) {
		b = append(b, fromKea6(k))
	}
	tb.sync(4, a)
	tb.sync(6, b)
	if _, err := stateStat(file); err != nil {
		t.Fatal("the first sync did not write:", err)
	}
	before := tb.All()
	removeState(file)
	tb.sync(4, a)
	tb.sync(6, b)
	if _, err := stateStat(file); err == nil {
		t.Error("a sync that found nothing new wrote the file")
	}
	if !reflect.DeepEqual(before, tb.All()) {
		t.Error("a sync that found nothing new changed the table")
	}
	// Control: a lease gone from the store is a change, and is written.
	tb.sync(6, b[1:])
	if _, err := stateStat(file); err != nil {
		t.Error("a sync that dropped a lease did not write:", err)
	}
	if len(tb.All()) != 79 {
		t.Errorf("leases: %d", len(tb.All()))
	}
	// And so is a later cltt for one that stays.
	removeState(file)
	c := append([]Lease(nil), a...)
	c[3].CLTT = c[3].CLTT.Add(time.Minute)
	tb.sync(4, c)
	if _, err := stateStat(file); err != nil {
		t.Error("a renewal in the store did not write:", err)
	}
}

// stateStat says, as os.Stat does, whether the state has been written: the base or the journal is there.
func stateStat(file string) (os.FileInfo, error) {
	if st, err := os.Stat(file); err == nil {
		return st, nil
	}
	return os.Stat(file + ".journal")
}

func removeState(file string) {
	os.Remove(file)
	os.Remove(file + ".journal")
}
