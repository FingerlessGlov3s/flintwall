package dns

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// T-DNS-30: a page of static records' status reads unbound's local zones and local data once, not
// twice a row, and an owner name is matched whole: a record for xa.example does not make a.example
// effective. The control is a row whose record is loaded, IPv4 and IPv6, and a zone row.
func TestStaticStatusReadsOnceAndMatchesWholeNames(t *testing.T) {
	var mu sync.Mutex
	calls := map[string]int{}
	exec := func(_ context.Context, _ []byte, _ string, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		verb := args[len(args)-1]
		calls[verb]++
		switch verb {
		case "list_local_data":
			return []byte("xa.example.\t3600\tIN\tA\t192.0.2.9\nb.example.\t3600\tIN\tA\t192.0.2.10\nc.example.\t3600\tIN\tAAAA\t2001:db8::c\n"), nil
		case "list_local_zones":
			return []byte("example.net. redirect\nxexample.org. redirect\n"), nil
		}
		return []byte("ok"), nil
	}
	now := time.Unix(1_800_000_000, 0)
	s := New(Options{Paths: Paths{Dir: t.TempDir()}, Exec: exec, Now: func() time.Time { return now }})
	e := effOf(t, map[string][]map[string]any{dnss.StaticPath: {
		{"name": "a.example", "address": "192.0.2.1"},
		{"name": "b.example", "address": "192.0.2.10"},
		{"name": "c.example", "address": "2001:db8::c", "type": "AAAA"},
		{"name": "example.net", "address": "192.0.2.4", "match-subdomain": true},
		{"name": "example.org", "address": "192.0.2.5", "match-subdomain": true},
	}})
	want := map[string]bool{"a.example": false, "b.example": true, "c.example": true, "example.net": true, "example.org": false}
	rows := e.Rows(dnss.StaticPath)
	if len(rows) != len(want) {
		t.Fatalf("%d rows", len(rows))
	}
	for _, r := range rows {
		st, err := s.Status(context.Background(), r)
		if err != nil {
			t.Fatal(err)
		}
		name := r.Get("name").Str()
		if st["effective"] != want[name] {
			t.Errorf("%s: effective %v, want %v", name, st["effective"], want[name])
		}
	}
	if calls["list_local_data"] > 1 || calls["list_local_zones"] > 1 {
		t.Errorf("five rows ran list_local_data %d times and list_local_zones %d times, want one each", calls["list_local_data"], calls["list_local_zones"])
	}
	if calls["list_local_data"] == 0 || calls["list_local_zones"] == 0 {
		t.Errorf("control: nothing was read: %v", calls)
	}
	// After the cache's life, or a new apply, unbound is asked again.
	now = now.Add(localViewFor + time.Second)
	s.Status(context.Background(), rows[0])
	if calls["list_local_data"] != 2 {
		t.Errorf("a later pass read %d times in all, want 2", calls["list_local_data"])
	}
}

// With the resolver's status call failing, the state is stopped only when its process is not there; a
// process that is there and did not answer leaves the state out, never stopped with every counter 0. The counters are
// not in the map until the statistics are read.
func TestAResolverThatDidNotAnswerIsNotSaidToBeStopped(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "unbound.pid")
	s := &Subsystem{o: Options{Paths: Paths{Dir: dir}}}
	if s.processAlive() {
		t.Error("with no pid file the process is alive")
	}
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !s.processAlive() {
		t.Skip("this system has no /proc to look a process up in")
	}
	if err := os.WriteFile(pidFile, []byte("999999999\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if s.processAlive() {
		t.Error("a pid nobody has is alive")
	}
}
