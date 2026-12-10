package tool

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/traffic"
)

// flowMarker is a third party's address that is in the flows the helper sends, and must reach the
// caller's stream and nowhere else.
const flowMarker = "198.51.100.77"

func goodTable() traffic.Table {
	return traffic.Table{Time: "2026-11-15T12:00:00Z", Seconds: 1,
		Flows: []traffic.Flow{
			{Family: "ipv4", SrcAddress: flowMarker, DstAddress: "192.0.2.1", SrcPort: 40000, DstPort: 443, IPProtocol: "tcp", TX: 8000, RX: 16000, TXPackets: 1, RXPackets: 2},
			{Family: "ipv6", SrcAddress: "2001:db8::77", DstAddress: "2001:db8::1", SrcPort: 5000, DstPort: 53, IPProtocol: "udp", RX: 800, RXPackets: 1},
		},
		Total: traffic.Totals{TX: 8000, RX: 16800, TXPackets: 1, RXPackets: 3}, Other: traffic.Totals{RX: 100, RXPackets: 1}, FlowsFolded: 3, FlowsHeld: 5, DroppedByKernel: 4, Malformed: 2}
}

// The tests run this binary as the traffic helper. FW_FAKE_TRAFFIC says how it behaves.
func fakeTraffic(mode string) int {
	sc := bufio.NewScanner(os.Stdin)
	sc.Scan()
	if p := os.Getenv("FW_FAKE_SPEC"); p != "" {
		os.WriteFile(p, sc.Bytes(), 0o644)
	}
	if p := os.Getenv("FW_FAKE_STARTED"); p != "" {
		os.WriteFile(p, nil, 0o644)
	}
	out := func(v any) { b, _ := json.Marshal(v); fmt.Println(string(b)) }
	switch mode {
	case "tables":
		out(goodTable())
		out(goodTable())
	case "forever":
		for {
			out(goodTable())
			time.Sleep(100 * time.Millisecond)
		}
	case "garbage":
		fmt.Println("this is not a table")
	case "huge":
		fmt.Println(strings.Repeat("x", 5<<20))
	case "badaddr":
		t := goodTable()
		t.Flows[0].SrcAddress = "not-an-address"
		out(t)
	case "escape":
		t := goodTable()
		t.Flows[0].IPProtocol = "tcp\x1b]0;owned\x07"
		out(t)
	case "unknown":
		fmt.Println(`{"time":"x","flows":[],"payload":"secret"}`)
	case "negative":
		t := goodTable()
		t.Flows[0].RX = -5
		out(t)
	case "toomany":
		t := goodTable()
		t.Flows = make([]traffic.Flow, 10001)
		out(t)
	case "twotables":
		b, _ := json.Marshal(goodTable())
		fmt.Println(string(b) + string(b))
	case "crash":
		fmt.Fprintln(os.Stderr, "traffic: a packet socket can't be opened (it needs CAP_NET_RAW): operation not permitted")
		return 1
	}
	return 0
}

func trafficBox(t *testing.T, mode string) (*Subsystem, *auditLog, *logBuf) {
	t.Helper()
	t.Setenv("FW_FAKE_TRAFFIC", mode)
	interruptWait = 300 * time.Millisecond
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	lb, al := &logBuf{}, &auditLog{}
	return New(Options{Self: exe, RunAsSelf: true, Log: slog.New(slog.NewTextHandler(lb, nil)), Audit: al.write}), al, lb
}

func runTraffic(s *Subsystem, ctx context.Context, args map[string]any) (map[string]any, error) {
	return s.Action(ctx, "/tool/traffic", "run", nil, "", args)
}

func waitTraffic(s *Subsystem, n int) {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		got := len(s.meta["/tool/traffic"])
		s.mu.Unlock()
		if got == n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// loopback is an interface every machine has, whatever it is called.
func loopback(t *testing.T) string {
	t.Helper()
	for _, n := range []string{"lo", "lo0", "Loopback Pseudo-Interface 1"} {
		if _, err := interfaceMTU(n); err == nil {
			return n
		}
	}
	t.Skip("no loopback interface by a name this test knows")
	return ""
}

func TestTrafficRelaysTablesOfBothFamilies(t *testing.T) {
	s, al, lb := trafficBox(t, "tables")
	specFile := filepath.Join(t.TempDir(), "spec")
	t.Setenv("FW_FAKE_SPEC", specFile)
	started := filepath.Join(t.TempDir(), "started")
	t.Setenv("FW_FAKE_STARTED", started)
	runningAtAudit := true
	al.onEntry = func(ev string) {
		if ev == "tool.traffic.start" {
			_, err := os.Stat(started)
			runningAtAudit = err == nil
		}
	}
	var mu sync.Mutex
	var text, tables []string
	ctx := recon.WithStream(asUser(context.Background(), "alice", al), func(l map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		if s, ok := l["text"].(string); ok {
			text = append(text, s)
		}
		if tb, ok := l["table"]; ok {
			b, _ := json.Marshal(tb)
			tables = append(tables, string(b))
		}
	})
	lo := loopback(t)
	out, err := runTraffic(s, ctx, map[string]any{"interface": lo, "family": "any", "src-address": "!192.0.2.9", "port": 443.0, "group-by": []any{"src-address", "dst-address"}})
	if err != nil {
		t.Fatal(err)
	}
	if runningAtAudit {
		t.Error("the helper was running when the start was audited")
	}
	if _, err := os.Stat(started); err != nil {
		t.Error("the helper never ran, so the check above proves nothing")
	}
	// The settings the helper got, read from what it received.
	var sp traffic.Spec
	b, _ := os.ReadFile(specFile)
	if err := json.Unmarshal(b, &sp); err != nil || sp.Interface != lo || sp.Src != "!192.0.2.9" || sp.Port != 443 || sp.Interval != 1 || sp.Duration != 300 || len(sp.GroupBy) != 2 || sp.MaxFlows != 1000 {
		t.Errorf("spec %s: %v", b, err)
	}
	mu.Lock()
	all := strings.Join(text, "\n")
	mu.Unlock()
	for _, want := range []string{flowMarker, "192.0.2.1", "2001:db8::77", "2001:db8::1", "443", "udp", "16.00 kbps", "3 more flows folded", "4 dropped by the kernel"} {
		if !strings.Contains(all, want) {
			t.Errorf("the table text lacks %q:\n%s", want, all)
		}
	}
	if len(tables) != 2 || out["tables"] != 2 || out["stopped-by"] != "duration" {
		t.Errorf("tables %d, result %v", len(tables), out)
	}
	// Flows reach the caller and not the status, the result, the audit or the log.
	st := s.statusOf("/tool/traffic")
	places := map[string]string{"result": fmt.Sprint(out), "status": fmt.Sprint(st), "audit": al.all(), "log": lb.String(), "last": fmt.Sprint(s.last["/tool/traffic"])}
	for name, txt := range places {
		for _, bad := range []string{flowMarker, "2001:db8::77", `"flows"`} {
			if strings.Contains(txt, bad) {
				t.Errorf("%q is in the %s: %.200s", bad, name, txt)
			}
		}
	}
	if !strings.Contains(fmt.Sprint(s.last["/tool/traffic"]["total"]), "tx 8.00 kbps rx 16.80 kbps") {
		t.Errorf("the totals the status keeps: %v", s.last["/tool/traffic"])
	}
	if starts := al.events("tool.traffic.start"); len(starts) != 1 || !strings.Contains(starts[0], `"src-address":"!192.0.2.9"`) {
		t.Errorf("start entry: %v", starts)
	}
	if stops := al.events("tool.traffic.stop"); len(stops) != 1 || !strings.Contains(stops[0], "alice") || !strings.Contains(stops[0], "duration") {
		t.Errorf("stop entry: %v", stops)
	}
	// Unwatched, the last table is in the result (and still not in the status).
	s2, al2, _ := trafficBox(t, "tables")
	out, err = runTraffic(s2, asUser(context.Background(), "alice", al2), map[string]any{"interface": lo})
	if err != nil || out["table"] == nil {
		t.Errorf("unwatched: %v %v", err, out)
	}
	if strings.Contains(fmt.Sprint(s2.last["/tool/traffic"]), flowMarker) {
		t.Error("the unwatched table went into the status")
	}
}

// A helper that a hostile packet has taken over: whatever it sends, the run ends with an error and the
// core carries on. The control is the good helper above.
func TestTrafficHelperSendsHostileOutput(t *testing.T) {
	lo := loopback(t)
	for _, c := range []struct{ mode, want string }{
		{"garbage", "can't be read"}, {"huge", "too long"}, {"badaddr", "not one"}, {"unknown", "can't be read"},
		{"negative", "out of range"}, {"toomany", "more flows"}, {"twotables", "more than one"}, {"crash", "CAP_NET_RAW"},
	} {
		s, al, _ := trafficBox(t, c.mode)
		var seen []string
		var mu sync.Mutex
		ctx := recon.WithStream(asUser(context.Background(), "alice", al), func(l map[string]any) {
			mu.Lock()
			defer mu.Unlock()
			if t, ok := l["text"].(string); ok {
				seen = append(seen, t)
			}
		})
		out, err := runTraffic(s, ctx, map[string]any{"interface": lo})
		if err != nil {
			t.Errorf("%s: %v", c.mode, err)
			continue
		}
		if out["stopped-by"] != "error" || !strings.Contains(fmt.Sprint(out["error"]), c.want) {
			t.Errorf("%s: %v", c.mode, out)
		}
		mu.Lock()
		if len(seen) != 0 {
			t.Errorf("%s: a bad table was shown: %v", c.mode, seen)
		}
		mu.Unlock()
		if n := s.statusOf("/tool/traffic")["running"]; n != 0 {
			t.Errorf("%s: %v runs left", c.mode, n)
		}
	}
	// Escape sequences in a name are shown as text.
	s, al, _ := trafficBox(t, "escape")
	var got []string
	ctx := recon.WithStream(asUser(context.Background(), "alice", al), func(l map[string]any) {
		if t, ok := l["text"].(string); ok {
			got = append(got, t)
		}
	})
	if _, err := runTraffic(s, ctx, map[string]any{"interface": lo}); err != nil {
		t.Fatal(err)
	}
	if text := strings.Join(got, "\n"); strings.ContainsAny(text, "\x1b\x07") || !strings.Contains(text, `\x1b`) {
		t.Errorf("%q", text)
	}
}

func TestTrafficRefusals(t *testing.T) {
	lo := loopback(t)
	good := func() map[string]any { return map[string]any{"interface": lo} }
	run := func(edit func(map[string]any), tweak func(*Subsystem)) (error, string) {
		s, al, _ := trafficBox(t, "tables")
		if tweak != nil {
			tweak(s)
		}
		a := good()
		if edit != nil {
			edit(a)
		}
		_, err := runTraffic(s, asUser(context.Background(), "alice", al), a)
		return err, al.all()
	}
	if err, _ := run(nil, nil); err != nil {
		t.Fatal("control:", err)
	}
	for _, c := range []struct {
		name, code string
		edit       func(map[string]any)
		tweak      func(*Subsystem)
	}{
		{"E-TRAFFIC-1 no such interface", "E-TRAFFIC-1", func(a map[string]any) { a["interface"] = "nosuch99" }, nil},
		{"E-TRAFFIC-2 a v4 source with a v6 destination", "E-TRAFFIC-2", func(a map[string]any) { a["src-address"], a["dst-address"] = "192.0.2.1", "2001:db8::1" }, nil},
		{"E-TRAFFIC-2 family against an address", "E-TRAFFIC-2", func(a map[string]any) { a["family"], a["address"] = "ipv6", "192.0.2.0/24" }, nil},
		{"E-TRAFFIC-4 no capture user", "E-TRAFFIC-4", nil, func(s *Subsystem) { s.o.RunAsSelf, s.o.CaptureUser = false, "" }},
		{"a bad protocol", "protocol", func(a map[string]any) { a["ip-protocol"] = "nope" }, nil},
		{"an interval that isn't whole seconds", "interval", func(a map[string]any) { a["interval"] = "1500ms" }, nil},
		{"max-flows too small", "max-flows", func(a map[string]any) { a["max-flows"] = 5.0 }, nil},
	} {
		err, audit := run(c.edit, c.tweak)
		if err == nil || !strings.Contains(err.Error(), c.code) {
			t.Errorf("%s: %v", c.name, err)
		}
		if strings.Contains(audit, "tool.traffic.start") {
			t.Errorf("%s: a refused run was audited as started", c.name)
		}
	}
	// The same families together are the near miss of E-TRAFFIC-2.
	if err, _ := run(func(a map[string]any) { a["src-address"], a["dst-address"] = "2001:db8::1", "2001:db8::2" }, nil); err != nil {
		t.Errorf("v6 with v6: %v", err)
	}
	// The audit failing means no run.
	s, al, _ := trafficBox(t, "tables")
	al.fail = true
	if _, err := runTraffic(s, asUser(context.Background(), "alice", al), good()); err == nil || !strings.Contains(err.Error(), "audit") {
		t.Errorf("a failing audit log: %v", err)
	}
}

func TestTrafficStopsAndCaps(t *testing.T) {
	lo := loopback(t)
	s, al, _ := trafficBox(t, "forever")
	var wg sync.WaitGroup
	start := func(user string) context.CancelFunc {
		ctx, cancel := context.WithCancel(asUser(context.Background(), user, al))
		wg.Add(1)
		go func() { defer wg.Done(); runTraffic(s, ctx, map[string]any{"interface": lo}) }()
		return cancel
	}
	cancelA := start("alice")
	waitTraffic(s, 1)
	// A second for alice is refused with the traffic tool's own code, bob's is allowed, and carol's is over the total.
	short := func(user string) (map[string]any, error) {
		ctx, cancel := context.WithTimeout(asUser(context.Background(), user, al), 2*time.Second)
		defer cancel()
		return runTraffic(s, ctx, map[string]any{"interface": lo})
	}
	if _, err := short("alice"); err == nil || !strings.Contains(err.Error(), "E-TRAFFIC-3") {
		t.Errorf("a second for one user: %v", err)
	}
	cancelB := start("bob")
	waitTraffic(s, 2)
	if _, err := short("carol"); err == nil || !strings.Contains(err.Error(), "E-TRAFFIC-3") {
		t.Errorf("the total: %v", err)
	}
	// The capture's runs are counted apart: a traffic tool at its cap doesn't stop a capture starting.
	s.mu.Lock()
	n := len(s.meta["/tool/capture"])
	s.mu.Unlock()
	if n != 0 {
		t.Errorf("capture runs: %d", n)
	}
	// Another user stops alice's: allowed, and the end names both.
	out, err := s.Action(asUser(context.Background(), "bob", al), "/tool/traffic", "stop", nil, "", nil)
	if err != nil || out["stopped"] != 2 {
		t.Errorf("stop: %v %v", err, out)
	}
	cancelA()
	cancelB()
	wg.Wait()
	stops := al.events("tool.traffic.stop")
	if len(stops) != 2 {
		t.Fatalf("%v", stops)
	}
	joined := strings.Join(stops, "\n")
	if !strings.Contains(joined, "run of alice") || !strings.Contains(joined, "stopped by bob") || !strings.Contains(joined, "stop,") {
		t.Errorf("both users should be named: %s", joined)
	}
	if strings.Contains(strings.Split(joined, "\n")[1]+strings.Split(joined, "\n")[0], "run of bob on "+lo+", stopped by bob") {
		t.Error("bob stopped his own run, and it names him twice")
	}
}
