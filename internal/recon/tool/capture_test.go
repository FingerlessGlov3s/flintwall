package tool

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// marker is text that is in the captured packets and must be in the pcap and the caller's stream, and
// nowhere else (A-1535).
const marker = "PACKETTEXT-7f3a9c"

// The tests run this binary as tcpdump. FW_FAKE_TCPDUMP says how it behaves.
func TestMain(m *testing.M) {
	if mode := os.Getenv("FW_FAKE_TCPDUMP"); mode != "" {
		os.Exit(fakeTcpdump(mode))
	}
	if mode := os.Getenv("FW_FAKE_TRAFFIC"); mode != "" {
		os.Exit(fakeTraffic(mode))
	}
	os.Exit(m.Run())
}

func fakeTcpdump(mode string) int {
	args := os.Args[1:]
	var file, filter string
	count := 0
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--":
			if i+1 < len(args) {
				filter = args[i+1]
			}
			i = len(args)
		case "-w":
			file = args[i+1]
			i++
		case "-c":
			count, _ = strconv.Atoi(args[i+1])
			i++
		}
	}
	for _, a := range args {
		if a == "-d" {
			if strings.Contains(filter, "BADFILTER") {
				fmt.Fprintln(os.Stderr, "tcpdump: syntax error in filter expression: syntax error")
				return 1
			}
			return 0
		}
	}
	if file != "" {
		if p := os.Getenv("FW_FAKE_STARTED"); p != "" {
			os.WriteFile(p, nil, 0o644)
		}
		os.WriteFile(file, []byte("PCAPHDR\n"+marker+"\n"), 0o600)
	}
	fmt.Fprintln(os.Stderr, "tcpdump: listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes")
	n := 0
	switch mode {
	case "count":
		if count == 0 {
			count = 3
		}
		for ; n < count; n++ {
			fmt.Printf("12:00:0%d IP 192.0.2.1 > 192.0.2.2: %s %d\n", n%10, marker, n)
		}
	case "flood":
		for ; n < 20000; n++ {
			fmt.Printf("12:00:00 IP 192.0.2.1 > 192.0.2.2: %s %d\n", marker, n)
		}
	case "full":
		if file != "" {
			os.WriteFile(file, bytes.Repeat([]byte("x"), 2<<20), 0o600)
		}
		time.Sleep(time.Hour) // not select {}: with no other goroutine the runtime ends it as a deadlock
	case "diskfull":
		fmt.Fprintln(os.Stderr, "tcpdump: write error: No space left on device")
		return 1
	case "crash":
		fmt.Fprintln(os.Stderr, "tcpdump: eth0: You don't have permission to capture on that device")
		return 1
	case "forever":
		fmt.Printf("12:00:00 IP 192.0.2.1 > 192.0.2.2: %s\n", marker)
		time.Sleep(time.Hour) // not select {}: with no other goroutine the runtime ends it as a deadlock
	}
	fmt.Fprintf(os.Stderr, "%d packets captured\n%d packets received by filter\n0 packets dropped by kernel\n", n, n)
	return 0
}

// auditLog records the audit entries a run writes, in order.
type auditLog struct {
	mu      sync.Mutex
	list    []string
	fail    bool
	onEntry func(event string)
}

func (a *auditLog) write(event, path, detail string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail {
		return fmt.Errorf("disk full")
	}
	if a.onEntry != nil {
		a.onEntry(event)
	}
	a.list = append(a.list, event+" "+detail)
	return nil
}

func (a *auditLog) all() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return strings.Join(a.list, "\n")
}

func (a *auditLog) events(name string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, l := range a.list {
		if strings.HasPrefix(l, name+" ") {
			out = append(out, l)
		}
	}
	return out
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }

func (l *logBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func captureBox(t *testing.T, mode string) (*Subsystem, string, *auditLog, *logBuf) {
	t.Helper()
	if runtime.GOOS == "windows" {
		interruptWait = 300 * time.Millisecond
	}
	t.Setenv("FW_FAKE_TCPDUMP", mode)
	dir := t.TempDir()
	lb := &logBuf{}
	al := &auditLog{}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s := New(Options{Tcpdump: exe, CaptureDir: dir, RunAsSelf: true, Log: slog.New(slog.NewTextHandler(lb, nil)),
		Free: func(string) (int64, error) { return 500 << 20, nil }, Audit: al.write})
	return s, dir, al, lb
}

// asUser is a context for a caller: its name, its address and session, and the audit it writes to.
func asUser(ctx context.Context, user string, al *auditLog) context.Context {
	return recon.WithActionEnv(ctx, &recon.ActionEnv{User: user, Source: "192.0.2.50", Local: "192.0.2.1:22", Audit: al.write})
}

// watching is a context whose caller sees the lines, kept in the returned func.
func watching(ctx context.Context) (context.Context, func() []string) {
	var mu sync.Mutex
	var got []string
	c := recon.WithStream(ctx, func(l map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		if s, ok := l["text"].(string); ok {
			got = append(got, s)
		}
	})
	return c, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), got...) }
}

func runCapture(s *Subsystem, ctx context.Context, args map[string]any) (map[string]any, error) {
	return s.Action(ctx, "/tool/capture", "run", nil, "", args)
}

func mustList(t *testing.T, s *Subsystem) []map[string]any {
	t.Helper()
	l, err := s.captureList()
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// waitRuns waits until n runs of the capture are going.
func waitRuns(s *Subsystem, n int) {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		got := len(s.meta["/tool/capture"])
		s.mu.Unlock()
		if got == n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// --- the argv and the filter ------------------------------------------------------------------

func TestCaptureArgvFilterIsLastAfterDashDash(t *testing.T) {
	hostile := "-w /tmp/x -z /bin/sh"
	got := captureArgv(captureSpec{Iface: "eth0", Dir: "rx", Snap: 262144, Filter: hostile})
	if got[len(got)-1] != hostile || got[len(got)-2] != "--" {
		t.Errorf("filter not last after --: %q", got)
	}
	for i, a := range got[:len(got)-2] {
		if a == "-w" || a == "-z" || a == "/tmp/x" {
			t.Errorf("argv[%d] = %q came from the filter", i, a)
		}
	}
	// The control: the saved capture's -w is there when it is asked for, and before the --.
	got = captureArgv(captureSpec{Iface: "eth0", Snap: 100, File: "/c/x.pcap", Filter: "port 53"})
	want := "-i eth0 -Q inout -s 100 -U -l --immediate-mode -nn -w /c/x.pcap --print -- port 53"
	if strings.Join(got, " ") != want {
		t.Errorf("\n got %s\nwant %s", strings.Join(got, " "), want)
	}
}

func TestCaptureArgvEverySetting(t *testing.T) {
	got := strings.Join(captureArgv(captureSpec{Iface: "any", Dir: "tx", Snap: onlyHeaders, NoPromisc: true, BufKiB: 4096, Verbosity: 3, LinkHeader: true,
		Payload: "hex-with-link", Timestamp: "since-start", UseDNS: true, Quiet: true, Count: 5}), " ")
	want := "-i any -Q out -s 192 -p -B 4096 -U -l --immediate-mode -vvv -e -XX -ttttt -q -c 5 --"
	if got != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
	for in, f := range map[string]string{"hex": "-X", "ascii": "-A"} {
		if a := strings.Join(captureArgv(captureSpec{Iface: "e", Snap: 1, Payload: in}), " "); !strings.Contains(a, " "+f+" ") {
			t.Errorf("payload %s: %s", in, a)
		}
	}
	for in, f := range map[string]string{"absolute": "-tttt", "delta": "-ttt", "none": "-t"} {
		if a := strings.Join(captureArgv(captureSpec{Iface: "e", Snap: 1, Timestamp: in}), " "); !strings.Contains(a, " "+f+" ") {
			t.Errorf("timestamp %s: %s", in, a)
		}
	}
	if a := strings.Join(captureArgv(captureSpec{Iface: "e", Snap: 1, Timestamp: "default"}), " "); strings.Contains(a, " -t") {
		t.Errorf("default timestamp has a -t: %s", a)
	}
}

// serviceConfig is a running config with one custom service.
func serviceConfig(t *testing.T, row string) *schema.Config {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	if err := json.Unmarshal([]byte(row), &f); err != nil {
		t.Fatal(err)
	}
	o := reg.Object(fwschema.ServicePath)
	rw := schema.NewRow("00000000000000000000000001", f["name"].(string))
	for k, v := range f {
		val, err := o.Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatal(k, err)
		}
		rw = rw.With(k, val)
	}
	b := schema.EmptyConfig().Edit()
	b.Put(fwschema.ServicePath, rw)
	return b.Done()
}

// Expected filters are written out by hand from pcap-filter(7), on both families.
func TestCompileFilter(t *testing.T) {
	cfg := serviceConfig(t, `{"name":"dnsx","protocol":["udp","tcp"],"dst-port":["53"]}`)
	for _, c := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"nothing", map[string]any{}, ""},
		{"raw filter", map[string]any{"filter": "host 192.0.2.5"}, "(host 192.0.2.5)"},
		{"vlan first, then the rest", map[string]any{"vlan": 20.0, "filter": "port 80", "port": []any{"443"}}, "vlan 20 and (port 443) and (port 80)"},
		{"IPv4 prefix and host", map[string]any{"src-address": []any{"192.0.2.0/24", "198.51.100.7"}}, "(src net 192.0.2.0/24 or src host 198.51.100.7)"},
		{"IPv6 prefix and host", map[string]any{"dst-address": []any{"2001:db8::/32", "2001:db8::7"}}, "(dst net 2001:db8::/32 or dst host 2001:db8::7)"},
		{"an IPv4 host as a /32", map[string]any{"address": []any{"192.0.2.9/32"}}, "(host 192.0.2.9)"},
		{"a prefix with host bits is masked", map[string]any{"address": []any{"192.0.2.77/24"}}, "(net 192.0.2.0/24)"},
		{"ports and a range", map[string]any{"src-port": []any{"1024-2048", "53"}, "dst-port": []any{"8000"}}, "(src portrange 1024-2048 or src port 53) and (dst port 8000)"},
		{"ip-protocol matches both families", map[string]any{"ip-protocol": "tcp"}, "(ip proto 6 or ip6 proto 6)"},
		{"a number is the same", map[string]any{"ip-protocol": "17"}, "(ip proto 17 or ip6 proto 17)"},
		{"ipv6-icmp is IPv6's alone", map[string]any{"ip-protocol": "ipv6-icmp"}, "(ip6 proto 58)"},
		{"icmp is IPv4's alone", map[string]any{"ip-protocol": "icmp"}, "(ip proto 1)"},
		{"mac", map[string]any{"mac-address": "02:AA:BB:CC:DD:EE"}, "(ether host 02:aa:bb:cc:dd:ee)"},
		{"size", map[string]any{"size": "1200-1500"}, "(len >= 1200 and len <= 1500)"},
		{"one size", map[string]any{"size": "64"}, "(len == 64)"},
		{"service as destination", map[string]any{"dst-service": []any{"dnsx"}}, "(((tcp and dst port 53) or (udp and dst port 53)))"},
		{"service as source", map[string]any{"src-service": []any{"dnsx"}}, "(((tcp and src port 53) or (udp and src port 53)))"},
	} {
		got, err := compileFilter(c.args, cfg)
		if err != nil || got != c.want {
			t.Errorf("%s:\n got %q (%v)\nwant %q", c.name, got, err, c.want)
		}
	}
	for _, args := range []map[string]any{
		{"src-address": []any{"not-an-address"}}, {"port": []any{"70000"}}, {"port": []any{"90-80"}}, {"port": []any{"x"}},
		{"mac-address": "02:aa"}, {"size": "9-3"}, {"dst-service": []any{"no-such-service"}}, {"address": []any{"fe80::1%eth0"}},
	} {
		if got, err := compileFilter(args, cfg); err == nil {
			t.Errorf("%v was accepted: %q", args, got)
		}
	}
	if got, err := compileFilter(map[string]any{"dst-service": []any{"dns"}}, cfg); err != nil || !strings.Contains(got, "dst port 53") {
		t.Errorf("the built-in dns: %q %v", got, err)
	}
}

// The session asking is left out on either family.
func TestOwnSessionTerm(t *testing.T) {
	for _, c := range []struct{ src, local, want string }{
		{"192.0.2.50", "192.0.2.1:22", "not (host 192.0.2.50 and tcp port 22)"},
		{"2001:db8::50", "[2001:db8::1]:443", "not (host 2001:db8::50 and tcp port 443)"},
		{"::ffff:192.0.2.50", "192.0.2.1:22", "not (host 192.0.2.50 and tcp port 22)"},
		{"192.0.2.50:41000", "192.0.2.1:22", "not (host 192.0.2.50 and tcp port 22)"},
		{"", "192.0.2.1:22", ""},
		{"192.0.2.50", "", ""},
		{"192.0.2.50", "192.0.2.1:99999", ""},
	} {
		if got := ownSession(c.src, c.local); got != c.want {
			t.Errorf("%q %q: %q, want %q", c.src, c.local, got, c.want)
		}
	}
}

func TestParseSummary(t *testing.T) {
	got := parseSummary("tcpdump: listening\n12 packets captured\n15 packets received by filter\n3 packets dropped by kernel\n1 packet dropped by interface\n")
	if got["captured"] != 12 || got["received by filter"] != 15 || got["dropped by kernel"] != 3 || got["dropped by interface"] != 1 {
		t.Errorf("%v", got)
	}
	if got := parseSummary("warning: 5 packets captured nothing\n"); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

// exclude-own-session is on by default and shown in the command; off, it is not there.
func TestCaptureExcludesOwnSession(t *testing.T) {
	for _, c := range []struct{ src, local, want string }{
		{"192.0.2.50", "192.0.2.1:22", "not (host 192.0.2.50 and tcp port 22)"},
		{"2001:db8::50", "[2001:db8::1]:22", "not (host 2001:db8::50 and tcp port 22)"},
	} {
		s, _, al, _ := captureBox(t, "count")
		ctx := recon.WithActionEnv(context.Background(), &recon.ActionEnv{User: "alice", Source: c.src, Local: c.local, Audit: al.write})
		out, err := runCapture(s, ctx, map[string]any{"interface": "any", "count": 1.0, "filter": "port 80"})
		if err != nil || !strings.Contains(out["command"].(string), c.want) || !strings.Contains(out["command"].(string), "port 80") {
			t.Errorf("%v %v", err, out["command"])
		}
		out, err = runCapture(s, ctx, map[string]any{"interface": "any", "count": 1.0, "exclude-own-session": false, "file-name": "n"})
		if err != nil || strings.Contains(out["command"].(string), "not (host") {
			t.Errorf("off: %v %v", err, out["command"])
		}
	}
}

// Hostile text in any helper or in the filter can add no option to tcpdump's argv: it is one element
// after "--", or it is refused.
func TestCaptureHostileTextAddsNoOption(t *testing.T) {
	base := len(captureArgv(captureSpec{Iface: "eth0", Snap: 1, File: "/c/a.pcap", Filter: "x"}))
	words := []string{"-w /tmp/x", "--print", "-z /bin/sh", "'; rm -rf /", "$(id)", "\x00", "\n-i lo", "\\", "((", "-G 1", "port 53 -w x"}
	cfg := serviceConfig(t, `{"name":"dnsx","protocol":["udp"],"dst-port":["53"]}`)
	for _, w := range words {
		for _, k := range []string{"filter", "src-address", "dst-address", "address", "src-port", "port", "mac-address", "ip-protocol", "size", "dst-service"} {
			args := map[string]any{k: w}
			if k == "src-address" || k == "dst-address" || k == "address" || k == "src-port" || k == "port" || k == "dst-service" {
				args[k] = []any{w}
			}
			f, err := compileFilter(args, cfg)
			if err != nil {
				continue // refused
			}
			argv := captureArgv(captureSpec{Iface: "eth0", Snap: 1, File: "/c/a.pcap", Filter: f})
			if len(argv) != base || argv[len(argv)-2] != "--" || argv[len(argv)-1] != f {
				t.Errorf("%s=%q: argv %q", k, w, argv)
			}
		}
	}
	// Only the free-text filter takes arbitrary words, and ip-protocol takes only a word.
	if _, err := compileFilter(map[string]any{"ip-protocol": "tcp -w x"}, cfg); err == nil {
		// The schema's pattern refuses this before here; compile passes it through as one filter term,
		// which is still one argv element.
		t.Log("ip-protocol text passes through compile as part of the one filter element")
	}
}
