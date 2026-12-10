package tool

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// watched is a context with a caller watching, and what it was sent.
func watched() (context.Context, func() []string) {
	var mu sync.Mutex
	var got []string
	ctx := recon.WithStream(context.Background(), func(l map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		if s, ok := l["text"].(string); ok {
			got = append(got, s)
		}
	})
	return ctx, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

// count 0 is a shell's endless ping, so it needs someone watching to stop it; counted runs nobody
// watches still have to end within MaxRun, and a watched one needn't (A-520).
func TestEndlessNeedsAWatcher(t *testing.T) {
	bg := context.Background()
	w, _ := watched()
	if err := endless(bg, 0, 0); err == nil || !strings.Contains(err.Error(), "watching") {
		t.Errorf("count 0 unwatched: %v", err)
	}
	if err := endless(w, 0, 0); err != nil {
		t.Errorf("count 0 watched: %v", err)
	}
	if err := endless(bg, 10, 2*MaxRun); err == nil {
		t.Error("a counted run past MaxRun with nobody watching was allowed")
	}
	if err := endless(w, 10, 2*MaxRun); err != nil {
		t.Errorf("a watched run has no cap: %v", err)
	}
	if err := endless(bg, 4, 4*time.Second); err != nil {
		t.Errorf("the control, an ordinary run: %v", err)
	}
	p := pingSpec{Target: netip.MustParseAddr("2001:db8::1"), Count: 0, Interval: time.Second, Timeout: time.Second}
	if got := strings.Join(pingArgv(p), " "); strings.Contains(got, "-c") || got != "-O -6 -n -i 1 -W 1 2001:db8::1" {
		t.Errorf("count 0 is ping with no -c: %s", got)
	}
	// A run nobody watches has MaxRun as its deadline; a watched one has none.
	s := New(Options{})
	ctx, end, err := s.begin(bg, "/tool/ping")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ctx.Deadline(); !ok {
		t.Error("an unwatched run should have a deadline")
	}
	end()
	ctx, end, err = s.begin(w, "/tool/ping")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ctx.Deadline(); ok {
		t.Error("a watched run lasts until it's stopped, with no deadline")
	}
	end()
}

// stop and Ctrl-C end a run as stopped, and a caller going doesn't.
func TestStoppedIsOnlyAStop(t *testing.T) {
	s := New(Options{})
	ctx, end, err := s.begin(context.Background(), "/tool/ping")
	if err != nil {
		t.Fatal(err)
	}
	s.stopAll("/tool/ping")
	if !stopped(ctx) {
		t.Error("stop should read as stopped")
	}
	end()
	parent, cancel := context.WithCancelCause(context.Background())
	ctx, end, _ = s.begin(parent, "/tool/ping")
	cancel(recon.ErrStopped)
	if !stopped(ctx) {
		t.Error("Ctrl-C from the caller should read as stopped")
	}
	end()
	parent, cancel = context.WithCancelCause(context.Background())
	ctx, end, _ = s.begin(parent, "/tool/ping")
	cancel(errors.New("the caller went"))
	if stopped(ctx) {
		t.Error("a caller going is not a stop")
	}
	end()
}

// Traceroute's live lines look as a shell's traceroute prints them, on both families.
func TestTraceText(t *testing.T) {
	r1, r2 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	got := hopText(3, []probeResult{{Addr: r1, RTT: 1500 * time.Microsecond, Status: "ok"}, {}, {Addr: r1, RTT: time.Millisecond, Status: "ok"}, {Addr: r2, RTT: 2 * time.Millisecond, Status: "!H"}})
	if got != " 3   192.0.2.1  1.500 ms *  1.000 ms  192.0.2.2  2.000 ms !H" {
		t.Errorf("%q", got)
	}
	v6 := netip.MustParseAddr("2001:db8::1")
	if got := hopText(12, []probeResult{{Addr: v6, RTT: time.Millisecond, Status: "reached"}}); got != "12   2001:db8::1  1.000 ms" {
		t.Errorf("%q", got)
	}
	if got := hopText(1, []probeResult{{}, {}}); got != " 1  * *" {
		t.Errorf("silence: %q", got)
	}
	st := &hopStats{sent: 4, addr: v6, status: "ok", last: 3 * time.Millisecond}
	st.add(time.Millisecond)
	st.add(3 * time.Millisecond)
	if got := statsText(statsLine(2, st)); !strings.Contains(got, "2001:db8::1") || !strings.Contains(got, "loss  50.0%") || !strings.Contains(got, "avg 2.000") || !strings.Contains(got, "sent 4") {
		t.Errorf("%q", got)
	}
	if got := statsText(statsLine(5, &hopStats{sent: 3})); !strings.Contains(got, "???") || !strings.Contains(got, "loss 100.0%") || strings.Contains(got, "avg") {
		t.Errorf("a silent hop: %q", got)
	}
}

// Repeat with rounds 0 goes on until stopped, showing each round's table to the caller, and what it
// had is the result.
func TestTraceRepeatUntilStopped(t *testing.T) {
	w, lines := watched()
	ctx, cancel := context.WithCancelCause(w)
	target := netip.MustParseAddr("198.51.100.9")
	probe := func(_ context.Context, _ traceSpec, ttl, _ int) probeResult {
		if ttl == 1 {
			return probeResult{Addr: netip.MustParseAddr("192.0.2.1"), RTT: time.Millisecond, Status: "ok"}
		}
		return probeResult{Addr: target, RTT: 2 * time.Millisecond, Status: "reached", Reached: true}
	}
	done := make(chan []map[string]any)
	go func() {
		done <- traceRepeat(ctx, traceSpec{Target: target, FirstHop: 1, MaxHops: 5, Queries: 1, Simul: 4}, probe, 0, 20*time.Millisecond)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(strings.Join(lines(), "\n"), "round 3") {
		if time.Now().After(deadline) {
			t.Fatalf("three rounds were expected by now: %v", lines())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel(recon.ErrStopped)
	got := <-done
	if len(got) != 2 || got[0]["sent"].(int) < 3 || got[1]["status"] != "reached" {
		t.Errorf("%v", got)
	}
	text := strings.Join(lines(), "\n")
	if !strings.Contains(text, " 1   192.0.2.1") || !strings.Contains(text, "round 1\n 1  192.0.2.1") {
		t.Errorf("the path, then each round's table, should be shown:\n%s", text)
	}
	// The control: unwatched, nothing is emitted, and the result is the same shape.
	got = traceRepeat(context.Background(), traceSpec{Target: target, FirstHop: 1, MaxHops: 5, Queries: 1, Simul: 4}, probe, 2, time.Millisecond)
	if len(got) != 2 || got[0]["sent"] != 2 {
		t.Errorf("%v", got)
	}
}

// iperf3's events become the lines it would print in a shell, and the document -J would have made.
func TestIperfStreamLines(t *testing.T) {
	ctx, lines := watched()
	st := &iperfStream{ctx: ctx}
	events := `{"event":"start","data":{"connected":[{"local_host":"2001:db8::1","local_port":40000,"remote_host":"2001:db8::2","remote_port":5201}],"test_start":{"reverse":0,"bidir":0}}}
{"event":"interval","data":{"sum":{"start":0,"end":1.0002,"bytes":117964800,"bits_per_second":943718400,"retransmits":3}}}
{"event":"interval","data":{"sum":{"start":1,"end":2,"bytes":1000,"bits_per_second":8000,"retransmits":0}}}
{"event":"end","data":{"sum_sent":{"start":0,"end":2,"bytes":117965800,"bits_per_second":471863200,"retransmits":3},"sum_received":{"start":0,"end":2,"bytes":117900000,"bits_per_second":471600000},"cpu_utilization_percent":{"host_total":12.5,"remote_total":3}}}
`
	// Written in pieces that split lines, as a pipe delivers them.
	for i := 0; i < len(events); i += 37 {
		st.Write([]byte(events[i:min(i+37, len(events))]))
	}
	text := strings.Join(lines(), "\n")
	for _, want := range []string{"connected 2001:db8::1 port 40000 to 2001:db8::2 port 5201", "  0.00-1.00   sec  112 MBytes  944 Mbits/sec  3 retr",
		"  1.00-2.00   sec  1000 Bytes  8.00 Kbits/sec  0 retr", "sender", "receiver", "CPU: this box 12.5%, the other end 3.0%"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q isn't in:\n%s", want, text)
		}
	}
	out, err := parseIperf(st.document())
	if err != nil || out["tx-total-average"] != int64(471863200) || len(out["intervals"].([]map[string]any)) != 2 {
		t.Errorf("%v %v", out, err)
	}
	// UDP's line counts datagrams lost.
	lost := 4
	if got := sumText(iperfSum{Start: 0, End: 1, Bytes: 125000, Bits: 1e6, Lost: &lost, Packets: 100}, ""); !strings.Contains(got, "4/100 lost") || !strings.Contains(got, "1.00 Mbits/sec") || !strings.Contains(got, "122 KBytes") {
		t.Errorf("%q", got)
	}
}

// The bandwidth server's accept, on each family, with and without a source, and the source's forms.
func TestServerRuleAndSource(t *testing.T) {
	for _, tc := range []struct{ in, prefix, rule string }{
		{"", "", `meta l4proto { tcp, udp } th dport 5201 counter accept comment "tool:bandwidth-server"`},
		{"192.0.2.10", "192.0.2.10/32", `ip saddr 192.0.2.10/32 meta l4proto { tcp, udp } th dport 5201 counter accept comment "tool:bandwidth-server"`},
		{"192.0.2.10/24", "192.0.2.0/24", `ip saddr 192.0.2.0/24 meta l4proto { tcp, udp } th dport 5201 counter accept comment "tool:bandwidth-server"`},
		{"2001:db8::10", "2001:db8::10/128", `ip6 saddr 2001:db8::10/128 meta l4proto { tcp, udp } th dport 5201 counter accept comment "tool:bandwidth-server"`},
		{"2001:db8:1::/48", "2001:db8:1::/48", `ip6 saddr 2001:db8:1::/48 meta l4proto { tcp, udp } th dport 5201 counter accept comment "tool:bandwidth-server"`},
		{"::ffff:192.0.2.10", "192.0.2.10/32", `ip saddr 192.0.2.10/32 meta l4proto { tcp, udp } th dport 5201 counter accept comment "tool:bandwidth-server"`},
	} {
		p, err := serverSource(tc.in)
		if err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		if tc.prefix != "" && p.String() != tc.prefix || tc.prefix == "" && p.IsValid() {
			t.Errorf("%s: %s", tc.in, p)
		}
		if got := portRule(5201, p, nil); got != tc.rule {
			t.Errorf("%s:\n got %s\nwant %s", tc.in, got, tc.rule)
		}
	}
	if _, err := serverSource("not an address"); err == nil {
		t.Error("a word was taken as a source")
	}
}

// listening reads /proc/net/tcp's form: the local port in hex, in state 0A, LISTEN, and not a
// connection that only uses the port.
func TestListensIn(t *testing.T) {
	table := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:1451 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0
   1: 0100007F:9C40 0100007F:1452 01 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 20 4 30 10 -1
`
	if !listensIn(table, 5201) {
		t.Error("5201 (0x1451) is listening")
	}
	if listensIn(table, 40000) || listensIn(table, 5202) {
		t.Error("an established connection's port, or a port nothing has, isn't listening")
	}
}

// The bandwidth server's port is refused when something else holds it on TCP or on UDP, as the
// accept opens both. The control is a port nothing holds. Other tests in other packages run in
// parallel and take ephemeral ports, so a port is only used when both protocols were free for this
// test to hold, and the held-port checks are tried on a new port when another process took the
// other protocol's twin in between; a real bug fails every try.
func TestPortsFree(t *testing.T) {
	const tries = 20
	retry := func(name string, f func() (string, bool)) {
		t.Helper()
		var last string
		for i := 0; i < tries; i++ {
			msg, ok := f()
			if ok {
				return
			}
			last = msg
		}
		t.Errorf("%s: %s (failed %d tries in a row)", name, last, tries)
	}
	retry("a TCP port in use", func() (string, bool) {
		l, err := net.Listen("tcp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		err = portsFree(l.Addr().(*net.TCPAddr).Port)
		return fmt.Sprint(err), err != nil && strings.Contains(err.Error(), "TCP")
	})
	retry("a UDP port in use", func() (string, bool) {
		c, err := net.ListenPacket("udp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		port := c.LocalAddr().(*net.UDPAddr).Port
		// the TCP twin must be free, or the TCP refusal comes first
		l, err := net.Listen("tcp", ":"+strconv.Itoa(port))
		if err != nil {
			return "tcp twin taken", false
		}
		l.Close()
		err = portsFree(port)
		return fmt.Sprint(err), err != nil && strings.Contains(err.Error(), "UDP")
	})
	retry("a free port", func() (string, bool) {
		free, err := net.Listen("tcp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		port := free.Addr().(*net.TCPAddr).Port
		free.Close()
		err = portsFree(port)
		return fmt.Sprint(err), err == nil
	})
}

// arping takes -i in whole seconds and refuses 0.3 (the lab's iputils 20250605), so arp-ping refuses
// what arping would, before running it. The controls: a whole second gets past the check, to arping
// itself or its absence here, and nd-ping's ndisc6 takes milliseconds, so 300ms is fine there.
func TestArpPingIntervalIsWholeSeconds(t *testing.T) {
	s := New(Options{Arping: "no-such-arping-here", Ndisc6: "no-such-ndisc6-here"})
	run := func(args map[string]any) error {
		_, err := s.Action(context.Background(), "/tool/ping", "run", nil, "", args)
		return err
	}
	for _, iv := range []string{"300ms", "1500ms"} {
		if err := run(map[string]any{"address": "192.0.2.1", "arp-ping": true, "interface": "lan0", "interval": iv}); err == nil || !strings.Contains(err.Error(), "whole seconds") {
			t.Errorf("%s: %v", iv, err)
		}
	}
	if err := run(map[string]any{"address": "192.0.2.1", "arp-ping": true, "interface": "lan0", "interval": "2s"}); err == nil || strings.Contains(err.Error(), "whole seconds") {
		t.Errorf("2s should get past the check: %v", err)
	}
	if err := run(map[string]any{"address": "2001:db8::1", "nd-ping": true, "interface": "lan0", "interval": "300ms"}); err == nil || strings.Contains(err.Error(), "whole seconds") {
		t.Errorf("nd-ping at 300ms should get past it: %v", err)
	}
}
