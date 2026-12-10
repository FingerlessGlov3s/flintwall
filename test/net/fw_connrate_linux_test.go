//go:build linux

package nettest

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A-835: a pair's per-source new-connection rate, source-connection-rate. The expected results come
// from the settings: a source opening connections faster than its rate and burst gets the burst and
// what the rate refills while it tries, and no more; another source, or prefix, has a bucket of its
// own; a source slower than the rate gets every one. The count (A-821) doesn't hold a source whose
// connections close at once, which is why the rate is there.

// openClose opens n connections from src to addr, conc at once, or one every pace when pace isn't 0,
// each closed as soon as it's made, and says how many were made and how long it took. A refused one
// waits 0.9 s, short of the SYN's first retransmission.
func openClose(t *testing.T, ns *NS, src, addr string, n, conc int, pace time.Duration) (opened int, took time.Duration) {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", ns.Name, self, "-test.run=^TestHelperOpenClose$", "-test.v", "-test.timeout=10m")
	cmd.Env = append(os.Environ(), fmt.Sprintf("FLINTWALL_OPENCLOSE=%s,%s,%d,%d,%d", src, addr, n, conc, pace.Milliseconds()))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: the open/close helper: %v\n%s", src, err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 4 && f[0] == "OPENED" {
			opened, _ = strconv.Atoi(f[1])
			ms, _ := strconv.Atoi(f[3])
			return opened, time.Duration(ms) * time.Millisecond
		}
	}
	t.Fatalf("%s: the helper didn't say how many it opened:\n%s", src, out)
	return 0, 0
}

// TestHelperOpenClose is openClose's process, in the client's namespace.
func TestHelperOpenClose(t *testing.T) {
	spec := envOrSkip(t, "FLINTWALL_OPENCLOSE")
	p := strings.Split(spec, ",")
	n, _ := strconv.Atoi(p[2])
	conc, _ := strconv.Atoi(p[3])
	pace, _ := strconv.Atoi(p[4])
	d := net.Dialer{Timeout: 900 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(p[0])}}
	var opened atomic.Int64
	var wg sync.WaitGroup
	sem := make(chan bool, max(conc, 1))
	start := time.Now()
	for i := 0; i < n; i++ {
		if pace > 0 && i > 0 {
			time.Sleep(time.Duration(pace) * time.Millisecond)
		}
		wg.Add(1)
		sem <- true
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			c, err := d.Dial("tcp", p[1])
			if err != nil {
				return
			}
			opened.Add(1)
			c.Close()
		}()
	}
	wg.Wait()
	fmt.Printf("OPENED %d ELAPSED %d\n", opened.Load(), time.Since(start).Milliseconds())
}

// A fast open/close source is held by the rate and not by the count, on each family: at a count of 3
// alone it opens all 20, one every 50 ms; with a rate it gets its burst, and what the rate refills while
// it tries, of 40 at once, while a slower source at the same time (another address, or on IPv6 another
// /64) gets every one, the positive control. Then, at 5 a minute: two addresses in one IPv6 /64 share a
// bucket, another /64 doesn't, and status says who's over.
func TestSourceConnectionRate(t *testing.T) {
	l := newConnLimitLab(t, "")
	var pol string
	for _, f := range fams {
		t.Run(f.name, func(t *testing.T) {
			a, b, c := l.sources(f)
			slow := b
			if f == ipv6 {
				slow = c
			}
			// The count alone: closed connections aren't counted, so one every 50 ms, each closed at once,
			// they all open. (Back to back, a connection still closing, in FIN_WAIT or CLOSE_WAIT, is
			// counted: measured, 16 of 20 then.)
			l.setPair(t, &pol, obj{"source-connection-limit": "3", "source-connection-rate": "none"})
			l.b.NS.Try("conntrack", "-F")
			if n, _ := openClose(t, l.wan.ns, a, l.server(f), 20, 1, 50*time.Millisecond); n != 20 {
				t.Errorf("%s: %d of 20 opened and closed one every 50 ms at a count of 3, wanted all", a, n)
			}

			// A rate of 4 a second, 4 at once: 40 at once from a, one every 400 ms from the slow source.
			l.setPair(t, &pol, obj{"source-connection-limit": "none", "source-connection-rate": "4/second:4"})
			var slowGot int
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				slowGot, _ = openClose(t, l.wan.ns, slow, l.server(f), 8, 1, 400*time.Millisecond)
			}()
			fast, took := openClose(t, l.wan.ns, a, l.server(f), 40, 64, 0)
			wg.Wait()
			// The burst, then 4 a second for as long as it tried, and one for the edges.
			most := 4 + int(took.Seconds()*4) + 1
			t.Logf("%s: %d of 40 at once in %v (at most %d), the slow source %d of 8", f.name, fast, took, most, slowGot)
			if fast < 4 || fast > most {
				t.Errorf("%s: %d of 40 at once from %s in %v, wanted 4 to %d", f.name, fast, a, took, most)
			}
			if slowGot != 8 {
				t.Errorf("%s: the slow source %s opened %d of 8, one every 400 ms under 4 a second", f.name, slow, slowGot)
			}

			// 5 a minute, 5 at once: no refill to speak of while the test runs.
			l.setPair(t, &pol, obj{"source-connection-rate": "5/minute:5"})
			if n, _ := openClose(t, l.wan.ns, a, l.server(f), 10, 16, 0); n != 5 {
				t.Errorf("%s: %d of 10 at 5 a minute, burst 5, wanted 5", a, n)
			}
			if f == ipv6 {
				if n, _ := openClose(t, l.wan.ns, b, l.server(f), 3, 3, 0); n != 0 {
					t.Errorf("%s, in %s's /64: %d of 3 opened, where the /64 has spent its burst", b, a, n)
				}
			}
			// The control: another source (on IPv4 another address, on IPv6 another /64) has its own.
			if n, _ := openClose(t, l.wan.ns, slow, l.server(f), 3, 3, 0); n != 3 {
				t.Errorf("%s, another source: %d of 3 opened", slow, n)
			}
			st := l.b.Status("/firewall/policy", pol)
			t.Logf("status: %v", st)
			key := a
			if f == ipv6 {
				key = "2001:db8:1002::/64"
			}
			over := fmt.Sprint(st["source-connection-rate-over"])
			if !strings.Contains(over, key+": ") || strings.Contains(over, slow+": ") {
				t.Errorf("who's over: %s, wanted %s and not %s", over, key, slow)
			}
			if v, _ := st["source-connection-rate-refused"].(float64); v == 0 {
				t.Error("source-connection-rate-refused is 0")
			}
			if v, _ := st["source-connection-rate-sources"].(float64); v < 2 {
				t.Errorf("source-connection-rate-sources %v, wanted 2 or more", st["source-connection-rate-sources"])
			}
			if e := fmt.Sprint(st["source-connection-rate-effective"]); !strings.HasPrefix(e, "5 new connections a minute, 5 at once") {
				t.Errorf("effective: %s", e)
			}
		})
	}
	if n := nftCounter(t, l.b.NS, "p_WAN.LAN.source-connection-rate"); n == 0 {
		t.Error("the refusal counter is 0")
	}
}

// The default (A-835): on a pair from a zone with role=wan, with no row, a source opening connections
// as fast as it can gets the default's burst and what its rate refills while it tries, on each family,
// while another source gets all of its own; with source-connection-rate=none on the pair it gets them
// all. The control for the default is TestWANDefaultSourceRateUntagged.
func TestWANDefaultSourceRate(t *testing.T) {
	rate, _, burst, ok := fw.ParseConnRate(fw.DefaultWANConnRate)
	if !ok {
		t.Fatalf("the default %q", fw.DefaultWANConnRate)
	}
	tries := burst + 2*rate + 200
	l := newConnLimitLab(t, "wan")
	if text := chainText(t, l.b.NS, "pair_WAN.LAN"); !strings.Contains(text, fmt.Sprintf("limit rate over %d/second burst %d packets", rate, burst)) {
		t.Fatalf("no default rate in the pair: %s", text)
	}
	var pol string
	for _, f := range fams {
		if pol != "" {
			l.setPair(t, &pol, obj{"source-connection-rate": "auto"})
		}
		l.b.NS.Try("conntrack", "-F")
		a, _, c := l.sources(f)
		got, took := openClose(t, l.wan.ns, a, l.server(f), tries, 256, 0)
		most := burst + int(took.Seconds()*float64(rate)) + 2
		other, _ := openClose(t, l.wan.ns, c, l.server(f), 10, 10, 0)
		t.Logf("%s: %d of %d at once in %v (at most %d), another source %d of 10", f.name, got, tries, took, most, other)
		if got < burst || got > most || got == tries || other != 10 {
			t.Errorf("%s: %d of %d in %v, and %d of 10 from another source: wanted %d to %d, and 10", f.name, got, tries, took, other, burst, most)
		}
		l.setPair(t, &pol, obj{"source-connection-rate": "none"})
		if strings.Contains(chainText(t, l.b.NS, "pair_WAN.LAN"), "limit rate over") {
			t.Errorf("%s: a rate in the pair with it off", f.name)
		}
		if n, _ := openClose(t, l.wan.ns, a, l.server(f), tries, 256, 0); n != tries {
			t.Errorf("%s: with the rate off, %d of %d", f.name, n, tries)
		}
	}
}

// The control for TestWANDefaultSourceRate: WAN without role=wan has no rate, and one source opens all
// it tries.
func TestWANDefaultSourceRateUntagged(t *testing.T) {
	_, _, burst, _ := fw.ParseConnRate(fw.DefaultWANConnRate)
	tries := burst + 300
	l := newConnLimitLab(t, "")
	if strings.Contains(chainText(t, l.b.NS, "pair_WAN.LAN"), "limit rate over") {
		t.Error("a rate on a pair from a zone without role=wan")
	}
	for _, f := range fams {
		l.b.NS.Try("conntrack", "-F")
		a, _, _ := l.sources(f)
		if n, _ := openClose(t, l.wan.ns, a, l.server(f), tries, 256, 0); n != tries {
			t.Errorf("%s untagged: %d of %d", f.name, n, tries)
		}
	}
}

// A new rate takes effect at once, each family: a source that spent a burst of 3 at 3 a minute opens 5
// more as soon as the rate is raised, as the bucket starts again with the new rate (an element keeps
// the rate it was made with, so the same set would have held it). The control is the refusal at the
// old rate before the change.
func TestANewConnectionRateTakesEffect(t *testing.T) {
	l := newConnLimitLab(t, "")
	var pol string
	for _, f := range fams {
		a, _, _ := l.sources(f)
		l.setPair(t, &pol, obj{"source-connection-rate": "3/minute:3"})
		first, _ := openClose(t, l.wan.ns, a, l.server(f), 5, 5, 0)
		again, _ := openClose(t, l.wan.ns, a, l.server(f), 2, 2, 0)
		l.setPair(t, &pol, obj{"source-connection-rate": "100/minute:100"})
		more, _ := openClose(t, l.wan.ns, a, l.server(f), 5, 5, 0)
		t.Logf("%s: %d of 5 at 3 a minute, %d of 2 more, then %d of 5 at 100 a minute", f.name, first, again, more)
		if first != 3 || again != 0 || more != 5 {
			t.Errorf("%s: %d of 5, %d of 2 more, then %d of 5 after the change: wanted 3, 0, then 5", f.name, first, again, more)
		}
		// Back to a rate whose set this source has no element in yet, for the next family.
		l.setPair(t, &pol, obj{"source-connection-rate": "none"})
	}
}
