//go:build linux

package netdev

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ti-mo/conntrack"
	"github.com/vishvananda/netns"

	"flintwall.org/flintwall/internal/recon"
)

// flushBox is a namespace's d0 with WAN addresses in both families, and owned default routes by it.
func flushBox(t *testing.T) (*Kernel, *Routes, *RoutesDesired) {
	t.Helper()
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	_ = exec.Command("ip", "link", "del", "d0").Run()
	ip("link", "set", "lo", "up")
	ip("link", "add", "d0", "type", "dummy")
	ip("link", "set", "d0", "up")
	ip("addr", "add", "198.51.100.17/24", "dev", "d0")
	ip("-6", "addr", "add", "2001:db8:a1::1/64", "dev", "d0", "nodad")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "d0").Run() })
	k, s, _ := freshKernel(t, t.TempDir())
	d := &RoutesDesired{}
	return k, s, d
}

// owned puts the two default routes in, as Flintwall's, and on record.
func ownDefaults(t *testing.T, k *Kernel) {
	t.Helper()
	for _, c := range [][]string{
		{"route", "replace", "default", "via", "198.51.100.1", "dev", "d0", "proto", "4", "metric", "20"},
		{"-6", "route", "replace", "default", "via", "2001:db8:a1::2", "dev", "d0", "proto", "4", "metric", "1024"},
	} {
		if out, err := exec.Command("ip", c...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", c, err, out)
		}
	}
	for _, key := range []string{key4, key6} {
		if err := k.ownRoute(key); err != nil {
			t.Fatal(err)
		}
	}
}

func withdrawOps(d *RoutesDesired) []recon.Op {
	return []recon.Op{
		{Kind: "withdraw", Object: key4, Data: routeAction{Do: "withdraw", Key: key4, D: d, Flush: []string{"d0"}, FlushFamily: 4, FlushAll: true}},
		{Kind: "withdraw", Object: key6, Data: routeAction{Do: "withdraw", Key: key6, D: d, Flush: []string{"d0"}, FlushFamily: 6, FlushAll: true}},
	}
}

// A-1215: a withdrawal returns before its flush, which runs after it with its progress in the route's
// status; both families. The control: the route is gone from the kernel when Apply returns, and the
// flush did run, for each family's address, once let go.
func TestWithdrawReturnsBeforeTheFlush(t *testing.T) {
	if inOwnNetns(t) {
		return
	}
	k, s, d := flushBox(t)
	ownDefaults(t, k)
	f := newFakeKill()
	k.flushQ.kill = f.kill
	// A run that held the withdrawal would hold it this long, the fake's runs ending at the deadline.
	was := flushRunDeadline
	flushRunDeadline = 3 * time.Second
	defer func() { flushRunDeadline = was }()
	t0 := time.Now()
	if err := s.Apply(context.Background(), withdrawOps(d)); err != nil {
		t.Fatal(err)
	}
	took := time.Since(t0)
	if took > time.Second {
		t.Errorf("the withdrawal took %s: it waited for its flush", took.Round(time.Millisecond))
	}
	for _, c := range [][]string{{"-4", "default", "20"}, {"-6", "default", "1024"}} {
		if kernelHas(t, c[0], c[1], c[2]) {
			t.Errorf("%s default still in the kernel after the withdrawal", c[0])
		}
	}
	waitStart(t, f, 1)
	waitStart(t, f, 2)
	for _, key := range []string{key4, key6} {
		waitState(t, &k.flushQ, key, "running")
	}
	t.Logf("the withdrawal returned in %s, with both flushes still running", took.Round(time.Millisecond))
	f.release[1] <- nil
	f.release[2] <- nil
	k.flushQ.wg.Wait()
	// Each route's run was for d0's address of its own family.
	for key, want := range map[string]netip.Addr{key4: wan4, key6: wan6} {
		st, _, last := k.flushQ.status(key)
		if st != "done" || last == nil || len(last.Addrs) != 1 || last.Addrs[0] != want {
			t.Errorf("%s: %s, last %+v; want done, for %s", key, st, last, want)
		}
	}
}

// natLab makes real NATed flows through this namespace, as a box forwards them (the kernel keeps a
// flow's NAT status only for NAT it did itself, so made-up entries can't stand in): a LAN namespace
// behind veth lan0, source-NAT by nftables out of d0 to the WAN's address in each family, from
// 10.1.0.2 and fd00::2, to another address from 10.1.0.3, and none from 10.1.0.4. d0 is a dummy, so
// what leaves by it goes nowhere, and UDP flows are held for ten minutes. It returns the LAN's name.
func natLab(t *testing.T) string {
	t.Helper()
	lan := fmt.Sprintf("ftlan%d", os.Getpid())
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	run("ip", "netns", "add", lan)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", lan).Run() })
	_ = exec.Command("ip", "link", "del", "lan0").Run()
	run("ip", "link", "add", "lan0", "type", "veth", "peer", "name", "lan0p")
	run("ip", "link", "set", "lan0p", "netns", lan, "name", "eth0")
	run("ip", "link", "set", "lan0", "up")
	run("ip", "addr", "add", "10.1.0.1/24", "dev", "lan0")
	run("ip", "-6", "addr", "add", "fd00::1/64", "dev", "lan0", "nodad")
	in := func(args ...string) { t.Helper(); run(append([]string{"ip", "netns", "exec", lan}, args...)...) }
	in("ip", "link", "set", "lo", "up")
	in("ip", "link", "set", "eth0", "up")
	for _, a := range []string{"10.1.0.2/24", "10.1.0.3/24", "10.1.0.4/24"} {
		in("ip", "addr", "add", a, "dev", "eth0")
	}
	in("ip", "-6", "addr", "add", "fd00::2/64", "dev", "eth0", "nodad")
	in("ip", "route", "add", "default", "via", "10.1.0.1")
	in("ip", "-6", "route", "add", "default", "via", "fd00::1")
	run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1", "net.netfilter.nf_conntrack_udp_timeout=600")
	nft := `table ip fwflush {
	chain post {
		type nat hook postrouting priority 100;
		ip saddr 10.1.0.2 oifname "d0" snat to 198.51.100.17
		ip saddr 10.1.0.3 oifname "d0" snat to 198.51.100.99
	}
}
table ip6 fwflush {
	chain post {
		type nat hook postrouting priority 100;
		ip6 saddr fd00::2 oifname "d0" snat to 2001:db8:a1::1
	}
}
`
	f := t.TempDir() + "/nat.nft"
	if err := os.WriteFile(f, []byte(nft), 0o600); err != nil {
		t.Fatal(err)
	}
	run("nft", "-f", f)
	t.Cleanup(func() {
		_ = exec.Command("nft", "delete", "table", "ip", "fwflush").Run()
		_ = exec.Command("nft", "delete", "table", "ip6", "fwflush").Run()
	})
	return lan
}

// makeFlows sends one UDP packet for each of n flows from the LAN, from index from on, so two calls'
// flows differ: a quarter from the address NATed to the WAN's (one in five of those IPv6), a quarter
// from the one NATed elsewhere, half from the one not NATed. The kernel's table is what the test then
// reads; this only asks for it.
func makeFlows(t *testing.T, lan string, n, from int) {
	t.Helper()
	cmd := exec.Command("ip", "netns", "exec", lan, os.Args[0], "-test.run=^TestHelperSendFlows$")
	cmd.Env = append(os.Environ(), fmt.Sprintf("FLINTWALL_SEND_FLOWS=%d,%d", n, from))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sending flows: %v: %s", err, out)
	}
}

// TestHelperSendFlows is makeFlows's sender, run in the LAN namespace. It is not a test.
func TestHelperSendFlows(t *testing.T) {
	spec := os.Getenv("FLINTWALL_SEND_FLOWS")
	if spec == "" {
		t.Skip("a helper: makeFlows runs it")
	}
	var n, from int
	if _, err := fmt.Sscanf(spec, "%d,%d", &n, &from); err != nil {
		t.Fatal(err)
	}
	socks, err := lanSockets()
	if err != nil {
		t.Fatal(err)
	}
	if err := sendFlows(socks, n, from); err != nil {
		t.Fatal(err)
	}
}

// lanSockets opens the LAN's sending sockets, one per source address, in the namespace the calling
// thread is in.
func lanSockets() (map[string]*net.UDPConn, error) {
	socks := map[string]*net.UDPConn{}
	for _, src := range []string{"10.1.0.2", "10.1.0.3", "10.1.0.4", "fd00::2"} {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(src), Port: 40000})
		if err != nil {
			return nil, err
		}
		_ = c.SetWriteBuffer(8 << 20)
		socks[src] = c
	}
	return socks, nil
}

// lanSocketsIn opens them in the named namespace, from this process, so a test can send at once when
// it has to: a socket stays in the namespace it was made in.
func lanSocketsIn(t *testing.T, lan string) map[string]*net.UDPConn {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	here, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer here.Close()
	there, err := netns.GetFromName(lan)
	if err != nil {
		t.Fatal(err)
	}
	defer there.Close()
	if err := netns.Set(there); err != nil {
		t.Fatal(err)
	}
	socks, oerr := lanSockets()
	if err := netns.Set(here); err != nil {
		t.Fatal(err)
	}
	if oerr != nil {
		t.Fatal(oerr)
	}
	t.Cleanup(func() {
		for _, c := range socks {
			c.Close()
		}
	})
	return socks
}

// sendFlows sends one UDP packet for each of n flows, from index from on: a quarter from the address
// NATed to the WAN's (one in five of those IPv6), a quarter from the one NATed elsewhere, half from the
// one not NATed.
func sendFlows(socks map[string]*net.UDPConn, n, from int) error {
	payload := []byte("x")
	for j := 0; j < n; j++ {
		i := from + j
		src := "10.1.0.4"
		switch i % 4 {
		case 0:
			src = "10.1.0.2"
			if i%20 == 0 {
				src = "fd00::2"
			}
		case 1:
			src = "10.1.0.3"
		}
		// Each flow its own destination port and address: 254 addresses of 60,000 ports.
		port := 1024 + i%60000
		host := 1 + (i/60000)%254
		dst := &net.UDPAddr{IP: net.IPv4(203, 0, 113, byte(host)), Port: port}
		if src == "fd00::2" {
			dst = &net.UDPAddr{IP: net.ParseIP(fmt.Sprintf("2001:db8:ffff::%x", host)), Port: port}
		}
		if _, err := socks[src].WriteToUDP(payload, dst); err != nil {
			return fmt.Errorf("flow %d: %w", i, err)
		}
		if j%256 == 255 {
			time.Sleep(200 * time.Microsecond) // the veth's backlog is a thousand packets
		}
	}
	return nil
}

// flowCounts reads conntrack: the flows replying to the WAN's address in each family, to the other
// address, and those not NATed.
func flowCounts(t *testing.T, c *conntrack.Conn) (to4, to6, other, plain int) {
	t.Helper()
	flows, err := c.Dump(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range flows {
		switch d := f.TupleReply.IP.DestinationAddress.Unmap(); {
		case !f.Status.SrcNAT():
			plain++
		case d == wan4:
			to4++
		case d == wan6:
			to6++
		default:
			other++
		}
	}
	return
}

// A-1215 on a real conntrack table of FLINTWALL_FLUSH_FLOWS flows, both families, as root (it makes a
// namespace of its own): the withdrawal returns at once,
// the flows NATed to the WAN's addresses end, and a second withdrawal during the run gets a run of its
// own, which ends the flows made after the first run's dump. The controls: the flows NATed elsewhere
// and those not NATed are all still there, and there were flows to end before.
func TestFlushAfterTheCommitLab(t *testing.T) {
	if os.Getenv("FLINTWALL_FLUSH_FLOWS") == "" {
		t.Skip("a measurement: set FLINTWALL_FLUSH_FLOWS to the flows to make, as root (see the test)")
	}
	if inOwnNetns(t) {
		return
	}
	k, s, d := flushBox(t)
	n := envInt("FLINTWALL_FLUSH_FLOWS", 262144)
	maxApply := time.Duration(envInt("FLINTWALL_FLUSH_MAX_APPLY_MS", 500)) * time.Millisecond
	c, err := conntrack.Dial(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.Flush()
	lan := natLab(t)
	ownDefaults(t, k)
	t0 := time.Now()
	makeFlows(t, lan, n, 0)
	to4, to6, other0, plain0 := flowCounts(t, c)
	t.Logf("sent %d flows in %s; conntrack holds %d NATed to the WAN's IPv4 address, %d to its IPv6 one, %d elsewhere, %d not NATed", n, time.Since(t0).Round(time.Millisecond), to4, to6, other0, plain0)
	if to4+to6 < n/5 || to4 == 0 || to6 == 0 || other0 == 0 || plain0 == 0 {
		t.Fatalf("conntrack holds %d+%d flows to end, %d elsewhere, %d not NATed: too few of %d sent to measure on, with both families", to4, to6, other0, plain0, n)
	}
	late := lanSocketsIn(t, lan) // ready now, so the late flows go out at once when it's time
	t1 := time.Now()
	if err := s.Apply(context.Background(), withdrawOps(d)); err != nil {
		t.Fatal(err)
	}
	took := time.Since(t1)
	st4, _, _ := k.flushQ.status(key4)
	t.Logf("first withdrawal returned in %s; IPv4 flush %q", took.Round(time.Millisecond), st4)
	if took > maxApply {
		t.Errorf("the withdrawal took %s, over %s: it waited for its flush", took.Round(time.Millisecond), maxApply)
	}
	if st4 != "running" {
		t.Errorf("right after the withdrawal the IPv4 flush is %q, want running", st4)
	}
	// Wait for the first IPv4 run's dump to be taken, then make flows it can't have seen, and withdraw
	// again: they are the second run's to end.
	deadline := time.Now().Add(time.Minute)
	for {
		k.flushQ.mu.Lock()
		p := k.flushQ.routes[key4].progress
		k.flushQ.mu.Unlock()
		if p.Total > 0 {
			t.Logf("the first IPv4 run's dump is in: %d flows to look at", p.Total)
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the first run's dump never came")
		}
		time.Sleep(5 * time.Millisecond)
	}
	ownDefaults(t, k) // the way out again, which the late flows need to be made at all
	if err := sendFlows(late, 4000, n); err != nil {
		t.Fatal(err)
	}
	t2 := time.Now()
	if err := s.Apply(context.Background(), withdrawOps(d)); err != nil {
		t.Fatal(err)
	}
	took2 := time.Since(t2)
	st4, prog4, _ := k.flushQ.status(key4)
	t.Logf("second withdrawal returned in %s; IPv4 flush %q, %s", took2.Round(time.Millisecond), st4, prog4)
	if took2 > maxApply {
		t.Errorf("the second withdrawal took %s, over %s", took2.Round(time.Millisecond), maxApply)
	}
	if st4 != "running, another queued" {
		t.Errorf("a withdrawal during the run: IPv4 flush %q, want running, another queued", st4)
	}
	// Read after the second withdrawal, as a dump of the whole table takes about as long as a run: the
	// flows NATed elsewhere and not NATed, which no flush may end.
	l4, l6, lother, lplain := flowCounts(t, c)
	t.Logf("with the late flows made: conntrack holds %d+%d to the WAN (being ended), %d elsewhere, %d not NATed", l4, l6, lother, lplain)
	t3 := time.Now()
	k.flushQ.wg.Wait()
	t.Logf("the flushes finished %s after the second withdrawal returned", time.Since(t3).Round(time.Millisecond))
	for _, key := range []string{key4, key6} {
		st, _, last := k.flushQ.status(key)
		k.flushQ.mu.Lock()
		runs := k.flushQ.routes[key].runs
		k.flushQ.mu.Unlock()
		t.Logf("%s: %s after %d runs, last %s", key, st, runs, last)
		if st != "done" || runs != 2 {
			t.Errorf("%s: %q after %d runs, want done after 2", key, st, runs)
		}
	}
	a4, a6, other, plain := flowCounts(t, c)
	if a4 != 0 || a6 != 0 {
		t.Errorf("%d IPv4 and %d IPv6 flows NATed to the WAN are left", a4, a6)
	}
	if other != lother || plain != lplain || other <= other0 || plain <= plain0 {
		t.Errorf("flows NATed elsewhere %d (were %d), not NATed %d (were %d): the flush ended what wasn't its own", other, lother, plain, lplain)
	}
	// What the second run ended has to include the late flows: the first had taken its dump before
	// they were made.
	_, _, last := k.flushQ.status(key4)
	_, _, last6 := k.flushQ.status(key6)
	if last == nil || last6 == nil || last.Count+last6.Count == 0 {
		t.Errorf("the second runs ended nothing: %v %v", last, last6)
	}
}
