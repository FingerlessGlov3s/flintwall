//go:build linux

package nettest

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestRPKICacheRefusesTheVersionOften is the regression test of the image's BIRD patch
// fix-socket-rx-closed-use-after-free (A-3580). A cache that speaks RTR version 0 only, and a cache row
// whose min-version is 1: every session BIRD starts sends a version 1 query, the cache answers with an
// Error Report (unsupported version, its own 0), and BIRD's RPKI rx hook, reading it, gives the session up
// and closes its own socket. BIRD 3.4.0's I/O loop then read the socket again after it was freed, and
// segfaulted whenever its memory had gone back (TestEveryRPKISetting's min-version case, 2 of 2 on -r104).
//
// The test has BIRD do that at least refusalsEach times over each family's transport, and requires one BIRD
// process throughout and no BIRD crash in the kernel log (the watch requireBIRD starts, read again here
// after each family so a crash names its family). The cache's count of refused queries from each of the
// box's addresses is the positive control that the path ran that often; and with min-version unset the
// session comes up, at version 0, on the same BIRD.
const refusalsEach = 20

func TestRPKICacheRefusesTheVersionOften(t *testing.T) {
	requireBIRD(t)
	from, err := kmsgNext()
	if err != nil {
		t.Fatal(err)
	}
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	veth(t, b.NS, "wan0", isp, "isp0")
	isp.Run("sysctl", "-w", "net.ipv6.conf.isp0.keep_addr_on_down=1")
	isp.IP("addr", "add", rtrFar4+"/29", "dev", "isp0")
	isp.IP("-6", "addr", "add", rtrFar6+"/64", "dev", "isp0", "nodad")
	srv := startRTR(t, isp, "[::]:323")
	srv.set(func() { srv.maxVer = 0 })
	srv.roas = []rtrROA{{"198.51.100.0/24", 24, 64500}}
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": rtrBox4 + "/29", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": rtrBox6 + "/64", "interface": "wan0"})
	id := x.Add("/routing/rpki", obj{"name": "cacheA", "remote": rtrFar4, "min-version": 1, "retry": 1, "retry-keep": true})
	x.Commit()
	e := &rpkiEnv{t: t, b: b, srv: srv, cache: id}

	birdPID := func() string {
		out, _ := exec.Command("pidof", "bird").Output()
		return strings.TrimSpace(string(out))
	}
	var pid string
	if !poll(30*time.Second, func() bool { pid = birdPID(); return pid != "" }) {
		t.Fatal("no BIRD process after the commit")
	}
	crashed := func(stage string) {
		t.Helper()
		lines, err := birdCrashesSince(from)
		if err != nil {
			t.Fatalf("%s: reading the kernel log: %v", stage, err)
		}
		if len(lines) > 0 {
			t.Fatalf("%s: BIRD crashed: %s", stage, strings.Join(lines, " | "))
		}
		if now := birdPID(); now != pid {
			t.Fatalf("%s: BIRD's process was %q and is now %q", stage, pid, now)
		}
	}
	refused := func(addr string) int {
		n := 0
		srv.set(func() { n = srv.refused[addr] })
		return n
	}
	for _, fam := range []struct{ name, remote, box string }{{"IPv4", rtrFar4, rtrBox4}, {"IPv6", rtrFar6, rtrBox6}} {
		if fam.remote != rtrFar4 {
			x := b.Begin()
			x.Set("/routing/rpki", id, obj{"remote": fam.remote})
			x.Commit()
			if !poll(30*time.Second, func() bool { pid = birdPID(); return pid != "" }) {
				t.Fatalf("%s: no BIRD process after the commit", fam.name)
			}
		}
		start := refused(fam.box)
		got := start
		ok := poll(180*time.Second, func() bool {
			got = refused(fam.box)
			if birdPID() != pid {
				return true
			}
			return got-start >= refusalsEach
		})
		crashed(fam.name)
		if !ok {
			t.Fatalf("%s: the cache refused %d version 1 queries from %s in 180 s, not %d, so the case did not run: %v",
				fam.name, got-start, fam.box, refusalsEach, e.proto())
		}
		t.Logf("%s: %d sessions refused for their version, BIRD %s throughout", fam.name, got-start, pid)
	}
	// The control: the same cache with min-version unset is taken at version 0, by the same BIRD.
	x = b.Begin()
	x.Set("/routing/rpki", id, obj{"min-version": nil})
	x.Commit()
	if !poll(120*time.Second, func() bool { return rpkiLine("Status")(e) == "Established" }) {
		t.Fatalf("with min-version unset the cache is %q: %v", rpkiLine("Status")(e), e.proto())
	}
	if v := rpkiLine("Protocol version")(e); v != "0" {
		t.Errorf("with min-version unset the session is at version %q, not 0", v)
	}
	if !poll(30*time.Second, func() bool { return roaHas(4, "198.51.100.0/24-24 AS64500")(e) == "present" }) {
		t.Errorf("the cache's ROA is not in fw_roa4 once the session is up")
	}
	crashed("the control")
}
