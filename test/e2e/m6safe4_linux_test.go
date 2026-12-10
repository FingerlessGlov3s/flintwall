//go:build linux

package e2e

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// T-SAFE-4 in full: the box in a network namespace of its own, with its firewall on, its port's
// addresses from config, and an operator's SSH session through all of it. For each of a firewall,
// a route, an address and a service change, on IPv4 and on IPv6, the session makes a commit that
// cuts it off, or for the service, cuts off new logins. Without a confirm it's refused, naming why
// (A-128, W-FW-38). With confirm= it's applied, which the kernel shows, a new login fails and the
// session's own command gets no answer, so the cut is real. Nobody confirms, and it reverts by
// itself, which the kernel shows too, and then the session's command is answered: the session
// that made it was never cut. A new login works again after.
func TestM6Lockouts(t *testing.T) {
	l := newLabIn(t, "m6b")
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("daemon log:\n%s", tail(l.dlog.String(), 60))
			if l.sshdLog != nil {
				t.Logf("sshd log:\n%s", tail(l.sshdLog.String(), 40))
			}
		}
	})
	for _, u := range []string{"alice", "carol"} {
		l.pw[u] = password()
	}
	keyFile := filepath.Join(l.work, "alice_key")
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "alice-lab", "-f", keyFile)
	l.key = keyFile
	pub, _ := os.ReadFile(keyFile + ".pub")
	allowed := "allowed-address=192.0.2.0/24,2001:db8:1::/48"
	l.rootOK(
		"/interface/ethernet add default-name=m6h",
		"/interface/loopback add name=park",
		"/firewall/zone add name=parking interfaces=park",
		"/ip/address add interface=m6h address="+srv4+"/24",
		"/ip/address add interface=m6h address=198.51.100.1/24",
		"/ip/address add interface=m6h address="+srv6+"/48",
		"/ipv6/address add interface=m6h address=2001:db8:2::1/64",
		"/system/user add name=alice group=full "+allowed+" password="+l.pw["alice"],
		"/system/user add name=carol group=full "+allowed+" password="+l.pw["carol"],
		"/system/user/ssh-key add user=alice key=\""+strings.TrimSpace(string(pub))+"\"",
		// Dead-peer detection at 20 s x 3: a cut session has a minute, so what's tested is that
		// the revert comes in time, not how long sshd waits.
		"/system/service/ssh set port="+m6Port+" log-level=VERBOSE client-alive-interval=20",
		"/firewall/zone add name=mgmt interfaces=m6h management=ssh",
		"/commit confirm=10m message=lab",
		"/confirm")
	l.startSSHD()
	box := func(args ...string) string {
		out, _ := exec.Command("ip", append([]string{"netns", "exec", l.box}, args...)...).CombinedOutput()
		return string(out)
	}
	ok, bad := 0, 0
	check := func(name string, cond bool, detail ...any) {
		t.Helper()
		if cond {
			ok++
			t.Logf("ok   %s", name)
			return
		}
		bad++
		t.Errorf("FAIL %s: %v", name, detail)
	}
	// The control for the whole test: with nothing changed, both families log in.
	for _, from := range []string{cli4, cli6} {
		r := l.ssh("alice", from, "key:"+l.key, "/system/identity get name", "")
		check("before anything, a key login from "+from, r.code == 0, r)
	}
	nft := func() string { return box("nft", "list", "table", "inet", "flintwall") }
	sshdConfig := func() string {
		data, _ := os.ReadFile(filepath.Join(l.work, "sshd", "sshd_config"))
		return string(data)
	}
	type lockCase struct {
		kind, from string
		// lines are typed before the commit.
		lines []string
		// cuts says the session itself stalls, as well as new logins failing.
		cuts bool
		// during says the kernel or sshd has the change, and before that it's back as it was.
		during func() bool
		// ack is a warning of the change's own to acknowledge, beside the confirm.
		ack string
	}
	addr := func(a string) func() bool {
		return func() bool { return !strings.Contains(box("ip", "addr", "show", "dev", "m6h"), a) }
	}
	// The port's place in nft's input dispatch: what arrives on m6h for the box goes to the
	// parking zone's pair to self while the change is in force, and to mgmt's otherwise.
	dispatch := regexp.MustCompile(`"m6h" : jump pair_(\w+)\.self\b`)
	parked := func() bool {
		m := dispatch.FindStringSubmatch(nft())
		return m != nil && m[1] == "parking"
	}
	cases := []lockCase{
		{"firewall", cli4, []string{"/firewall/zone set mgmt interfaces=park", "/firewall/zone set parking interfaces=m6h"}, true, parked, ""},
		{"firewall", cli6, []string{"/firewall/zone set mgmt interfaces=park", "/firewall/zone set parking interfaces=m6h"}, true, parked, ""},
		{"route", cli4, []string{"/ip/route add dst-address=" + cli4 + "/32 type=blackhole"}, true,
			func() bool { return strings.Contains(box("ip", "route", "show", "type", "blackhole"), cli4) }, "W-ROUTE-CONNECTED"},
		{"route", cli6, []string{"/ipv6/route add dst-address=" + cli6 + "/128 type=blackhole"}, true,
			func() bool { return strings.Contains(box("ip", "-6", "route", "show", "type", "blackhole"), cli6) }, "W-ROUTE-CONNECTED"},
		{"address", cli4, []string{"/ip/address print where address=" + srv4 + "/24", "/ip/address set 0 address=192.0.2.2/24"}, true,
			addr("inet " + srv4 + "/24"), ""},
		{"address", cli6, []string{"/ipv6/address print where address=" + srv6 + "/48", "/ipv6/address set 0 address=2001:db8:1::2/48"}, true,
			addr("inet6 " + srv6 + "/48"), ""},
		{"service", cli4, []string{"/system/service/ssh set allowed-from=198.51.100.0/24"}, false,
			func() bool { return strings.Contains(sshdConfig(), "Match Address *,!198.51.100.0/24") }, ""},
		{"service, an IPv6 listen-address", cli6, []string{"/system/service/ssh set listen-address=2001:db8:2::1"}, false,
			func() bool { return strings.Contains(sshdConfig(), "ListenAddress [2001:db8:2::1]") }, ""},
	}
	for _, c := range cases {
		name := c.kind + " from " + c.from
		if only := os.Getenv("FLINTWALL_SAFE4_ONLY"); only != "" && !strings.HasPrefix(c.kind, only) {
			continue
		}
		check(name+": the kernel is as before", !c.during(), nft())
		p := l.interactive("carol", c.from, l.pw["carol"])
		p.expect(`\[carol@flintwall\] > `, 20*time.Second)
		for _, line := range c.lines {
			p.send(line + "\r")
		}
		staged := fmt.Sprintf(`\[\+%d\] > `, len(c.lines)-strings.Count(strings.Join(c.lines, "\n"), " print "))
		p.expect(staged, 10*time.Second)
		// Without a confirm, it's refused, and nothing changes.
		p.mark()
		p.send("/commit\r")
		refusal := p.expect(`needs a confirm`, 15*time.Second)
		check(name+": refused without a confirm", strings.Contains(refusal, "E-CONFIRM-1") && strings.Contains(refusal, "confirm time") && !c.during(), refusal)
		if c.kind == "route" {
			check(name+": refused by the lockout check, as A-128's list has no routes", strings.Contains(refusal, "W-FW-38"), refusal)
		}
		p.expect(staged, 10*time.Second)
		p.mark()
		commit := "/commit confirm=30s"
		if c.ack != "" {
			commit += " acknowledge=" + c.ack
		}
		p.send(commit + "\r")
		applied := time.Now()
		in := false
		for time.Since(applied) < 20*time.Second && !in {
			in = c.during()
			time.Sleep(200 * time.Millisecond)
		}
		check(name+": applied with a confirm, read from the kernel", in, p.text(), nft())
		if !c.cuts {
			p.expect(`<CONFIRM`, 10*time.Second)
		}
		r := l.ssh("alice", c.from, "key:"+l.key, "/system/identity get name", "")
		check(name+": a new login fails while it's in force", r.code == 255, r)
		p.mark()
		p.send("/system/user get alice group\r")
		if c.cuts {
			time.Sleep(3 * time.Second)
			check(name+": the session's own command gets no answer while it's in force", !strings.Contains(p.text(), "full"), p.text())
		}
		back := false
		for time.Since(applied) < 75*time.Second && !back {
			back = !c.during()
			time.Sleep(500 * time.Millisecond)
		}
		took := time.Since(applied).Round(time.Second)
		check(fmt.Sprintf("%s: reverted by itself in %s, read from the kernel", name, took), back && took >= 25*time.Second, took)
		answer := p.expect(`full`, 75*time.Second)
		check(name+": the session that made it was never cut, and its command is answered", strings.Contains(answer, "full") && !p.exited(0), answer)
		ran := time.Now()
		for time.Since(ran) < 15*time.Second {
			if r = l.ssh("alice", c.from, "key:"+l.key, "/system/identity get name", ""); r.code == 0 {
				break
			}
			time.Sleep(time.Second)
		}
		check(name+": a new login works again after the revert", r.code == 0, r)
		p.send("exit\r")
		p.exited(10 * time.Second)
	}
	t.Logf("T-SAFE-4: %d passed, %d failed", ok, bad)
	if only := os.Getenv("FLINTWALL_SAFE4_ONLY"); only != "" && only != "extras" {
		return
	}

	// allowed-from by alias (A-185), with the firewall on: the management row matches the alias's
	// sets and sshd's Match has its prefixes, so a source outside it is dropped by the firewall,
	// before sshd, on both families. An entry added with no commit is followed by both.
	l.rootOK("/firewall/alias-list add name=admins type=network entries="+cli4+"/32,"+cli6+"/128",
		"/system/service/ssh set allowed-from=admins", "/commit confirm=5m", "/confirm")
	for _, x := range []struct {
		from string
		in   bool
	}{{cli4, true}, {cli4b, false}, {cli6, true}, {cli6same, false}} {
		r := l.ssh("alice", x.from, "key:"+l.key, "/system/identity get name", "")
		if x.in {
			check("allowed-from=admins: "+x.from+", in the alias, logs in", r.code == 0, r)
		} else {
			check("allowed-from=admins: "+x.from+", outside it, is dropped by the firewall, not refused by sshd", r.code == 255 && strings.Contains(r.stderr, "timed out"), r)
		}
	}
	check("the management row matches the alias's sets", strings.Contains(nft(), "saddr @l_admins_v4") && strings.Contains(nft(), "saddr @l_admins_v6"), tail(nft(), 40))
	check("sshd's Match has the alias's prefixes", strings.Contains(sshdConfig(), "Match Address *,!192.0.2.10/32,!2001:db8:1::10/128"), sshdConfig())
	l.rootOK("/firewall/alias-list/entry add-dynamic alias=admins address=" + cli4b + " owner=lab")
	followed := false
	for start := time.Now(); time.Since(start) < 75*time.Second && !followed; time.Sleep(2 * time.Second) {
		// The alias's ranges merge, so the new address may be in a wider prefix than its own.
		for _, l := range strings.Split(sshdConfig(), "\n") {
			if rest, ok := strings.CutPrefix(l, "Match Address *,"); ok {
				for _, p := range strings.Split(rest, ",") {
					if pr, err := netip.ParsePrefix(strings.TrimPrefix(p, "!")); err == nil && pr.Contains(netip.MustParseAddr(cli4b)) {
						followed = true
					}
				}
			}
		}
	}
	r := l.ssh("alice", cli4b, "key:"+l.key, "/system/identity get name", "")
	check("an entry added with no commit reaches sshd's Match, and lets "+cli4b+" in", followed && r.code == 0, r, sshdConfig())
	l.rootOK("/system/service/ssh unset allowed-from", "/commit confirm=5m", "/confirm")

	// listen-address by interface: sshd binds m6h's addresses, both families.
	l.rootOK("/system/service/ssh set listen-address=m6h", "/commit confirm=5m", "/confirm")
	cfg := sshdConfig()
	check("listen-address=m6h binds its addresses", strings.Contains(cfg, "ListenAddress "+srv4) && strings.Contains(cfg, "ListenAddress ["+srv6+"]") &&
		!strings.Contains(cfg, "ListenAddress 127.0.0.1"), cfg)
	for _, from := range []string{cli4, cli6} {
		r := l.ssh("alice", from, "key:"+l.key, "/system/identity get name", "")
		check("a login to m6h's address from "+from, r.code == 0, r)
	}
	l.rootOK("/system/service/ssh unset listen-address", "/commit confirm=5m", "/confirm")

	// Completion: the built-in services for dst-service, and a kernel port no row names (A-115).
	run(t, "ip", "-n", l.box, "link", "add", "k6p", "type", "dummy")
	p := l.interactive("carol", cli4, l.pw["carol"])
	p.expect(`\[carol@flintwall\] > `, 20*time.Second)
	p.mark()
	p.send("/firewall/rule add dst-service=ht\t\t")
	got := p.expect(`https`, 10*time.Second)
	check("Tab offers the built-in services", strings.Contains(got, "http"), got)
	p.send("\x15")
	p.mark()
	p.send("/firewall/zone set parking interfaces=k6\t")
	got = p.expect(`k6p`, 10*time.Second)
	check("Tab offers a kernel port no row names", strings.Contains(got, "k6p"), got)
	p.send("\x15exit\r")
	p.exited(10 * time.Second)
	t.Logf("T-SAFE-4 and the rest: %d passed, %d failed", ok, bad)
}
