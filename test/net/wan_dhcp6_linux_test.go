//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pdLab is a DHCPv6 lab: Kea delegating /56s, and a LAN with three kinds of address on it, a
// /64 from the delegated pool, a ULA from a static pool and a static GUA, so what mustn't move
// is beside what must.
type pdLab struct {
	*dhcpLab
	lan    *NS
	client string // the /ipv6/dhcp-client row
	kopts  keaOpts
	stopK  func()
}

const (
	pdFirst  = "2001:db8:a00::/40"
	pdSecond = "2001:db8:b00::/40"
)

func newPDLab(t *testing.T, firewall bool, k keaOpts) *pdLab { return newPDLabRow(t, firewall, k, nil) }

// newPDLabRow is newPDLab with more fields on the client's row.
func newPDLabRow(t *testing.T, firewall bool, k keaOpts, extra obj) *pdLab {
	t.Helper()
	l := &pdLab{dhcpLab: newDHCPLab(t, firewall), kopts: k}
	l.lan = newNS(t, "lan")
	veth(t, l.b.NS, "lan0", l.lan, "e0")
	// A default on the WAN, as the ISP's RA would give, so the delegation counts as usable.
	l.b.NS.IP("-6", "route", "add", "default", "via", "2001:db8:ff::1", "dev", "wan0", "onlink")
	l.stopK = l.kea(t, k)
	l.b.Start()
	x := l.b.Begin()
	x.Add("/ipv6/pool", obj{"name": "isp"})
	x.Add("/ipv6/pool", obj{"name": "ula", "prefix": "fd00:db8:9::/48"})
	x.Add("/ipv6/address", obj{"address": "::1/64", "interface": "lan0", "from-pool": "isp", "subnet-id": "1", "no-dad": true})
	x.Add("/ipv6/address", obj{"address": "::1/64", "interface": "lan0", "from-pool": "ula", "subnet-id": "1", "no-dad": true})
	x.Add("/ipv6/address", obj{"address": "2001:db8:77::1/64", "interface": "lan0", "no-dad": true})
	row := obj{"interface": "wan0", "pool-name": "isp", "prefix-length": 56}
	for k, v := range extra {
		row[k] = v
	}
	l.client = x.Add("/ipv6/dhcp-client", row)
	x.Commit()
	return l
}

func (l *pdLab) status(t *testing.T) obj { return l.b.Status("/ipv6/dhcp-client", l.client) }

// waitPrefix waits for the client to hold a delegation that starts as given, and returns it.
func (l *pdLab) waitPrefix(t *testing.T, start string, within time.Duration) string {
	t.Helper()
	var p string
	until(t, within, "a delegation in "+start, func() (bool, string) {
		st := l.status(t)
		p = fmt.Sprint(st["prefix"])
		return strings.HasPrefix(p, start), fmt.Sprint(st) + "\n" + tail(l.b.Log(), 15)
	})
	return p
}

func (l *pdLab) lanAddrs() map[string]kaddr {
	out := map[string]kaddr{}
	for _, a := range l.b.NS.addrsJSON("lan0") {
		if a.Scope == "global" {
			out[fmt.Sprintf("%s/%d", a.Local, a.Prefixlen)] = a
		}
	}
	return out
}

func (l *pdLab) waitLAN(t *testing.T, want, gone []string) {
	t.Helper()
	until(t, 15*time.Second, "the LAN's addresses", func() (bool, string) {
		have := l.lanAddrs()
		for _, w := range want {
			if _, ok := have[w]; !ok {
				return false, fmt.Sprintf("want %v and not %v, have %v", want, gone, have)
			}
		}
		for _, g := range gone {
			if _, ok := have[g]; ok {
				return false, fmt.Sprintf("want %v and not %v, have %v", want, gone, have)
			}
		}
		return true, ""
	})
}

// wantDeprecated checks the kernel holds an address with a preferred lifetime of 0 and some valid
// lifetime left: an old prefix's piece, kept for the hosts still using it (A-104).
func (l *pdLab) wantDeprecated(t *testing.T, addr string) {
	t.Helper()
	a, ok := l.lanAddrs()[addr]
	if !ok || lifeSecs(a.Preferred) != 0 || lifeSecs(a.Valid) <= 0 {
		t.Errorf("%s should be deprecated, preferred 0 with valid left: %+v %v", addr, a, ok)
	}
}

func (n *NS) hasUnreachable(prefix string) bool {
	for _, r := range n.routes(ipv6, "main") {
		if r["dst"] == prefix && r["type"] == "unreachable" {
			return true
		}
	}
	return false
}

// T-DHCP6-4's delegation, and A-105 and RFC 7084's null route, on IPv6. With no router
// advertisement from the ISP, dhcpcd asks at once and leaves accept_ra as it was (A-226). The
// delegation feeds the pool, and the LAN's /64 is the pool's piece at its subnet-id, while the ULA
// and the static GUA beside it are their own. Traffic from the ISP to a part of the delegation no
// LAN uses gets an ICMPv6 unreachable from the box, read from a capture, and the LAN's own /64
// answers, the control. The ISP then delegates another prefix: the log says prefix-changed, the
// LAN's /64 moves to the new prefix at the same subnet-id, the old one stays deprecated, the pool lists the
// old one as previous until its valid lifetime ends, the ULA and the GUA haven't moved, and the
// prefix history has both. A restart of the core and of dhcpcd releases nothing, read from Kea's
// own log, and keeps the deprecation.
func TestDHCPv6Delegation(t *testing.T) {
	l := newPDLab(t, false, keaOpts{pdPrefix: "2001:db8:a00::", pdPoolLen: 40, delegatedLen: 56, preferred: 600, valid: 1200, renew: 300, rebind: 480})
	ra := l.b.NS.Sysctl("net.ipv6.conf.wan0.accept_ra")
	first := l.waitPrefix(t, "2001:db8:a00:", 30*time.Second)
	if first != "2001:db8:a00::/56" {
		t.Fatalf("the first delegation from Kea's pool should be its first /56: %s", first)
	}
	if got := l.b.NS.Sysctl("net.ipv6.conf.wan0.accept_ra"); got != ra {
		t.Errorf("dhcpcd changed accept_ra on the WAN from %s to %s", ra, got)
	}
	st := l.status(t)
	if st["status"] != "bound" || !strings.HasPrefix(fmt.Sprint(st["address"]), "2001:db8:ff::1") || fmt.Sprint(st["dns-servers"]) != "[2001:db8:ff::53]" ||
		fmt.Sprint(st["domain-search"]) != "[example.net]" || st["t1"] != "5m" || st["t2"] != "8m" || st["server-duid"] == "" || st["duid"] == "" || st["iaid"] == "" {
		t.Errorf("status: %v", st)
	}
	if opts := fmt.Sprint(st["options"]); !strings.Contains(opts, "25 ia_pd raw=") || !strings.Contains(opts, "23 name_servers raw=20010db800ff00000000000000000053") {
		t.Errorf("options should show IA_PD and the DNS servers raw: %s", opts)
	}
	l.waitLAN(t, []string{"2001:db8:a00:1::1/64", "fd00:db8:9:1::1/64", "2001:db8:77::1/64"}, nil)
	na := fmt.Sprint(st["address"])
	if a, ok := l.b.NS.addrStarting("wan0", na); !ok || a.Prefixlen != 128 || lifeSecs(a.Valid) <= 0 || lifeSecs(a.Valid) > 1200 {
		t.Errorf("the IA_NA address on wan0 should be a /128 with the lease's lifetime: %+v %v", a, ok)
	}
	pool := l.b.Status("/ipv6/pool", "isp")
	if pool["actual-prefix"] != first || pool["state"] != "delegated" || !strings.Contains(fmt.Sprint(pool["allocations"]), "2001:db8:a00:1::/64 subnet-id 1") {
		t.Errorf("pool status: %v", pool)
	}

	// Nor does dhcpcd solicit routers, as router advertisements are the kernel's (A-226): its own log,
	// through a restart, has its DHCPv6 and no router solicitation. A capture can't tell, as the
	// kernel solicits too, measured with no dhcpcd running at all.
	x := l.b.Begin()
	x.Set("/ipv6/dhcp-client", l.client, obj{"use-peer-ntp": true})
	x.Commit()
	until(t, 15*time.Second, "dhcpcd's DHCPv6 after the restart, the control", func() (bool, string) {
		f := l.dhcpcdFiles()
		return strings.Count(f, "soliciting a DHCPv6 lease")+strings.Count(f, "rebinding prior DHCPv6 lease") >= 2, f
	})
	if f := l.dhcpcdFiles(); strings.Contains(f, "soliciting an IPv6 router") {
		t.Errorf("dhcpcd solicited routers:\n%s", f)
	}
	// The null route, and what it does to traffic, with the LAN's own /64 as the control.
	if !l.b.NS.hasUnreachable(first) {
		t.Errorf("no unreachable route for %s in main:\n%s", first, l.b.NS.routeDump())
	}
	l.isp.IP("-6", "route", "add", "2001:db8:a00::/40", "via", na)
	stop := capText(t, l.isp, "isp0", "icmp6")
	l.isp.Try("ping", "-6", "-c", "1", "-W", "2", "2001:db8:a00:5::9")
	if !l.isp.Ping("2001:db8:a00:1::1") {
		t.Errorf("the LAN's own /64 should answer from the ISP")
	}
	text := stop()
	if !strings.Contains(text, "destination unreachable") || !strings.Contains(text, "2001:db8:a00:5::9") {
		t.Errorf("an unused part of the delegation should get an unreachable from the box:\n%s", text)
	}

	// A new prefix from the ISP.
	before := l.lanAddrs()
	l.stopK()
	os.Remove(filepath.Join(l.dir, "srv", "kea", "leases6.csv"))
	k := l.kopts
	k.pdPrefix = "2001:db8:b00::"
	l.stopK = l.kea(t, k)
	time.Sleep(2 * time.Second)
	l.b.Action("/rest/ipv6/dhcp-client/"+l.client+"/action/renew", obj{})
	second := l.waitPrefix(t, "2001:db8:b00:", 40*time.Second)
	l.waitLAN(t, []string{"2001:db8:b00:1::1/64", "fd00:db8:9:1::1/64", "2001:db8:77::1/64", "2001:db8:a00:1::1/64"}, nil)
	l.wantDeprecated(t, "2001:db8:a00:1::1/64")
	after := l.lanAddrs()
	for _, kept := range []string{"fd00:db8:9:1::1/64", "2001:db8:77::1/64"} {
		if before[kept] != after[kept] {
			t.Errorf("%s moved with the delegation: %+v, then %+v", kept, before[kept], after[kept])
		}
	}
	if !hasLog(l.b, "event=prefix-changed", "old="+first, "new="+second) {
		t.Errorf("no prefix-changed with the old and new prefix:\n%s", tail(l.b.Log(), 30))
	}
	pool = l.b.Status("/ipv6/pool", "isp")
	if pool["actual-prefix"] != second || !strings.Contains(fmt.Sprint(pool["previous-prefix"]), first+" until ") {
		t.Errorf("the pool should hold the new prefix and list the old as previous: %v", pool)
	}
	if !l.b.NS.hasUnreachable(second) || l.b.NS.hasUnreachable(first) {
		t.Errorf("the null route should follow the delegation:\n%s", l.b.NS.routeDump())
	}
	h := l.b.Rows("/rest/ipv6/dhcp-client/prefix-history")
	if len(h) != 2 || h[0]["prefix"] != first || h[0]["end-reason"] != "replaced" || h[1]["prefix"] != second || h[1]["ended"] != "" || h[1]["pool"] != "isp" {
		t.Errorf("prefix history: %v", h)
	}

	// A restart of the core, and of dhcpcd, releases nothing and keeps the deprecation.
	renewAt := fmt.Sprint(l.status(t)["renew-at"])
	l.b.Stop()
	l.killDhcpcd(t)
	l.b.Start()
	// The stored lease shows at once. A reply to dhcpcd's rebind, not a release, moves its timers.
	until(t, 30*time.Second, "dhcpcd rebinding after the restart", func() (bool, string) {
		st := l.status(t)
		return fmt.Sprint(st["renew-at"]) != renewAt && strings.HasPrefix(fmt.Sprint(st["prefix"]), "2001:db8:b00:"), fmt.Sprint(st)
	})
	if p := l.b.Status("/ipv6/pool", "isp"); !strings.Contains(fmt.Sprint(p["previous-prefix"]), first+" until ") {
		t.Errorf("the deprecation of %s was lost across the restart: %v", first, p)
	}
	l.waitLAN(t, []string{"2001:db8:b00:1::1/64"}, nil)
	if strings.Contains(l.keaLog(), "RELEASE") {
		t.Errorf("something released a lease:\n%s", grepLines(l.keaLog(), "RELEASE"))
	}
	// The release action is the one way a release is sent, the control for the check above.
	l.b.Action("/rest/ipv6/dhcp-client/"+l.client+"/action/release", obj{})
	until(t, 15*time.Second, "Kea seeing the release", func() (bool, string) {
		return strings.Contains(l.keaLog(), "RELEASE"), tail(l.keaLog(), 8) + "\n" + l.dhcpcdFiles()
	})
}

// killDhcpcd ends this box's dhcpcd instances, by their pid files, as a power cut would. Only
// this box's: pkill would reach every namespace on the VM.
func (l *dhcpLab) killDhcpcd(t *testing.T) {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(l.b.dir, "wan", "dhcpcd", "*.pid"))
	for _, f := range files {
		data, _ := os.ReadFile(f)
		if pid := strings.TrimSpace(string(data)); pid != "" {
			run(t, "kill", "-9", "-"+pid)
		}
	}
	time.Sleep(500 * time.Millisecond)
}

// dhcpcdFiles is what the box's dhcpcd instances were given and said, for a failure's message.
func (l *dhcpLab) dhcpcdFiles() string {
	var b strings.Builder
	files, _ := filepath.Glob(filepath.Join(l.b.dir, "wan", "dhcpcd", "*"))
	for _, f := range files {
		if strings.HasSuffix(f, ".pid") {
			continue
		}
		data, _ := os.ReadFile(f)
		fmt.Fprintf(&b, "== %s\n%s\n", filepath.Base(f), tail(string(data), 25))
	}
	return b.String()
}

func grepLines(s, word string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, word) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// N-28: a release that the server does not answer. dhcpcd repeats a DHCPv6 release for about 36 s
// (measured here), longer than dhcpcd -k waits, so -k can fail with "failed to exit" while dhcpcd is
// still releasing. The action waits for dhcpcd itself and reports success once it has ended; the
// control is the lease still being held by the client until then (status bound before the call), and
// that the old instance is gone and a new one soliciting afterwards. IPv6 only: the DHCPv4 release
// is a single message and does not wait.
func TestDHCPv6ReleaseWithTheServerGone(t *testing.T) {
	l := newPDLab(t, false, keaOpts{pdPrefix: "2001:db8:a00::", pdPoolLen: 40, delegatedLen: 56, preferred: 600, valid: 1200, renew: 300, rebind: 480})
	l.waitPrefix(t, "2001:db8:a00:", 30*time.Second)
	if st := l.status(t); st["status"] != "bound" {
		t.Fatalf("not bound before the release: %v", st)
	}
	before := l.dhcpcdFiles()
	l.stopK()
	t0 := time.Now()
	code, data := l.b.do("POST", "/rest/ipv6/dhcp-client/"+l.client+"/action/release", "", obj{})
	if code != 200 {
		t.Fatalf("release with the server gone: %d %s after %v\n%s", code, data, time.Since(t0), before)
	}
	if !strings.Contains(string(data), "released the lease on wan0") {
		t.Errorf("release said: %s", data)
	}
	t.Logf("release returned after %v", time.Since(t0))
	until(t, 30*time.Second, "a new dhcpcd soliciting after the release", func() (bool, string) {
		f := l.dhcpcdFiles()
		return strings.Count(f, "dhcpcd exited") >= 1 && strings.Count(f, "soliciting a DHCPv6 lease") >= 2, f
	})
}
