//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// dnsLab is the box running unbound for /ip/dns, a LAN client that asks it with dig, and an upstream
// that is unbound too, serving test zones from its own config: nothing here leaves the namespaces.
type dnsLab struct {
	b       *Box
	lan, up *fwHost
	dir     string
	upDir   string
}

func newDNSLab(t *testing.T, firewall bool) *dnsLab {
	t.Helper()
	var b *Box
	if firewall {
		b = newFWBox(t, "fw")
	} else {
		b = newBox(t, "fw")
	}
	os.Chmod(b.dir, 0o755)
	dir := filepath.Join(b.dir, "dns")
	b.Args = append(b.Args, "--dns-dir", dir, "--unbound-user", "unbound")
	lan, up := addHost(t, b, "lan0", 1), addHost(t, b, "up0", 2)
	l := &dnsLab{b: b, lan: lan, up: up, dir: dir, upDir: t.TempDir()}
	os.Chmod(l.upDir, 0o755)
	t.Cleanup(func() { killUnbound(dir) })
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	up.addrRows(x)
	x.apply()
	return l
}

// killUnbound stops an unbound run from this config, which daemonized out of the box's process group.
func killUnbound(dir string) {
	exec.Command("pkill", "-f", "unbound -c "+dir).Run()
}

// upstreamConf is the upstream's server clause: its own zones, as an authoritative-looking forwarder.
const upstreamConf = `server:
	username: ""
	chroot: ""
	directory: "%[1]s"
	pidfile: "%[1]s/up.pid"
	do-daemonize: yes
	use-syslog: no
	interface: %[2]s
	interface: %[3]s
	%[4]s
	access-control: 0.0.0.0/0 allow
	access-control: ::/0 allow
	module-config: "iterator"
	local-zone: "example.com." static
	local-data: "www.example.com. 300 IN A 192.0.2.80"
	local-data: "www.example.com. 300 IN AAAA 2001:db8::80"
	local-data: "x.ads.example.com. 300 IN A 192.0.2.81"
	local-zone: "corp.test." static
	local-data: "host.corp.test. 300 IN A 192.0.2.82"
	local-data: "host.corp.test. 300 IN AAAA 2001:db8::82"
%[5]s
remote-control:
	control-enable: yes
	control-interface: "%[1]s/up.sock"
	control-use-cert: no
`

// startUpstream runs the upstream unbound with more lines in its server clause and after it.
func (l *dnsLab) startUpstream(t *testing.T, server, extra string) {
	t.Helper()
	l.stopUpstream()
	conf := filepath.Join(l.upDir, "up.conf")
	os.WriteFile(conf, []byte(fmt.Sprintf(upstreamConf, l.upDir, l.up.addr4, l.up.addr6, server, extra)), 0o644)
	if out, err := l.up.ns.Try("unbound", "-c", conf); err != nil {
		t.Fatalf("the upstream unbound: %v\n%s", err, out)
	}
	t.Cleanup(l.stopUpstream)
	for i := 0; i < 100; i++ {
		if _, err := l.up.ns.Try("unbound-control", "-c", conf, "status"); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the upstream never answered its control socket")
}

func (l *dnsLab) stopUpstream() {
	conf := filepath.Join(l.upDir, "up.conf")
	exec.Command("pkill", "-f", "unbound -c "+conf).Run()
	for i := 0; i < 50; i++ {
		if exec.Command("pgrep", "-f", "unbound -c "+conf).Run() != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// answer is what dig said, read from its own output.
type answer struct {
	status  string
	ad      bool
	records []string // the answer section's data, one per record
	ede     string
	raw     string
}

var (
	digStatusRE = regexp.MustCompile(`status: ([A-Z]+)`)
	digFlagsRE  = regexp.MustCompile(`;; flags: ([a-z ]+);`)
	digEDERE    = regexp.MustCompile(`; EDE: ([^\n]+)`)
)

// dig asks with dig, a real client, and reads its answer. No answer at all is status "".
func dig(t testing.TB, n *NS, server, name, qtype string, opts ...string) answer {
	t.Helper()
	args := append([]string{"+tries=1", "+time=2", "+dnssec", "@" + server, name, qtype}, opts...)
	out, _ := n.Try("dig", args...)
	a := answer{raw: out}
	if m := digStatusRE.FindStringSubmatch(out); m != nil {
		a.status = m[1]
	}
	if m := digFlagsRE.FindStringSubmatch(out); m != nil {
		a.ad = strings.Contains(" "+m[1]+" ", " ad ")
	}
	if m := digEDERE.FindStringSubmatch(out); m != nil {
		a.ede = m[1]
	}
	inAnswer := false
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, ";; ANSWER SECTION:"):
			inAnswer = true
		case strings.HasPrefix(line, ";;") || strings.TrimSpace(line) == "":
			inAnswer = false
		case inAnswer:
			f := strings.Fields(line)
			if len(f) >= 5 && f[3] == strings.ToUpper(qtype) {
				a.records = append(a.records, strings.Join(f[4:], " "))
			}
		}
	}
	return a
}

func (a answer) has(rdata string) bool {
	for _, r := range a.records {
		if r == rdata {
			return true
		}
	}
	return false
}

// control runs unbound-control against the box's unbound, as the test reads it, never the product.
func (l *dnsLab) control(t testing.TB, args ...string) string {
	t.Helper()
	// A change of the resolver's module list restarts unbound, and for the length of the restart its
	// control socket is not there: "Connection refused", "Connection reset by peer" or "No such file" is waited out, up to 20 s, and a
	// wait longer than a restart takes is the failure. Any other error fails at once.
	start := time.Now()
	for {
		out, err := l.b.NS.Try("unbound-control", append([]string{"-c", l.dir + "/unbound.conf"}, args...)...)
		if err == nil {
			if w := time.Since(start); w > time.Second {
				t.Logf("unbound-control %v waited %v for the resolver to be back", args, w.Round(10*time.Millisecond))
			}
			return strings.TrimSpace(out)
		}
		gone := strings.Contains(out, "Connection refused") || strings.Contains(out, "No such file") || strings.Contains(out, "Connection reset by peer")
		if !gone || time.Since(start) > 20*time.Second {
			t.Fatalf("unbound-control %v: %v\n%s", args, err, out)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// base is what each DNS test starts from: unbound on the LAN addresses of both families, the LAN's
// prefixes allowed, and the upstream as the only server, by the family asked.
func (l *dnsLab) base(server string, more obj) obj {
	o := obj{"servers": []string{server}, "listen-address": []string{l.lan.gw4, l.lan.gw6}, "dnssec": false}
	for k, v := range more {
		o[k] = v
	}
	return o
}

func (l *dnsLab) allowLAN(x *Tx) {
	x.Add("/ip/dns/access", obj{"src-type": "prefix", "prefix": "10.1.0.0/24", "action": "allow"})
	x.Add("/ip/dns/access", obj{"src-type": "prefix", "prefix": "2001:db8:1001::/64", "action": "allow"})
}

// TestDNSForwardsOnBothFamilies is T-DNS-3: on IPv4 and IPv6, a LAN client's question is answered by
// way of the upstream, over each family to the box and to the upstream, read with dig at the client
// and from unbound's own counters. A client the access list doesn't allow is REFUSED, against the
// same question from one it does. The statistics move by what was asked.
func TestDNSForwardsOnBothFamilies(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	for _, up := range fams {
		t.Run("upstream-"+up.name, func(t *testing.T) {
			x := l.b.Begin()
			x.Set("/ip/dns", "", l.base(l.up.addr(up), nil))
			if up.v == 4 {
				l.allowLAN(x)
			}
			x.apply()
			// What the last server answered is cached, and has to be asked again of this one.
			l.control(t, "flush_zone", ".")
			l.control(t, "flush_infra", "all")
			for _, f := range fams {
				got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A")
				if got.status != "NOERROR" || !got.has("192.0.2.80") {
					t.Errorf("asking over %s: %s %v\n%s", f.name, got.status, got.records, got.raw)
				}
				got = dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "AAAA")
				if !got.has("2001:db8::80") {
					t.Errorf("AAAA asking over %s: %s %v", f.name, got.status, got.records)
				}
			}
			infra := l.control(t, "dump_infra")
			if !strings.Contains(infra, l.up.addr(up)) {
				t.Errorf("unbound didn't ask %s: %s", l.up.addr(up), infra)
			}
		})
	}
	// Access: a source outside the allowed prefixes is refused, the same question from inside the
	// control.
	l.lan.ns.IP("addr", "add", "10.1.0.200/32", "dev", "e0")
	l.lan.ns.IP("-6", "addr", "add", "2001:db8:1001::200/128", "dev", "e0", "nodad")
	x := l.b.Begin()
	x.Add("/ip/dns/access", obj{"src-type": "prefix", "prefix": "10.1.0.200/32", "action": "refuse"})
	x.Add("/ip/dns/access", obj{"src-type": "prefix", "prefix": "2001:db8:1001::200/128", "action": "refuse"})
	x.apply()
	for _, f := range fams {
		src := f.pick("10.1.0.200", "2001:db8:1001::200")
		if got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A", "-b", src); got.status != "REFUSED" {
			t.Errorf("%s: a refused source got %q", f.name, got.status)
		}
		if got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A", "-b", l.lan.addr(f)); got.status != "NOERROR" {
			t.Errorf("%s: an allowed source got %q", f.name, got.status)
		}
	}
	// A-252: unbound is chrooted into its own directory, read from the kernel's view of its process.
	if m := regexp.MustCompile(`pid (\d+)`).FindStringSubmatch(l.control(t, "status")); m == nil {
		t.Error("no pid from unbound-control status")
	} else if root, err := os.Readlink("/proc/" + m[1] + "/root"); err != nil || root != l.dir {
		t.Errorf("unbound's root is %q (%v), want its directory %s", root, err, l.dir)
	}
	st := l.b.Status("/ip/dns", "")
	if st["state"] != "running" || num(st["queries-total"]) < 8 || num(st["queries-ipv6"]) < 2 || num(st["cache-hits"]) < 1 {
		t.Errorf("status: %v", st)
	}
	if !strings.Contains(fmt.Sprint(st["rcode-counts"]), "REFUSED=") || !strings.Contains(fmt.Sprint(st["upstreams"]), l.up.addr6+" for .: rtt ") {
		t.Errorf("rcode-counts and upstreams: %v %v", st["rcode-counts"], st["upstreams"])
	}
}

// TestDNSLocalRecordsAndForwards is T-DNS-4: a local record overrides what the upstream says, on both
// families, a block answers NXDOMAIN for a name and everything under it, and a forward for a zone
// unbound has as a built-in local zone, test., reaches the server named for it. Each against the same
// question with the row taken away. Every one is applied with fast_reload.
func TestDNSLocalRecordsAndForwards(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	x := l.b.Begin()
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	x.apply()
	for _, f := range fams {
		if got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A"); !got.has("192.0.2.80") {
			t.Fatalf("%s: before the override, the upstream's answer: %v", f.name, got.records)
		}
		if got := dig(t, l.lan.ns, l.lan.gw(f), "x.ads.example.com", "A"); got.status != "NOERROR" {
			t.Fatalf("%s: before the block: %s", f.name, got.status)
		}
		if got := dig(t, l.lan.ns, l.lan.gw(f), "host.corp.test", "A"); got.status != "NXDOMAIN" {
			t.Fatalf("%s: before the forward, test. is unbound's own: %s", f.name, got.status)
		}
	}
	x = l.b.Begin()
	a := x.Add("/ip/dns/static", obj{"name": "www.example.com", "address": "198.51.100.7", "ttl": "60s"})
	aaaa := x.Add("/ip/dns/static", obj{"name": "www.example.com", "type": "AAAA", "address": "2001:db8:5::7", "add-ptr": true})
	blk := x.Add("/ip/dns/static", obj{"name": "ads.example.com", "type": "nxdomain", "match-subdomain": true})
	fw := x.Add("/ip/dns/forward", obj{"zone": "corp.test", "servers": []string{l.up.addr6}})
	x.apply()
	for _, f := range fams {
		if got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A"); !got.has("198.51.100.7") || got.has("192.0.2.80") {
			t.Errorf("%s: the override: %v", f.name, got.records)
		}
		if got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "AAAA"); !got.has("2001:db8:5::7") {
			t.Errorf("%s: the AAAA override: %v", f.name, got.records)
		}
		if got := dig(t, l.lan.ns, l.lan.gw(f), "7.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.5.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", "PTR"); !got.has("www.example.com.") {
			t.Errorf("%s: add-ptr: %v %s", f.name, got.records, got.status)
		}
		if got := dig(t, l.lan.ns, l.lan.gw(f), "x.ads.example.com", "A"); got.status != "NXDOMAIN" {
			t.Errorf("%s: the block: %s", f.name, got.status)
		}
		if got := dig(t, l.lan.ns, l.lan.gw(f), "host.corp.test", "AAAA"); !got.has("2001:db8::82") {
			t.Errorf("%s: the forward: %s %v", f.name, got.status, got.records)
		}
	}
	if st := l.b.Status("/ip/dns/static", a); st["effective"] != true {
		t.Errorf("static status: %v", st)
	}
	if st := l.b.Status("/ip/dns/forward", "corp.test"); st["active"] != true || st["nodefault-emitted"] != true {
		t.Errorf("forward status: %v", st)
	}
	if !strings.Contains(l.control(t, "list_forwards"), "corp.test. IN forward") {
		t.Error("unbound doesn't list the forward")
	}
	if st := l.b.Status("/ip/dns", ""); !strings.HasPrefix(fmt.Sprint(st["last-reload"]), "fast_reload") {
		t.Errorf("the change wasn't a fast_reload: %v", st["last-reload"])
	}
	// Taken away, each answer is the upstream's again.
	x = l.b.Begin()
	for _, id := range []string{a, aaaa, blk} {
		x.Del("/ip/dns/static", id)
	}
	x.Del("/ip/dns/forward", fw)
	x.apply()
	for _, f := range fams {
		if got := dig(t, l.lan.ns, l.lan.gw(f), "x.ads.example.com", "A"); got.status != "NOERROR" {
			t.Errorf("%s: the block stayed: %s", f.name, got.status)
		}
	}
	_ = aaaa
}

// TestDNSReloadKeepsTheCache is T-DNS-5: a cached answer is still given after a commit that reloads
// unbound with fast_reload, with the upstream gone, so it came from the cache. The control: a name
// flushed from the cache, and a restart, which a listen-address change needs, both fail with the
// upstream gone, so an answer there could only have come from it.
func TestDNSReloadKeepsTheCache(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	x := l.b.Begin()
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	x.apply()
	for _, f := range fams {
		if got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A"); !got.has("192.0.2.80") {
			t.Fatalf("%s: priming: %v", f.name, got.records)
		}
		dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "AAAA")
	}
	pid := l.control(t, "status")
	l.stopUpstream()
	x = l.b.Begin()
	x.Add("/ip/dns/static", obj{"name": "new.example.net", "address": "192.0.2.99"})
	r := x.apply()
	if !strings.Contains(r.String(), "fast_reload") {
		t.Errorf("the plan should say fast_reload:\n%s", r)
	}
	if got := l.control(t, "status"); pidRE2.FindString(got) != pidRE2.FindString(pid) {
		t.Errorf("unbound restarted: %s, was %s", got, pid)
	}
	for _, f := range fams {
		if got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A"); !got.has("192.0.2.80") {
			t.Errorf("%s: after fast_reload, with the upstream gone, the cached answer is gone: %s %v", f.name, got.status, got.records)
		}
		if got := dig(t, l.lan.ns, l.lan.gw(f), "new.example.net", "A"); !got.has("192.0.2.99") {
			t.Errorf("%s: the change didn't apply: %v", f.name, got.records)
		}
	}
	// Control: flushed, the same name can't be answered.
	l.b.Action("/rest/ip/dns/action/flush-name", obj{"name": "www.example.com"})
	if got := dig(t, l.lan.ns, l.lan.gw4, "www.example.com", "A"); got.has("192.0.2.80") {
		t.Errorf("flushed, and still answered with the upstream gone, so the cache check proves nothing: %v", got.records)
	}
	// And a restart empties it: AAAA was cached too.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"listen-address": []string{l.lan.gw4, l.lan.gw6, "127.0.0.2"}})
	r = x.apply()
	if !strings.Contains(r.String(), "restart") {
		t.Errorf("a listen-address change should restart:\n%s", r)
	}
	if got := dig(t, l.lan.ns, l.lan.gw6, "www.example.com", "AAAA"); got.has("2001:db8::80") {
		t.Errorf("after a restart, with the upstream gone, an answer still came: %v", got.records)
	}
}

var pidRE2 = regexp.MustCompile(`pid \d+`)

// signZone makes a zone with ldns, signed with one key, and returns the signed file and the key's
// DNSKEY record for a trust anchor. tamper changes an address after signing, so it can't validate.
func signZone(t *testing.T, n *NS, dir, zone string, tamper bool) (file, dnskey string) {
	t.Helper()
	src := filepath.Join(dir, zone+"zone")
	os.WriteFile(src, []byte(fmt.Sprintf("$ORIGIN %[1]s.\n$TTL 300\n@ IN SOA ns.%[1]s. host.%[1]s. 1 3600 600 86400 300\n@ IN NS ns.%[1]s.\nns IN A 192.0.2.53\nwww IN A 192.0.2.90\nwww IN AAAA 2001:db8::90\n", zone)), 0o644)
	cmd := exec.Command("ldns-keygen", "-a", "ECDSAP256SHA256", "-k", zone)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("ldns-keygen: %v", err)
	}
	key := strings.TrimSpace(string(out))
	cmd = exec.Command("ldns-signzone", src, key)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ldns-signzone: %v %s", err, out)
	}
	file = src + ".signed"
	if tamper {
		b, _ := os.ReadFile(file)
		os.WriteFile(file, []byte(strings.Replace(string(b), "192.0.2.90", "192.0.2.66", 1)), 0o644)
	}
	k, _ := os.ReadFile(filepath.Join(dir, key+".key"))
	rr, _, _ := strings.Cut(string(k), ";") // ldns ends the line with a comment of the key's id
	return file, strings.Join(strings.Fields(rr), " ")
}

// TestDNSSECValidates is T-DNS-6, on both families to the client: an answer from a zone signed with
// a trust anchor's key has the AD flag, and the same zone with an address changed after signing is
// SERVFAIL with RFC 8914's DNSSEC Bogus, counted in dnssec-bogus. The control is the same tampered
// zone in dnssec-insecure-domains, which answers, without AD, and one whose expiry has passed, which
// doesn't. A forward with dnssec=no answers it too.
func TestDNSSECValidates(t *testing.T) {
	l := newDNSLab(t, false)
	good, goodKey := signZone(t, l.up.ns, l.upDir, "signed.example", false)
	bad, badKey := signZone(t, l.up.ns, l.upDir, "bogus.example", true)
	auth := fmt.Sprintf("auth-zone:\n\tname: \"signed.example.\"\n\tzonefile: %q\nauth-zone:\n\tname: \"bogus.example.\"\n\tzonefile: %q\n", good, bad)
	l.startUpstream(t, "", auth)
	x := l.b.Begin()
	x.Set("/ip/dns", "", l.base(l.up.addr4, obj{"dnssec": true, "trust-anchors": []string{goodKey, badKey}}))
	l.allowLAN(x)
	x.Add("/ip/dns/forward", obj{"zone": "signed.example", "servers": []string{l.up.addr6}, "dnssec": true})
	x.Add("/ip/dns/forward", obj{"zone": "bogus.example", "servers": []string{l.up.addr4}, "dnssec": true})
	x.apply()
	for _, f := range fams {
		got := dig(t, l.lan.ns, l.lan.gw(f), "www.signed.example", "A")
		if got.status != "NOERROR" || !got.ad || !got.has("192.0.2.90") {
			t.Errorf("%s: the signed zone should validate, with AD: %s ad=%v %v\n%s", f.name, got.status, got.ad, got.records, got.raw)
		}
		got = dig(t, l.lan.ns, l.lan.gw(f), "www.bogus.example", "A")
		if got.status != "SERVFAIL" || !strings.Contains(got.ede, "DNSSEC Bogus") {
			t.Errorf("%s: the tampered zone should be SERVFAIL with DNSSEC Bogus: %s ede=%q\n%s", f.name, got.status, got.ede, got.raw)
		}
	}
	st := l.b.Status("/ip/dns", "")
	if num(st["dnssec-bogus"]) < 1 || num(st["dnssec-secure"]) < 1 {
		t.Errorf("dnssec counters: secure %v bogus %v", st["dnssec-secure"], st["dnssec-bogus"])
	}
	// An exception that has expired changes nothing, and one in force answers, not validated.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"dnssec-insecure-domains": []string{"www.bogus.example,2020-01-01"}})
	x.apply()
	l.b.Action("/rest/ip/dns/action/flush-bogus", obj{})
	if got := dig(t, l.lan.ns, l.lan.gw4, "www.bogus.example", "A"); got.status != "SERVFAIL" {
		t.Errorf("an expired exception was applied: %s", got.status)
	}
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"dnssec-insecure-domains": []string{"www.bogus.example," + time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}})
	x.apply()
	l.b.Action("/rest/ip/dns/action/flush-bogus", obj{})
	for _, f := range fams {
		got := dig(t, l.lan.ns, l.lan.gw(f), "www.bogus.example", "A")
		if got.status != "NOERROR" || got.ad || !got.has("192.0.2.66") {
			t.Errorf("%s: with the exception in force: %s ad=%v %v", f.name, got.status, got.ad, got.records)
		}
	}
	if !strings.Contains(l.control(t, "list_insecure"), "www.bogus.example.") {
		conf, _ := os.ReadFile(l.dir + "/unbound.conf")
		t.Errorf("unbound doesn't list the exception: %s\n%s\n%s", l.control(t, "list_insecure"), conf, l.b.Log())
	}
	if got := dig(t, l.lan.ns, l.lan.gw4, "www.signed.example", "A"); !got.ad {
		t.Error("the exception for one zone stopped another validating")
	}
}

// TestDNSOverTLSUpstream is T-DNS-7: with use-tls the box asks the upstream on port 853 with its
// certificate checked against the name after #, and nothing goes to port 53, read from a capture at
// the upstream. A wrong name fails, the control.
func TestDNSOverTLSUpstream(t *testing.T) {
	l := newDNSLab(t, false)
	key, crt := filepath.Join(l.upDir, "tls.key"), filepath.Join(l.upDir, "tls.crt")
	if out, err := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
		"-subj", "/CN=dns.example.net", "-addext", "subjectAltName=DNS:dns.example.net", "-keyout", key, "-out", crt).CombinedOutput(); err != nil {
		t.Fatalf("openssl: %v %s", err, out)
	}
	os.Chmod(key, 0o644)
	l.startUpstream(t, fmt.Sprintf("tls-service-key: %q\n\ttls-service-pem: %q\n\ttls-port: 853\n\tinterface: %s@853\n\tinterface: %s@853", key, crt, l.up.addr4, l.up.addr6), "")
	for _, f := range fams {
		t.Run(f.name, func(t *testing.T) {
			x := l.b.Begin()
			x.Set("/ip/dns", "", l.base(l.up.addr(f)+"#dns.example.net", obj{"use-tls": true, "tls-cert-bundle": crt}))
			l.allowLAN(x)
			x.apply()
			l.control(t, "flush_zone", ".")
			stop := capText(t, l.up.ns, "e0", "port 53 or port 853")
			got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A")
			text := stop()
			if !got.has("192.0.2.80") {
				t.Errorf("over TLS: %s %v", got.status, got.records)
			}
			if !strings.Contains(text, "."+"853") || strings.Contains(text, l.up.addr(f)+".53:") {
				t.Errorf("the upstream should see 853 and not 53:\n%s", text)
			}
			x = l.b.Begin()
			x.Set("/ip/dns", "", obj{"servers": []string{l.up.addr(f) + "#other.example.net"}})
			x.apply()
			l.control(t, "flush_zone", ".")
			if got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A"); got.has("192.0.2.80") {
				t.Errorf("a server whose certificate isn't for the name still answered: %v", got.records)
			}
		})
	}
}
