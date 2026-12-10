//go:build linux

package nettest

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// T-NTP-1, on IPv4 and IPv6. The box's chronyd never sets the clock here (--ntp-no-clock, -x), as a
// namespace shares the machine's clock. What it's doing is read with chronyc from its own socket and
// from the upstream's side, and what it serves with an NTP client written here, by RFC 5905's layout.

// upstreamNTP runs a plain chronyd in a namespace, serving its local clock at stratum 3 to anyone,
// as an upstream the box can synchronise to. It never sets the clock either.
func upstreamNTP(t *testing.T, n *NS) (chronyc func(args ...string) string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ntpup")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o750) // chronyd refuses a socket directory others can read
	exec.Command("chown", "chrony:chrony", dir).Run()
	conf := fmt.Sprintf("pidfile %s/pid\nbindcmdaddress %s/sock\ncmdport 0\nlocal stratum 3\nallow all\ndriftfile %s/drift\n", dir, dir, dir)
	os.WriteFile(filepath.Join(dir, "chrony.conf"), []byte(conf), 0o644)
	n.Run("chronyd", "-x", "-l", filepath.Join(dir, "log"), "-f", filepath.Join(dir, "chrony.conf"))
	if !eventually2(5*time.Second, func() bool { _, err := os.Stat(filepath.Join(dir, "sock")); return err == nil }) {
		log, _ := os.ReadFile(filepath.Join(dir, "log"))
		t.Fatalf("the upstream chronyd didn't start: %s", log)
	}
	return func(args ...string) string {
		out, _ := n.Try("chronyc", append([]string{"-h", filepath.Join(dir, "sock"), "-c"}, args...)...)
		return out
	}
}

// ntpBox is a box whose chronyd doesn't set the clock, with its state directory one the chrony
// user can reach, as on the image.
func ntpBox(t *testing.T, role string) *Box {
	t.Helper()
	b := newBox(t, role)
	b.Args = append(b.Args, "--ntp-no-clock", "--reconcile-interval", "2s")
	b.Start()
	return b
}

func (b *Box) chronyc(args ...string) string {
	out, _ := b.NS.Try("chronyc", append([]string{"-h", filepath.Join(b.dir, "root", "ntp", "chronyd", "chronyd.sock"), "-c"}, args...)...)
	return out
}

func (b *Box) chronydPID() string {
	data, _ := os.ReadFile(filepath.Join(b.dir, "root", "ntp", "chronyd", "chronyd.pid"))
	return strings.TrimSpace(string(data))
}

// TestNTPClientSynchronises: with no source, chronyd doesn't run and the alarm is up. With an
// upstream on each family, the box synchronises to it, read from chronyc and from the upstream's
// own client list, and status says what chronyc says. A source that doesn't answer is shown as
// missing samples, beside the one in use. Sources change with no restart. An IPv6-only source
// synchronises alone. A name that doesn't resolve is counted as unresolved.
func TestNTPClientSynchronises(t *testing.T) {
	b := ntpBox(t, "fw")
	x := b.Begin()
	up := addHost(t, b, "upst", 94)
	up.addrRows(x)
	x.Commit()
	if out, _ := b.NS.Try("pgrep", "-x", "chronyd"); strings.TrimSpace(out) != "" && b.chronydPID() != "" {
		t.Errorf("chronyd runs with no source and no server: %s", out)
	}
	eventually(t, 10*time.Second, "the ntp-no-source alarm", func() bool { return contains(b.alarms(), "ntp-no-source") })
	if st := b.Status("/system/ntp/client", ""); st["status"] != "no-source" {
		t.Errorf("status with no source: %v", st)
	}
	upc := upstreamNTP(t, up.ns)
	following := func(addr string) func() bool {
		return func() bool {
			tr := strings.Split(strings.TrimSpace(b.chronyc("-n", "tracking")), ",")
			return len(tr) > 13 && tr[1] == addr && tr[2] == "4" && tr[13] != "Not synchronised"
		}
	}
	// IPv6 alone, from cold.
	x = b.Begin()
	v6 := x.Add("/system/ntp/client/server", obj{"address": up.addr6, "minpoll": -2, "maxpoll": 0})
	x.Commit()
	eventually(t, 30*time.Second, "the box to synchronise to an IPv6 source alone", following(up.addr6))
	if c := upc("clients"); strings.Contains(c, up.gw4+",") {
		t.Errorf("the upstream heard from the box on IPv4 with only an IPv6 source:\n%s", c)
	}
	// Then both families, and a source that never answers.
	x = b.Begin()
	v4 := x.Add("/system/ntp/client/server", obj{"address": up.addr4, "minpoll": -2, "maxpoll": 0})
	x.Add("/system/ntp/client/server", obj{"address": "10.94.99.99", "minpoll": -2, "maxpoll": 0})
	x.Commit()
	if !eventually2(30*time.Second, func() bool {
		return following(up.addr6)() && strings.Contains(upc("clients"), up.gw4+",")
	}) {
		log, _ := os.ReadFile(filepath.Join(b.dir, "root", "ntp", "chronyd.log"))
		conf, _ := os.ReadFile(filepath.Join(b.dir, "root", "ntp", "chrony.conf"))
		stop := capText(t, up.ns, "e0", "udp port 123")
		time.Sleep(3 * time.Second)
		ss, _ := b.NS.Try("ss", "-unap")
		ps, _ := b.NS.Try("sh", "-c", "ps -o pid,user,args | grep [c]hronyd; ls -la "+filepath.Join(b.dir, "root", "ntp")+" "+filepath.Join(b.dir, "root", "ntp", "sources"))
		verbose, _ := b.NS.Try("chronyc", "-h", filepath.Join(b.dir, "root", "ntp", "chronyd", "chronyd.sock"), "-n", "sources", "-v")
		ss += ps + "\nactivity " + b.chronyc("activity") + "\nverbose " + verbose
		t.Fatalf("not synchronised in 30 s: tracking %s\nsources %s\nupstream clients %s serverstats %s\nchronyd.log %s\nconf %s\nss %s\ncapture %s\ndaemon %s",
			b.chronyc("-n", "tracking"), b.chronyc("-n", "sources"), upc("clients"), upc("serverstats"), log, conf, ss, stop(), b.Log())
	}
	// The upstream saw the box on each family.
	clients := upc("clients")
	if !strings.Contains(clients, up.gw4+",") || !strings.Contains(clients, up.gw6+",") {
		t.Errorf("the upstream's clients:\n%s", clients)
	}
	// Status says what chronyc says.
	tr := strings.Split(strings.TrimSpace(b.chronyc("tracking")), ",")
	st := b.Status("/system/ntp/client", "")
	if st["status"] != "synchronised" || st["stratum"] != tr[2] || st["synced-server"] != tr[1] || st["leap-status"] != tr[13] {
		t.Errorf("status %v, chronyc %v", st, tr)
	}
	// A name that doesn't resolve, added once the box is synchronised: see A-232.
	x = b.Begin()
	x.Add("/system/ntp/client/server", obj{"address": "nosuch.invalid"})
	x.Commit()
	eventually(t, 10*time.Second, "nosuch.invalid to be counted as unresolved", func() bool {
		return strings.Contains(fmt.Sprint(b.Status("/system/ntp/client", "")["activity"]), "unresolved 1")
	})
	if eventually2(10*time.Second, func() bool { return !contains(b.alarms(), "ntp-no-source") }) == false {
		t.Errorf("ntp-no-source still up with sources: %v", b.alarms())
	}
	// The source in use, and the one that never answers, and why.
	src := b.Status("/system/ntp/client/server", v4)
	if !strings.Contains(fmt.Sprint(src["local-address"]), up.gw4) || !regexp.MustCompile(`total [1-9]`).MatchString(fmt.Sprint(src["rx-count"])) {
		t.Errorf("the IPv4 source: %v", src)
	}
	var dead string
	for _, r := range b.Rows("/rest/system/ntp/client/server") {
		if strv(r, "address") == "10.94.99.99" {
			dead = strv(r, "id")
		}
	}
	if d := b.Status("/system/ntp/client/server", dead); !strings.Contains(fmt.Sprint(d["selection-reason"]), "missing samples") || !strings.Contains(fmt.Sprint(d["state"]), "unreachable") {
		t.Errorf("the source that never answers: %v", d)
	}
	sel := b.chronyc("-n", "selectdata")
	if !regexp.MustCompile(`(?m)^M,10\.94\.99\.99,`).MatchString(sel) {
		t.Errorf("chronyc's own selectdata doesn't say M for the dead source:\n%s", sel)
	}
	// IPv4 alone, by removing IPv6, with no restart.
	pid := b.chronydPID()
	x = b.Begin()
	x.Del("/system/ntp/client/server", v6)
	x.Commit()
	if b.chronydPID() != pid {
		t.Error("removing a source restarted chronyd")
	}
	if strings.Contains(b.chronyc("-n", "sources"), ","+up.addr6+",") {
		t.Error("the IPv6 source is still in chronyd")
	}
	eventually(t, 30*time.Second, "the box to follow the IPv4 source alone", following(up.addr4))
	// step-now reaches chronyd and says what it said. Here chronyd runs with -x and has no clock to
	// step, so it answers 500 Failure, as chronyc makestep from a shell gets. On the box it steps.
	code, body := b.do("POST", "/rest/system/ntp/client/action/step-now", "", obj{})
	direct, _ := b.NS.Try("chronyc", "-h", filepath.Join(b.dir, "root", "ntp", "chronyd", "chronyd.sock"), "makestep")
	if !(code == 200 && strings.Contains(string(body), "200 OK")) && !(strings.Contains(string(body), "chronyc makestep: 500 Failure") && strings.Contains(direct, "500 Failure")) {
		t.Errorf("step-now: %d %s, and chronyc makestep from a shell: %s", code, body, direct)
	}
}

// TestNTPRoutesAndUnresolvedNames: a source whose name never resolves, there from the start, doesn't
// keep a source by address from synchronising (A-232). A source with no route is offline, and once a
// route to it appears, with no commit, chronyd is told and it goes online, read from chronyd's own
// activity.
func TestNTPRoutesAndUnresolvedNames(t *testing.T) {
	b := ntpBox(t, "fw")
	x := b.Begin()
	up := addHost(t, b, "upst", 95)
	up.addrRows(x)
	x.Commit()
	upstreamNTP(t, up.ns)
	x = b.Begin()
	x.Add("/system/ntp/client/server", obj{"address": "nosuch.invalid"})
	x.Add("/system/ntp/client/server", obj{"address": up.addr4, "minpoll": -2, "maxpoll": 0})
	x.Add("/system/ntp/client/server", obj{"address": "10.95.99.99", "minpoll": -2, "maxpoll": 0})
	x.Commit()
	eventually(t, 30*time.Second, "an address source to synchronise beside a name that never resolves", func() bool {
		tr := strings.Split(strings.TrimSpace(b.chronyc("-n", "tracking")), ",")
		return len(tr) > 13 && tr[1] == up.addr4 && tr[13] != "Not synchronised"
	})
	// chronyd's own activity: online, offline, burst online, burst offline, unresolved.
	act := func() []string { return strings.Split(strings.TrimSpace(b.chronyc("activity")), ",") }
	eventually(t, 10*time.Second, "10.95.99.99, with no route, to be offline", func() bool { a := act(); return len(a) == 5 && a[1] == "1" })
	revs := b.revisions()
	b.NS.IP("route", "add", "10.95.99.0/24", "via", up.addr4)
	eventually(t, 10*time.Second, "10.95.99.99 to be online once a route to it appears", func() bool { a := act(); return len(a) == 5 && a[1] == "0" })
	if b.revisions() != revs {
		t.Error("following the route took a commit")
	}
}

func eventually2(d time.Duration, f func() bool) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if f() {
			return true
		}
	}
	return f()
}

// ntpAnswer is what one exchange got: how many replies, and the last one's stratum and leap.
type ntpAnswer struct {
	n, stratum, leap int
}

// ntpQuery asks a server count times, back to back, from a namespace.
func ntpQuery(t *testing.T, n *NS, addr string, count int) ntpAnswer {
	t.Helper()
	return ntpQueryFrom(t, n, addr, "", count)
}

// ntpQueryFrom asks from one of the host's own addresses, "" for the route's.
func ntpQueryFrom(t *testing.T, n *NS, addr, src string, count int) ntpAnswer {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperNTP$", "-test.v")
	cmd.Env = append(os.Environ(), fmt.Sprintf("FLINTWALL_NTP=%s,%d,%s", addr, count, src))
	out, _ := cmd.CombinedOutput()
	m := regexp.MustCompile(`ANSWERS (\d+) STRATUM (\d+) LEAP (\d+)`).FindStringSubmatch(string(out))
	if m == nil {
		t.Fatalf("the NTP helper said: %s", out)
	}
	a, _ := strconv.Atoi(m[1])
	s, _ := strconv.Atoi(m[2])
	l, _ := strconv.Atoi(m[3])
	return ntpAnswer{a, s, l}
}

// TestHelperNTP sends FLINTWALL_NTP's count client packets to its address, version 4 mode 3, and
// counts the server's replies to them.
func TestHelperNTP(t *testing.T) {
	spec := os.Getenv("FLINTWALL_NTP")
	if spec == "" {
		t.Skip("a helper, run by the NTP tests")
	}
	addr, rest, _ := strings.Cut(spec, ",")
	cnt, src, _ := strings.Cut(rest, ",")
	count, _ := strconv.Atoi(cnt)
	d := net.Dialer{}
	if src != "" {
		d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(src)}
	}
	c, err := d.Dial("udp", net.JoinHostPort(addr, "123"))
	if err != nil {
		fmt.Println("ANSWERS 0 STRATUM 0 LEAP 0", err)
		return
	}
	sent := map[uint64]bool{}
	for i := 0; i < count; i++ {
		p := make([]byte, 48)
		p[0] = 0<<6 | 4<<3 | 3
		ts := uint64(time.Now().UnixNano()) + uint64(i)
		binary.BigEndian.PutUint64(p[40:], ts)
		sent[ts] = true
		c.Write(p)
	}
	n, stratum, leap := 0, 0, 0
	buf := make([]byte, 512)
	c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	for {
		l, err := c.Read(buf)
		if err != nil {
			break
		}
		// A reply carries our transmit time as its origin.
		if l >= 48 && sent[binary.BigEndian.Uint64(buf[24:32])] {
			n++
			stratum, leap = int(buf[1]), int(buf[0]>>6)
		}
	}
	fmt.Printf("ANSWERS %d STRATUM %d LEAP %d\n", n, stratum, leap)
}

// TestNTPServer: an allowed zone's clients are answered and another zone's aren't, on each family,
// and a prefix added lets them in with no restart. listen-address binds only its addresses. The
// rate limit drops a burst, counted by chronyd. local-clock serves its stratum with no upstream,
// and without it the box serves an unsynchronised leap.
func TestNTPServer(t *testing.T) {
	b := ntpBox(t, "fw")
	x := b.Begin()
	lan := addHost(t, b, "lan", 91)
	other := addHost(t, b, "other", 92)
	lan.addrRows(x)
	other.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan"}})
	x.Add("/firewall/zone", obj{"name": "OTHER", "interfaces": []string{"other"}})
	x.Set("/system/ntp/server", "", obj{"disabled": false, "allowed-zones": []string{"LAN"}, "local-clock": true, "local-stratum": 7})
	x.Commit()
	if st := b.Status("/system/ntp/server", ""); !strings.Contains(fmt.Sprint(st["expanded-prefixes"]), "10.91.0.0/24") || !strings.Contains(fmt.Sprint(st["expanded-prefixes"]), "2001:db8:105b::/64") {
		t.Errorf("expanded-prefixes: %v", st)
	}
	for _, f := range fams {
		if a := ntpQuery(t, lan.ns, lan.gw(f), 1); a.n != 1 || a.stratum != 7 {
			t.Errorf("%s: the allowed zone: %+v, wanted an answer at stratum 7", f.name, a)
		}
		if a := ntpQuery(t, other.ns, other.gw(f), 1); a.n != 0 {
			t.Errorf("%s: a zone not allowed was answered: %+v", f.name, a)
		}
	}
	// A prefix, live.
	pid := b.chronydPID()
	x = b.Begin()
	x.Set("/system/ntp/server", "", obj{"allowed-prefixes": []string{"10.92.0.0/24", "2001:db8:105c::/64"}})
	x.Commit()
	if b.chronydPID() != pid {
		t.Error("allowing a prefix restarted chronyd")
	}
	for _, f := range fams {
		if a := ntpQuery(t, other.ns, other.gw(f), 1); a.n != 1 {
			t.Errorf("%s: allowed by prefix, and not answered: %+v", f.name, a)
		}
	}
	// The rate limit: a burst of 20 from one client gets about the burst, and chronyd counts drops.
	before := b.Status("/system/ntp/server", "")["packets-dropped"]
	a := ntpQuery(t, lan.ns, lan.gw4, 20)
	if a.n >= 20 || a.n < 2 {
		t.Errorf("a burst of 20 got %d answers", a.n)
	}
	after := b.Status("/system/ntp/server", "")["packets-dropped"]
	if bn, _ := strconv.Atoi(fmt.Sprint(before)); fmt.Sprint(after) == fmt.Sprint(before) || bn > 20 {
		t.Errorf("packets-dropped %v to %v", before, after)
	}
	t.Logf("rate limit: %d of 20 answered, packets-dropped %v to %v", a.n, before, after)
	// listen-address: only the LAN's addresses. The other cable's address is still allowed, and
	// no longer answers.
	x = b.Begin()
	x.Set("/system/ntp/server", "", obj{"listen-address": []string{lan.gw4, lan.gw6}, "ratelimit-burst": 32})
	x.Commit()
	time.Sleep(2 * time.Second)
	for _, f := range fams {
		if a := ntpQuery(t, lan.ns, lan.gw(f), 1); a.n != 1 {
			t.Errorf("%s: the listen address didn't answer: %+v", f.name, a)
		}
		if a := ntpQuery(t, other.ns, other.gw(f), 1); a.n != 0 {
			t.Errorf("%s: an address not listened on answered: %+v", f.name, a)
		}
	}
	// Without local-clock, and with no upstream, the box says it isn't synchronised.
	x = b.Begin()
	x.Set("/system/ntp/server", "", obj{"local-clock": false})
	x.Commit()
	time.Sleep(time.Second)
	if a := ntpQuery(t, lan.ns, lan.gw4, 1); a.n == 1 && a.leap != 3 {
		t.Errorf("with no local clock and no upstream, served leap %d, not 3, unsynchronised", a.leap)
	}
	// Off: nothing listens.
	x = b.Begin()
	x.Set("/system/ntp/server", "", obj{"disabled": true})
	x.Commit()
	if a := ntpQuery(t, lan.ns, lan.gw4, 1); a.n != 0 {
		t.Errorf("answered with the server off: %+v", a)
	}
	if out, _ := b.NS.Try("ss", "-lnu"); strings.Contains(out, ":123 ") {
		t.Errorf("port 123 still open with the server off and no source:\n%s", out)
	}
}

// TestNTPClientSettings: the client's settings, as chronyd has them, read with chronyd's own -p of
// the file it was started from, against the defaults before.
func TestNTPClientSettings(t *testing.T) {
	b := ntpBox(t, "fw")
	x := b.Begin()
	up := addHost(t, b, "upst", 93)
	up.addrRows(x)
	x.Add("/system/ntp/client/server", obj{"address": up.addr4, "iburst": false, "minpoll": 3, "maxpoll": 5, "prefer": true})
	x.Add("/system/ntp/client/server", obj{"address": "pool.example.invalid", "pool": true, "maxsources": 2})
	x.Commit()
	conf := func() string {
		return b.NS.Run("chronyd", "-p", "-f", filepath.Join(b.dir, "root", "ntp", "chrony.conf"))
	}
	sources := func() string {
		data, _ := os.ReadFile(filepath.Join(b.dir, "root", "ntp", "sources", "flintwall.sources"))
		return string(data)
	}
	c := conf()
	for _, want := range []string{"makestep 1 3", "rtcsync", "nocerttimecheck 1", "authselectmode mix"} {
		if !strings.Contains(c, want) {
			t.Errorf("default %q not in chronyd -p:\n%s", want, c)
		}
	}
	if s := sources(); !strings.Contains(s, "server "+up.addr4+" minpoll 3 maxpoll 5 prefer") || strings.Contains(s, up.addr4+" minpoll 3 maxpoll 5 iburst") ||
		!strings.Contains(s, "pool pool.example.invalid minpoll 6 maxpoll 10 iburst maxsources 2") {
		t.Errorf("sources:\n%s", s)
	}
	// chronyd's own view of the source, as configured.
	if out := b.chronyc("-n", "sources"); !regexp.MustCompile(`\^,.,` + regexp.QuoteMeta(up.addr4) + `,\d+,3,`).MatchString(out) {
		t.Errorf("chronyd doesn't poll %s at 3:\n%s", up.addr4, out)
	}
	x = b.Begin()
	x.Set("/system/ntp/client", "", obj{"makestep-threshold": "250ms", "makestep-limit": -1, "rtcsync": false, "authselectmode": "require", "nocerttimecheck": 0})
	x.Commit()
	c = conf()
	for _, want := range []string{"makestep 0.25 -1", "nocerttimecheck 0", "authselectmode require"} {
		if !strings.Contains(c, want) {
			t.Errorf("%q not in chronyd -p:\n%s", want, c)
		}
	}
	if strings.Contains(c, "rtcsync") {
		t.Errorf("rtcsync with rtcsync=no:\n%s", c)
	}
	// minsources and maxdistance: absent at chrony's defaults, in the file chronyd -p prints when set,
	// and absent again when set back.
	for _, no := range []string{"minsources", "maxdistance"} {
		if strings.Contains(c, no) {
			t.Errorf("%s written at its default:\n%s", no, c)
		}
	}
	x = b.Begin()
	x.Set("/system/ntp/client", "", obj{"minsources": 2, "maxdistance": 1})
	x.Commit()
	if c = conf(); !strings.Contains(c, "minsources 2") || !strings.Contains(c, "maxdistance 1") {
		t.Errorf("minsources 2 and maxdistance 1 not in chronyd -p:\n%s", c)
	}
	x = b.Begin()
	x.Set("/system/ntp/client", "", obj{"minsources": nil, "maxdistance": nil})
	x.Commit()
	if c = conf(); strings.Contains(c, "minsources") || strings.Contains(c, "maxdistance") {
		t.Errorf("minsources or maxdistance still written after setting back:\n%s", c)
	}
	// A source's guard options, in the sources file chronyd reads, one IPv6 source with all of them
	// and one IPv4 source with none (the control). chronyd takes both: it lists them, which it does
	// only for sources it parsed.
	x = b.Begin()
	x.Add("/system/ntp/client/server", obj{"address": "2001:db8::91", "noselect": true, "trust": true, "require": true, "xleave": true,
		"port": 1123, "version": 3, "minstratum": 2, "maxdelay": "500ms"})
	x.Add("/system/ntp/client/server", obj{"address": "192.0.2.92"})
	x.Commit()
	s := sources()
	if !strings.Contains(s, "server 2001:db8::91 minpoll 6 maxpoll 10 iburst noselect trust require xleave port 1123 version 3 minstratum 2 maxdelay 0.5\n") {
		t.Errorf("the source with every option:\n%s", s)
	}
	if !strings.Contains(s, "server 192.0.2.92 minpoll 6 maxpoll 10 iburst\n") {
		t.Errorf("the source with the defaults has more than the defaults:\n%s", s)
	}
	if !eventually2(10*time.Second, func() bool {
		out := b.chronyc("-n", "sources")
		return strings.Contains(out, "2001:db8::91") && strings.Contains(out, "192.0.2.92")
	}) {
		t.Errorf("chronyd doesn't list the new sources:\n%s", b.chronyc("-n", "sources"))
	}
	// The server's rate limit and local clock, as chronyd reads them.
	x = b.Begin()
	x.Set("/system/ntp/server", "", obj{"disabled": false, "ratelimit-interval": 1, "ratelimit-burst": 4, "local-clock": true, "local-stratum": 9})
	x.Commit()
	if c := conf(); !strings.Contains(c, "ratelimit interval 1 burst 4") || !strings.Contains(c, "local stratum 9") || !strings.Contains(c, "port 123") {
		t.Errorf("the server's settings not in chronyd -p:\n%s", c)
	}
	x = b.Begin()
	x.Set("/system/ntp/server", "", obj{"disabled": true})
	x.Set("/system/ntp/client", "", obj{"disabled": true})
	x.Commit()
	if b.chronydPID() != "" || sources() != "" {
		t.Errorf("enabled=no: chronyd %q, sources %q", b.chronydPID(), sources())
	}
}
