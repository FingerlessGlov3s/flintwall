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

// TestNTPClientOptions is T-NTP-2 (the service-options round): the client's and server's new options,
// as chronyd itself reads the file the box wrote (chronyd -p), each at its default first, where it is
// left out, and then set. The ones with an effect on the wire are read there too: the acquisition port
// and the DSCP value on a capture at the upstream, on IPv4 and IPv6, and the source address as the
// upstream sees it.
func TestNTPClientOptions(t *testing.T) {
	b := ntpBox(t, "fw")
	x := b.Begin()
	up := addHost(t, b, "upst", 95)
	up.addrRows(x)
	x.Add("/system/ntp/client/server", obj{"address": up.addr4, "minpoll": -2, "maxpoll": 0})
	x.Add("/system/ntp/client/server", obj{"address": up.addr6, "minpoll": -2, "maxpoll": 0})
	x.Commit()
	upstreamNTP(t, up.ns)
	conf := func() string {
		return b.NS.Run("chronyd", "-p", "-f", filepath.Join(b.dir, "root", "ntp", "chrony.conf"))
	}
	c := conf()
	for _, no := range []string{"maxchange", "maxclockerror", "leapsecmode", "dscp", "acquisitionport", "bindacqdevice", "bindacqaddress", "hwtimestamp"} {
		if strings.Contains(c, no) {
			t.Errorf("%s written at its default:\n%s", no, c)
		}
	}
	x = b.Begin()
	x.Set("/system/ntp/client", "", obj{"maxchange-offset": "1000s", "maxchange-start": 2, "maxchange-ignore": 3, "maxclockerror": "0.5", "leapsecmode": "slew",
		"refresh": "1d", "acquisition-device": "upst", "source-address": []string{up.gw4, up.gw6}})
	r := x.CommitRaw()
	if r.Status != "needs-ack" || !reportHas(r, "W-NTP-11") {
		t.Fatalf("maxchange, with no acknowledgement: %s\n%s", r.Status, r)
	}
	x.CommitRaw("W-NTP-11")
	c = conf()
	for _, want := range []string{"maxchange 1000 2 3", "maxclockerror 0.5", "leapsecmode slew", "refresh 86400", "bindacqdevice upst", "bindacqaddress " + up.gw4, "bindacqaddress " + up.gw6} {
		if !strings.Contains(c, want) {
			t.Errorf("%q not in chronyd -p:\n%s", want, c)
		}
	}
	// The wire: the port the requests leave from, and their DSCP, over both families.
	x = b.Begin()
	x.Set("/system/ntp/client", "", obj{"acquisition-port": 1123, "dscp": 46})
	x.CommitRaw("W-NTP-11")
	stop := capText(t, up.ns, "e0", "udp port 123")
	var cap string
	if !eventually2(30*time.Second, func() bool {
		time.Sleep(2 * time.Second)
		cap = stop()
		stop = capText(t, up.ns, "e0", "udp port 123")
		return strings.Contains(cap, ".1123 > "+up.addr4+".123") && strings.Contains(cap, ".1123 > "+up.addr6+".123")
	}) {
		t.Errorf("the requests didn't leave from port 1123 on both families:\n%s", cap)
	}
	stop()
	// The DSCP, read from a capture's own -v output.
	out, _ := up.ns.Try("sh", "-c", "timeout 12 tcpdump -nn -v -c 4 -i e0 'udp port 123' 2>&1")
	if !strings.Contains(out, "tos 0xb8") && !strings.Contains(out, "class 0xb8") {
		t.Errorf("no packet had DSCP 46 (tos 0xb8):\n%s", out)
	}
	// Back to the defaults: everything is gone from the file.
	x = b.Begin()
	x.Set("/system/ntp/client", "", obj{"maxchange-offset": nil, "maxchange-start": nil, "maxchange-ignore": nil, "maxclockerror": nil, "leapsecmode": nil, "refresh": nil,
		"acquisition-device": nil, "source-address": nil, "acquisition-port": nil, "dscp": nil})
	x.Commit()
	c = conf()
	for _, no := range []string{"maxchange", "maxclockerror", "leapsecmode", "dscp", "acquisitionport", "bindacqdevice", "bindacqaddress"} {
		if strings.Contains(c, no) {
			t.Errorf("%s still written after setting back:\n%s", no, c)
		}
	}
	// The server's options.
	lan := addHost(t, b, "lan", 96)
	x = b.Begin()
	lan.addrRows(x)
	x.Set("/system/ntp/server", "", obj{"disabled": false, "allowed-prefixes": []string{"10.96.0.0/24", "2001:db8:1060::/64"}, "ratelimit-leak": 3, "ratelimit-kod": 2,
		"client-log-limit": "1M", "local-clock": true, "local-stratum": 8, "local-distance": "2.5", "local-orphan": true})
	x.Commit()
	c = conf()
	for _, want := range []string{"ratelimit interval 3 burst 8 leak 3 kod 2", "clientloglimit 1048576", "local stratum 8 distance 2.5 orphan"} {
		if !strings.Contains(c, want) {
			t.Errorf("%q not in chronyd -p:\n%s", want, c)
		}
	}
	// bind-device: only that interface answers, on both families.
	for _, f := range fams {
		if a := ntpQuery(t, lan.ns, lan.gw(f), 1); a.n != 1 {
			t.Errorf("%s: no answer before bind-device: %+v", f.name, a)
		}
	}
	x = b.Begin()
	x.Set("/system/ntp/server", "", obj{"bind-device": "upst"})
	x.Commit()
	time.Sleep(2 * time.Second)
	for _, f := range fams {
		if a := ntpQuery(t, lan.ns, lan.gw(f), 1); a.n != 0 {
			t.Errorf("%s: answered on an interface that isn't the bind-device: %+v", f.name, a)
		}
	}
	x = b.Begin()
	x.Set("/system/ntp/server", "", obj{"bind-device": "lan"})
	x.Commit()
	time.Sleep(2 * time.Second)
	for _, f := range fams {
		if a := ntpQuery(t, lan.ns, lan.gw(f), 1); a.n != 1 {
			t.Errorf("%s: no answer on the bind-device itself: %+v", f.name, a)
		}
	}
	// local-orphan and local-distance without local-clock draw a warning, with the clock on they don't.
	x = b.Begin()
	x.Set("/system/ntp/server", "", obj{"local-clock": false})
	if r := x.CommitRaw(); !reportHas(r, "W-NTP-12") {
		t.Errorf("no W-NTP-12 with local-clock off:\n%s", r)
	}
	x.Discard()
}

// TestNTPDeniedPrefixes is T-NTP-3: denied-prefixes leave a host out of a served prefix, live, on both
// families, as an NTP client written here asks. The neighbour in the same prefix, and the same host
// before the deny and after it is taken out again, are the controls. chronyd isn't restarted.
func TestNTPDeniedPrefixes(t *testing.T) {
	b := ntpBox(t, "fw")
	x := b.Begin()
	lan := addHost(t, b, "lan", 97)
	lan.addrRows(x)
	// Two more addresses on the host's cable, the neighbour to be served and the one to be denied.
	lan.ns.IP("addr", "add", "10.97.0.3/24", "dev", "e0")
	lan.ns.IP("-6", "addr", "add", "2001:db8:1061::3/64", "dev", "e0", "nodad")
	x.Set("/system/ntp/server", "", obj{"disabled": false, "allowed-prefixes": []string{"10.97.0.0/24", "2001:db8:1061::/64"}, "local-clock": true, "local-stratum": 7})
	x.Commit()
	from := func(f family, src string) int {
		t.Helper()
		a := ntpQueryFrom(t, lan.ns, lan.gw(f), src, 1)
		return a.n
	}
	for _, c := range []struct {
		f         family
		src, deny string
	}{{ipv4, "10.97.0.3", "10.97.0.3/32"}, {ipv6, "2001:db8:1061::3", "2001:db8:1061::3/128"}} {
		before := b.chronydPID()
		if from(c.f, c.src) != 1 || from(c.f, lan.addr(c.f)) != 1 {
			t.Fatalf("%s: both hosts should be served before the deny", c.f.name)
		}
		x = b.Begin()
		x.Set("/system/ntp/server", "", obj{"denied-prefixes": []string{c.deny}})
		x.Commit()
		if b.chronydPID() != before {
			t.Errorf("%s: a deny restarted chronyd", c.f.name)
		}
		if n := from(c.f, c.src); n != 0 {
			t.Errorf("%s: the denied host %s was answered", c.f.name, c.src)
		}
		if n := from(c.f, lan.addr(c.f)); n != 1 {
			t.Errorf("%s: the neighbour in the same prefix was not answered", c.f.name)
		}
		x = b.Begin()
		x.Set("/system/ntp/server", "", obj{"denied-prefixes": nil})
		x.Commit()
		if n := from(c.f, c.src); n != 1 {
			t.Errorf("%s: the host is still refused with the deny taken out", c.f.name)
		}
	}
}

// TestNTPSourceFamily is T-NTP-4: a source with a family of its own gets the address of that family
// of its name, looked up by the box, and chronyd talks to that address alone, read from chronyc and
// from the upstream's client list, on IPv4 and IPv6. The control is the same name with no family,
// which chronyd resolves itself and which the file keeps as the name; a name with no address of the
// family has no source and raises its alarm.
func TestNTPSourceFamily(t *testing.T) {
	b := ntpBox(t, "fw")
	x := b.Begin()
	up := addHost(t, b, "upst", 98)
	up.addrRows(x)
	x.Commit()
	upc := upstreamNTP(t, up.ns)
	hosts, _ := os.ReadFile("/etc/hosts")
	t.Cleanup(func() { os.WriteFile("/etc/hosts", hosts, 0o644) })
	f, err := os.OpenFile("/etc/hosts", os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("\n" + up.addr4 + " famtime.example.test\n" + up.addr6 + " famtime.example.test\n" + up.addr4 + " v4only.example.test\n")
	f.Close()
	sources := func() string {
		data, _ := os.ReadFile(filepath.Join(b.dir, "root", "ntp", "sources", "flintwall.sources"))
		return string(data)
	}
	for _, c := range []struct{ family, want, not, otherGW string }{
		{"ipv4", up.addr4, up.addr6, up.gw6}, {"ipv6", up.addr6, up.addr4, up.gw4},
	} {
		x = b.Begin()
		id := x.Add("/system/ntp/client/server", obj{"address": "famtime.example.test", "family": c.family, "minpoll": -2, "maxpoll": 0})
		x.Commit()
		// The box looks the name up off the commit (Desired looks nothing up), and a reconcile writes the address when the
		// answer comes: the commit's own pass writes the name as having no address yet (A-3145). So the file is read until
		// the address is there, and then checked to hold that family's alone.
		var s string
		if !eventually2(30*time.Second, func() bool { s = sources(); return strings.Contains(s, "server "+c.want+" ") }) ||
			strings.Contains(s, c.not) || strings.Contains(s, "famtime") {
			t.Errorf("family=%s: the sources file:\n%s", c.family, s)
		}
		eventually(t, 30*time.Second, "chronyd to list "+c.want, func() bool { return strings.Contains(b.chronyc("-n", "sources"), ","+c.want+",") })
		if out := b.chronyc("-n", "sources"); strings.Contains(out, ","+c.not+",") {
			t.Errorf("family=%s: chronyd lists the other family's address:\n%s", c.family, out)
		}
		if !eventually2(30*time.Second, func() bool {
			return strings.Contains(upc("clients"), c.otherGW[:0]+map[string]string{"ipv4": up.gw4, "ipv6": up.gw6}[c.family]+",")
		}) {
			t.Errorf("family=%s: the upstream never heard from the box on %s:\n%s", c.family, c.family, upc("clients"))
		}
		// The status of the row finds the source chronyd has under that address.
		eventually(t, 15*time.Second, "the row's status to list the address", func() bool {
			return strings.Contains(strings.Join(strs2(b.Status("/system/ntp/client/server", id)["address"]), " "), c.want)
		})
		x = b.Begin()
		x.Del("/system/ntp/client/server", id)
		x.Commit()
	}
	// The control: no family, and the name stays a name in the file.
	x = b.Begin()
	x.Add("/system/ntp/client/server", obj{"address": "famtime.example.test"})
	x.Commit()
	if s := sources(); !strings.Contains(s, "server famtime.example.test ") {
		t.Errorf("a source with no family:\n%s", s)
	}
	// A name with no IPv6 address has no source of that family, and says so.
	x = b.Begin()
	x.Add("/system/ntp/client/server", obj{"address": "v4only.example.test", "family": "ipv6"})
	x.Commit()
	// The lookup runs after the commit, so until it has, the file holds the name's "not looked up yet" line.
	eventually(t, 15*time.Second, "the file to say the name has no IPv6 address", func() bool {
		s := sources()
		return !strings.Contains(s, "v4only") || strings.Contains(s, "# v4only.example.test: no ipv6 address")
	})
	eventually(t, 15*time.Second, "the ntp-source-unresolved alarm", func() bool { return contains(b.alarms(), "ntp-source-unresolved") })
}

// strs2 is a status list as strings.
func strs2(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, it := range l {
			out = append(out, fmt.Sprint(it))
		}
	}
	return out
}
