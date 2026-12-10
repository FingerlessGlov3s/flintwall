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

// The shipped addons follow the box's HA role (the owner's answer): dynamic DNS sends only from
// the active box, and port mapping serves on both boxes but makes mappings, and so port map entries, only on
// the active one. A real pair, each box with both addons installed on datasets of its own; run alone on net VM
// 9101 (the pair needs the patched conntrack library):
//
//	sh test/lab/run-net-tests.sh -test.run '^TestHAAddonsFollowTheRole$' -test.v  (NET_ONLY=1)
//
// ddns: each box has a record for the same name with its own address (A's end in 55, B's in 56), over IPv4
// and over IPv6, to an update server on the WAN side. Read from what the server was sent. The active box's
// updates arrive and the standby sends none; after a planned failover the other one sends and the first has
// stopped; failing back, the first sends again, though its addresses are what it sent before (the control for
// "forgets what it sent").
// port-mapping: a NAT-PMP mapping over IPv4 and a PCP one over IPv6 from a LAN host to the box's VIP, and to
// each box's own address. The active box gives 0 and has the entry in its kernel's port map (IPv4) and its
// status (both); the standby gives a network failure and holds nothing. After the failover the two swap, and
// the box that went passive has withdrawn its entries.

const pcpMapScript = `
import socket,struct,sys
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); s.settimeout(4)
s.bind((sys.argv[1],0))
p=int(sys.argv[3])
pkt=struct.pack('>BBHI',2,1,0,600)+socket.inet_pton(socket.AF_INET6,sys.argv[1])+bytes(12)+struct.pack('>B3xHH',17,p,p)+bytes(16)
s.sendto(pkt,(sys.argv[2],5351))
try:
    d=s.recvfrom(256)[0]; print(d[3])
except Exception: pass
`

func TestHAAddonsFollowTheRole(t *testing.T) {
	requireHADaemons(t)
	bin := requireLab(t)
	if out, _ := try("zpool", "list", "-H", "-o", "name", "zroot"); strings.TrimSpace(out) != "zroot" {
		run(t, "zpool", "import", "-d", "/var/lib", "zroot")
	}
	for _, f := range []string{"fw-addon-run", "ddns", "manifest-ddns.json", "port-mapping", "manifest-port-mapping.json"} {
		if _, err := os.Stat(filepath.Join(bin, f)); err != nil {
			t.Fatalf("%s isn't beside the daemon: %v", f, err)
		}
	}
	k := newADKey(t)
	var labs [2]*adLab
	tag := "fwnet-had" + runTag
	haPre = "mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup"
	haBoxArgs = func(i int) []string {
		n := []string{"a", "b"}[i]
		return []string{"--addon-helper", filepath.Join(bin, "fw-addon-run"), "--addon-keys", filepath.Join(os.TempDir(), tag+n+"-keys"),
			"--addon-pkg-dataset", "zroot/data/" + tag + n + "-pkg", "--addon-data-dataset", "zroot/data/" + tag + n, "--addon-cgroup", "/sys/fs/cgroup/" + tag + n}
	}
	// Each box is started once before the pair is made, to install the packages, and stopped again: the core
	// ends itself when an addon's objects change, so the pair's own start loads them.
	haPairHook = func(i int, b *Box) {
		n := []string{"a", "b"}[i]
		l := &adLab{t: t, b: b, dsPkg: "zroot/data/" + tag + n + "-pkg", dsData: "zroot/data/" + tag + n, cg: "/sys/fs/cgroup/" + tag + n}
		labs[i] = l
		l.cleanVM()
		for _, ds := range []string{l.dsPkg, l.dsData} {
			run(t, "zfs", "create", "-p", "-o", "mountpoint=/"+filepath.Base(ds), ds)
		}
		os.MkdirAll(filepath.Join(os.TempDir(), tag+n+"-keys"), 0o755)
		l.upload = filepath.Join(b.dir, "root", "upload", "addon")
		if err := os.MkdirAll(l.upload, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { b.Stop(); l.cleanVM(); os.RemoveAll(filepath.Join(os.TempDir(), tag+n+"-keys")) })
		b.Start()
		l.trust("lab:" + k.Public().String())
		for _, a := range []struct{ file, name string }{{"ddns.fwa", "ddns"}, {"pm.fwa", "port-mapping"}} {
			code, out := l.install(l.packAddon(a.file, a.name, "lab", "0.1.0", k), nil)
			if code != 200 || out["installed"] != true {
				t.Fatalf("install %s on %s: %d %v\n%s", a.name, n, code, out, b.Log())
			}
			done := make(chan struct{})
			go func() { b.cmd.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				t.Fatalf("the core didn't end to load %s's objects:\n%s", a.name, b.Log())
			}
			b.cmd = nil
			b.Start()
		}
		b.Stop()
	}
	defer func() { haPre, haBoxArgs, haPairHook = "", nil, nil }()
	p := newHAPair(t, nil)
	t.Cleanup(func() { p.a.Stop(); p.b.Stop() })
	srv := startDDNSServer(t, p.server, "0.0.0.0:80", "[::]:80")

	// The pair's own config: a port map the instances use, a rule that takes it to the LAN, on A, which reaches B.
	x := p.a.Begin()
	x.Set("/ip/settings", "", obj{"forward": true})
	x.Set("/ipv6/settings", "", obj{"forward": true})
	x.Add("/firewall/port-map", obj{"name": "pm"})
	x.Add("/firewall/nat", obj{"name": "pm-dnat", "action": "dest-nat", "family": "ipv4", "port-map": "pm", "in-interface": "wan0"})
	x.Add("/firewall/rule", obj{"name": "pm-allow", "from": "WAN", "to": "LAN", "port-map": "pm"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("pair config: %s %s", r.Status, r.raw)
	}
	eventually(t, 60*time.Second, "B has the port map", func() bool { return len(p.b.Rows("/rest/firewall/port-map")) == 1 })

	// Each box's own: the addons on, and a record and an instance.
	ids := [2]map[string]string{{}, {}}
	for i, b := range []*Box{p.a, p.b} {
		n := 55 + i
		x := b.Begin()
		x.Add("/system/addon", obj{"name": "ddns", "disabled": false, "outbound-zones": []string{"WAN"}})
		x.Add("/system/addon", obj{"name": "port-mapping", "disabled": false, "listen-zones": []string{"LAN"}, "outbound-zones": []string{"LAN"}})
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("addons on box %d: %s %s", i, r.Status, r.raw)
		}
		for _, a := range []string{"ddns", "port-mapping"} {
			eventually(t, 90*time.Second, a+" runs on box "+fmt.Sprint(i), func() bool { return fmt.Sprint(b.Status("/system/addon", a)["state"]) == "running" })
		}
		x = b.Begin()
		ids[i]["r4"] = x.Add("/addon/ddns/record", obj{"name": "v4", "hostname": "home4.example.net", "protocol": "dyndns2", "url": "http://198.51.100.10/nic/update",
			"allow-plain-http": true, "username": "u", "password": "secret-ha-test", "ipv4-from": []string{fmt.Sprintf("192.0.2.%d", n)}, "verify": false})
		ids[i]["r6"] = x.Add("/addon/ddns/record", obj{"name": "v6", "hostname": "home6.example.net", "protocol": "dyndns2", "url": "http://[2001:db8:2::10]/nic/update",
			"allow-plain-http": true, "username": "u", "password": "secret-ha-test", "ipv6-from": []string{fmt.Sprintf("2001:db8:77::%d", n)}, "verify": false})
		ids[i]["inst"] = x.Add("/addon/port-mapping/instance", obj{"name": "i1", "port-map": "pm", "wan": "wan0", "interfaces": []string{"lan0"}, "ipv6-pinholes": true})
		x.Add("/addon/port-mapping/rule", obj{"instance": ids[i]["inst"], "action": "allow"})
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("addon rows on box %d: %s %s", i, r.Status, r.raw)
		}
	}
	p.waitRoles(t, "active", "standby")

	// What the server was sent, by whose address.
	sent := func(owner int) (v4, v6 int) {
		for _, ln := range srv.all() {
			if strings.Contains(ln, fmt.Sprintf("myip=192.0.2.%d", 55+owner)) {
				v4++
			}
			if strings.Contains(ln, fmt.Sprintf("myip=2001%%3Adb8%%3A77%%3A%%3A%d", 55+owner)) {
				v6++
			}
		}
		return
	}
	status := func(i int, rec string) string { return fmt.Sprint([]*Box{p.a, p.b}[i].Status("/addon/ddns/record", ids[i][rec])["state"]) }

	// Active A: both its updates arrive.
	eventually(t, 120*time.Second, "A, the active box, sends over both families", func() bool { a4, a6 := sent(0); return a4 >= 1 && a6 >= 1 })
	// The standby: more than one of the addon's passes (30 s) and still nothing; its records say standby.
	time.Sleep(70 * time.Second)
	if b4, b6 := sent(1); b4 != 0 || b6 != 0 {
		t.Fatalf("the standby box sent updates: IPv4 %d, IPv6 %d\n%v", b4, b6, srv.all())
	}
	for _, rec := range []string{"r4", "r6"} {
		if s := status(1, rec); s != "standby" {
			t.Errorf("B's record %s: %s, want standby: %v", rec, s, p.b.Status("/addon/ddns/record", ids[1][rec]))
		}
		if s := status(0, rec); s != "ok" {
			t.Errorf("A's record %s: %s, want ok (control)", rec, s)
		}
	}

	// Port mapping: A is active.
	lanHost := p.host
	pm4 := func(to string, port int) string {
		o, _ := lanHost.Try("python3", "-c", natpmpScript, "192.0.2.10", to, fmt.Sprint(port))
		return strings.TrimSpace(o)
	}
	pm6 := func(to string, port int) string {
		o, _ := lanHost.Try("python3", "-c", pcpMapScript, "2001:db8:1::10", to, fmt.Sprint(port))
		return strings.TrimSpace(o)
	}
	entry4 := func(b *Box, port int) bool {
		rules, _ := b.NS.Try("nft", "list", "ruleset")
		return strings.Contains(rules, fmt.Sprintf("192.0.2.10 . %d", port))
	}
	entry6 := func(b *Box, port int) bool {
		rules, _ := b.NS.Try("nft", "list", "ruleset")
		return strings.Contains(rules, fmt.Sprintf("2001:db8:1::10 . %d", port))
	}
	show := func(i int) obj { return []*Box{p.a, p.b}[i].Status("/addon/port-mapping/instance", ids[i]["inst"]) }
	askUntil := func(what string, f func() string, want string) {
		t.Helper()
		eventually(t, 60*time.Second, what, func() bool { return strings.HasPrefix(f(), want) })
	}
	askUntil("A answers NAT-PMP on the VIP", func() string { return pm4("192.0.2.1", 41001) }, "0 ")
	askUntil("A answers PCP on the VIP", func() string { return pm6("2001:db8:1::1", 41002) }, "0")
	// The standby serves, and refuses: a network failure, NAT-PMP's 3 and PCP's 7.
	askUntil("B answers NAT-PMP, with a failure", func() string { return pm4("192.0.2.3", 41003) }, "3 ")
	askUntil("B answers PCP, with a failure", func() string { return pm6("2001:db8:1::3", 41004) }, "7")
	eventually(t, 30*time.Second, "A's entry is in its kernel's port map", func() bool { return entry4(p.a, 41001) })
	if entry4(p.b, 41003) || entry4(p.b, 41001) {
		t.Errorf("the standby holds an entry in its port map:\n%s", p.b.NS.Run("nft", "list", "ruleset"))
	}
	// Whether the kernel shows a pinhole as an element of that form is read, not assumed: when it does, the
	// standby is held to it too.
	had6 := entry6(p.a, 41002)
	t.Logf("A's instance: %v; B's instance: %v; the IPv6 pinhole is in A's ruleset: %v", show(0), show(1), had6)
	if entry6(p.b, 41004) || entry6(p.b, 41002) {
		t.Errorf("the standby holds a pinhole in its ruleset")
	}
	if s := fmt.Sprint(p.b.Status("/addon/port-mapping/instance", ids[1]["inst"])["state"]); s != "standby" {
		t.Errorf("B's instance says %q, want standby", s)
	}

	// The planned failover: B takes over.
	a4, a6 := sent(0)
	plannedFailover(t, p.a)
	p.waitRoles(t, "fault", "active")
	eventually(t, 120*time.Second, "B, active now, sends over both families", func() bool { b4, b6 := sent(1); return b4 >= 1 && b6 >= 1 })
	time.Sleep(70 * time.Second)
	if n4, n6 := sent(0); n4 != a4 || n6 != a6 {
		t.Errorf("A sent after it gave up the role: IPv4 %d to %d, IPv6 %d to %d", a4, n4, a6, n6)
	}
	for _, rec := range []string{"r4", "r6"} {
		if s := status(0, rec); s != "standby" {
			t.Errorf("A's record %s after failover: %s, want standby", rec, s)
		}
		if s := status(1, rec); s != "ok" {
			t.Errorf("B's record %s after failover: %s, want ok (control)", rec, s)
		}
	}
	askUntil("B answers NAT-PMP on the VIP now", func() string { return pm4("192.0.2.1", 41011) }, "0 ")
	askUntil("B answers PCP on the VIP now", func() string { return pm6("2001:db8:1::1", 41012) }, "0")
	askUntil("A answers NAT-PMP, with a failure now", func() string { return pm4("192.0.2.2", 41013) }, "3 ")
	askUntil("A answers PCP, with a failure now", func() string { return pm6("2001:db8:1::2", 41014) }, "7")
	eventually(t, 30*time.Second, "B has the new entry", func() bool { return entry4(p.b, 41011) })
	eventually(t, 60*time.Second, "A has withdrawn what it held", func() bool { return !entry4(p.a, 41001) && (!had6 || !entry6(p.a, 41002)) })
	if st := show(0); fmt.Sprint(st["state"]) != "standby" {
		t.Errorf("A's instance after the failover: %v", st)
	}

	// Back: A takes over again and sends what it sent before.
	if code, data := p.a.do("POST", "/rest/system/ha/action/clear-failover", "", obj{}); code != 200 {
		t.Fatalf("clear-failover: %d %s", code, data)
	}
	p.waitRoles(t, "standby", "active")
	// B's view of A takes a moment to leave fault: the planned failover is asked again until it is taken.
	eventually(t, 90*time.Second, "B hands the role back", func() bool {
		code, _ := p.b.do("POST", "/rest/system/ha/action/failover", "", obj{})
		return code == 200
	})
	p.waitRoles(t, "active", "fault")
	eventually(t, 120*time.Second, "A, active again, sends again", func() bool { n4, n6 := sent(0); return n4 > a4 && n6 > a6 })
}
