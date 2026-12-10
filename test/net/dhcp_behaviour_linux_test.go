//go:build linux

package nettest

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon/dhcpd"
	"flintwall.org/flintwall/internal/schema/all"
)

// T-DHCP-8: static leases and classes, as clients see them. A MAC with a static lease gets its
// address, name and lease time, and a client of another MAC gets a pool address, the control. A
// vendor class gets its class's option and boot file, and a client without it doesn't. A blocked
// MAC gets nothing while another is answered. With unknown-client-policy=deny, a client without a
// static lease gets nothing and the one with gets its address. Disabling the lease, the option and
// the class takes each away. On IPv6, a static lease by DUID gets its host part in the /64, and a
// blocked DUID gets nothing while another is answered.
func TestDHCPStaticLeasesAndClasses(t *testing.T) {
	l := newDHCPLAN(t, false)
	l.b.Start()
	setMAC := func(mac string) {
		// Down and up again, so the link-local address is made from the new MAC.
		l.lan.IP("link", "set", "c0", "down")
		l.lan.IP("link", "set", "c0", "address", mac)
		l.lan.IP("addr", "flush", "dev", "c0")
		l.lan.IP("link", "set", "c0", "up")
		eventually(t, 10*time.Second, "c0's link-local address", func() bool {
			out := l.lan.IP("-6", "addr", "show", "dev", "c0", "scope", "link")
			return strings.Contains(out, "fe80") && !strings.Contains(out, "tentative")
		})
	}
	x := l.b.Begin()
	lanConfig(x)
	lease := x.Add("/ip/dhcp-server/lease", obj{"server": "lan", "mac-address": "02:00:00:00:00:01", "address": "192.0.2.50", "host-name": "printer", "lease-time": "7m"})
	x.Add("/ip/dhcp-server/lease", obj{"server": "lan", "mac-address": "02:00:00:00:00:99", "block-access": true})
	opt := x.Add("/ip/dhcp-server/option", obj{"name": "tftp", "code": 66, "value": "192.0.2.10"})
	class := x.Add("/ip/dhcp-server/class", obj{"name": "phones", "vendor-class": "Aastra", "dhcp-options": []any{"tftp"}, "boot-file-name": "phone.cfg"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:0:100::1/64", "interface": "lan0"})
	x.Add("/ipv6/dhcp-server", obj{"name": "lan6", "interface": "lan0", "addresses": true})
	x.Commit()

	setMAC("02:00:00:00:00:01")
	env := l.client(t, l.lan, "c0")
	if env["ip"] != "192.0.2.50" || env["lease"] != "420" {
		t.Errorf("the static lease's client got %s for %s s", env["ip"], env["lease"])
	}
	if h := l.keaCall(t, 4, "lease4-get-all", nil); !strings.Contains(fmt.Sprint(h), "printer") {
		t.Errorf("Kea's lease has no host name printer: %v", h)
	}
	setMAC("02:00:00:00:00:02")
	env = l.client(t, l.lan, "c0", "-V", "Aastra-6731i", "-O", "66")
	if env["ip"] == "" || env["ip"] == "192.0.2.50" || env["tftp"] != "192.0.2.10" || env["boot_file"] != "phone.cfg" {
		t.Errorf("the phone got %s, tftp %q, boot file %q", env["ip"], env["tftp"], env["boot_file"])
	}
	setMAC("02:00:00:00:00:03")
	env = l.client(t, l.lan, "c0", "-O", "66")
	if env["ip"] == "" || env["tftp"] != "" || env["boot_file"] != "" {
		t.Errorf("a client of no vendor class got %s, tftp %q, boot file %q", env["ip"], env["tftp"], env["boot_file"])
	}
	setMAC("02:00:00:00:00:99")
	if env := l.client(t, l.lan, "c0"); env["ip"] != "" {
		t.Errorf("the blocked MAC got %s", env["ip"])
	}
	// Disabling the option and then the class takes the option and the boot file away.
	x = l.b.Begin()
	x.Set("/ip/dhcp-server/option", opt, obj{"disabled": true})
	x.Commit()
	setMAC("02:00:00:00:00:04")
	env = l.client(t, l.lan, "c0", "-V", "Aastra-6731i", "-O", "66")
	if env["tftp"] != "" || env["boot_file"] != "phone.cfg" {
		t.Errorf("with the option disabled the phone got tftp %q, boot file %q", env["tftp"], env["boot_file"])
	}
	x = l.b.Begin()
	x.Set("/ip/dhcp-server/class", class, obj{"disabled": true})
	x.Commit()
	setMAC("02:00:00:00:00:05")
	if env := l.client(t, l.lan, "c0", "-V", "Aastra-6731i"); env["boot_file"] != "" {
		t.Errorf("with the class disabled the phone still got boot file %q", env["boot_file"])
	}
	// Unknown clients denied: an unknown MAC gets nothing, the static lease's still gets its own.
	x = l.b.Begin()
	x.Set("/ip/dhcp-server", "lan", obj{"unknown-client-policy": "deny"})
	x.Commit()
	setMAC("02:00:00:00:00:06")
	if env := l.client(t, l.lan, "c0"); env["ip"] != "" {
		t.Errorf("with unknown clients denied, an unknown one got %s", env["ip"])
	}
	setMAC("02:00:00:00:00:01")
	if env := l.client(t, l.lan, "c0"); env["ip"] != "192.0.2.50" {
		t.Errorf("with unknown clients denied, the static lease's client got %q", env["ip"])
	}
	// The static lease disabled, its client is unknown too.
	x = l.b.Begin()
	x.Set("/ip/dhcp-server/lease", lease, obj{"disabled": true})
	x.Commit()
	l.keaCall(t, 4, "lease4-del", map[string]any{"ip-address": "192.0.2.50"})
	if env := l.client(t, l.lan, "c0"); env["ip"] != "" {
		t.Errorf("with its static lease disabled, the client got %s", env["ip"])
	}

	// IPv6: a static lease by DUID, which udhcpc6 makes from its MAC (DUID-LL).
	setMAC("02:00:00:00:00:61")
	x = l.b.Begin()
	x.Add("/ipv6/dhcp-server/lease", obj{"server": "lan6", "duid": "00:03:00:01:02:00:00:00:00:61", "address": "::61"})
	x.Add("/ipv6/dhcp-server/lease", obj{"server": "lan6", "duid": "00:03:00:01:02:00:00:00:00:69", "block-access": true})
	x.Commit()
	eventually(t, 10*time.Second, "no tentative addresses", func() bool {
		return !strings.Contains(l.b.NS.IP("-6", "addr"), "tentative") && !strings.Contains(l.lan.IP("-6", "addr"), "tentative")
	})
	var env6 map[string]string
	for deadline := time.Now().Add(30 * time.Second); ; {
		env6 = l.client6(t, l.lan, "c0")
		if a, err := netip.ParseAddr(env6["ipv6"]); err == nil && a == netip.MustParseAddr("2001:db8:0:100::61") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the DUID's client got %v\n%v\n%s", env6, l.keaCall(t, 6, "lease6-get-all", nil), l.keaLogs(6))
		}
	}
	setMAC("02:00:00:00:00:69")
	if env := l.client6(t, l.lan, "c0"); env["ipv6"] != "" {
		t.Errorf("the blocked DUID got %s", env["ipv6"])
	}
	setMAC("02:00:00:00:00:6a")
	if env := l.client6(t, l.lan, "c0"); env["ipv6"] == "" {
		t.Error("the control: another DUID got nothing")
	}
}

// A server on an interface that isn't there waits, with no Kea running, and serves once it
// appears, with no commit. Its network disabled, it waits again. IPv4.
func TestDHCPServerWaitsAndFollows(t *testing.T) {
	l := newDHCPLAN(t, false)
	l.b.Start()
	x := l.b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "lan9"})
	x.Add("/ip/pool", obj{"name": "p", "ranges": []any{"192.0.2.100-192.0.2.109"}})
	net := x.Add("/ip/dhcp-server/network", obj{"address": "192.0.2.0/24"})
	x.Add("/ip/dhcp-server", obj{"name": "s9", "interface": "lan9", "address-pool": "p"})
	x.Commit()
	if st := l.b.Status("/ip/dhcp-server", "s9"); !strings.HasPrefix(fmt.Sprint(st["state"]), "waiting-for-interface") {
		t.Errorf("status: %v", st["state"])
	}
	if l.keaPID(4) != 0 {
		t.Error("Kea runs with nothing to serve")
	}
	c9 := newNS(t, "c9")
	veth(t, l.b.NS, "lan9", c9, "d0")
	eventually(t, 45*time.Second, "the server to serve lan9", func() bool {
		return fmt.Sprint(l.b.Status("/ip/dhcp-server", "s9")["state"]) == "running"
	})
	if env := l.client(t, c9, "d0"); !strings.HasPrefix(env["ip"], "192.0.2.10") {
		t.Errorf("on lan9 the client got %q", env["ip"])
	}
	x = l.b.Begin()
	x.Set("/ip/dhcp-server/network", net, obj{"disabled": true})
	x.Commit()
	if st := l.b.Status("/ip/dhcp-server", "s9"); !strings.HasPrefix(fmt.Sprint(st["state"]), "waiting-for-network") {
		t.Errorf("with its network disabled: %v", st["state"])
	}
}

// T-DHCP-2: a bound lease's address joins its server's aliases, and a static lease with
// alias-mode=always is in its alias while its host is off, read from the nft set the firewall
// made. The lease ending takes the address out. The server's implicit rows let the client in with
// the zone's policy dropping everything else to the box. IPv4.
func TestDHCPLeaseAliases(t *testing.T) {
	l := newDHCPLAN(t, true)
	l.b.Start()
	x := l.b.Begin()
	lanConfig(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/alias-list", obj{"name": "leased", "type": "host"})
	x.Add("/firewall/alias-list", obj{"name": "printers", "type": "host"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "self", "src-alias": "leased", "protocol": []string{"tcp"}, "dst-port": []string{"1"}, "name": "uses-leased"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "self", "src-alias": "printers", "protocol": []string{"tcp"}, "dst-port": []string{"2"}, "name": "uses-printers"})
	x.Set("/ip/dhcp-server", "lan", obj{"aliases": []any{"leased"}})
	x.Add("/ip/dhcp-server/lease", obj{"server": "lan", "mac-address": "02:00:00:00:00:31", "address": "192.0.2.31", "aliases": []any{"printers"}, "alias-mode": "always"})
	x.Commit()
	ruleset := func() string { return l.b.NS.Run("nft", "list", "ruleset") }
	for deadline := time.Now().Add(20 * time.Second); !strings.Contains(ruleset(), "192.0.2.31"); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the static lease's address isn't in printers: %v\n%s", l.b.Rows("/rest/firewall/alias-list/entry"), l.b.Log())
		}
	}
	if !strings.Contains(ruleset(), "dhcp-server") {
		t.Error("no implicit DHCP server row in the ruleset")
	}
	env := l.client(t, l.lan, "c0")
	if env["ip"] == "" {
		t.Fatalf("with the firewall on, the client got nothing: %s", l.keaLogs(4))
	}
	eventually(t, 15*time.Second, env["ip"]+" in leased", func() bool { return strings.Contains(ruleset(), env["ip"]) })
	// The lease removed from Kea: its address leaves the alias. The static lease's stays.
	l.b.Action("/rest/ip/dhcp-server/active/"+env["ip"]+"/action/remove", obj{})
	eventually(t, 20*time.Second, env["ip"]+" out of leased", func() bool { return !strings.Contains(ruleset(), env["ip"]) })
	if !strings.Contains(ruleset(), "192.0.2.31") {
		t.Error("the always entry went with the other lease")
	}
	// The server disabled: no Kea, and no implicit row.
	x = l.b.Begin()
	x.Set("/ip/dhcp-server", "lan", obj{"disabled": true})
	x.Commit()
	if strings.Contains(ruleset(), `"implicit:dhcp-server"`) {
		t.Error("the implicit row stayed with the server disabled")
	}
}

// The forensic log: a line for each lease in a file of the day, and files older than
// forensic-log-days removed. IPv4.
func TestDHCPForensicLog(t *testing.T) {
	l := newDHCPLAN(t, false)
	l.b.Start()
	x := l.b.Begin()
	lanConfig(x)
	x.Set("/ip/dhcp-server/settings", "", obj{"forensic-log": true, "forensic-log-days": 2})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("%s\n%s", r, l.keaLogs(4))
	}
	dir := filepath.Join(l.b.dir, "kea", "legal")
	old := filepath.Join(dir, "dhcp4-forensic.20200101.txt")
	os.WriteFile(old, []byte("old\n"), 0o640)
	os.Chtimes(old, time.Now().Add(-72*time.Hour), time.Now().Add(-72*time.Hour))
	keep := filepath.Join(dir, "dhcp4-forensic.20200102.txt")
	os.WriteFile(keep, []byte("recent\n"), 0o640)
	os.Chtimes(keep, time.Now().Add(-24*time.Hour), time.Now().Add(-24*time.Hour))
	env := l.client(t, l.lan, "c0")
	if env["ip"] == "" {
		t.Fatal("no lease")
	}
	eventually(t, 10*time.Second, "a forensic line for "+env["ip"], func() bool {
		files, _ := filepath.Glob(filepath.Join(dir, "dhcp4-forensic.*"))
		for _, f := range files {
			if b, _ := os.ReadFile(f); strings.Contains(string(b), env["ip"]) {
				return true
			}
		}
		return false
	})
	eventually(t, 30*time.Second, "the three-day-old file to go", func() bool {
		_, err := os.Stat(old)
		return os.IsNotExist(err)
	})
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("the day-old file went too: %v", err)
	}
}

// T-DHCP-9: another DHCP server on a LAN is noticed, by the probe, as an alarm naming it, and
// not before it starts, the control. IPv4: the probe is DHCPv4's.
func TestDHCPOtherServerIsNoticed(t *testing.T) {
	l := newDHCPLAN(t, false)
	l.b.Start()
	x := l.b.Begin()
	lanConfig(x)
	x.Commit()
	time.Sleep(8 * time.Second) // the first probe of lan0, with nobody else there
	if r := l.b.Action("/rest/ip/dhcp-server/lan/action/probe", obj{}); fmt.Sprint(r["other-servers"]) != "[]" {
		t.Errorf("before another server: %v", r)
	}
	if strings.Contains(fmt.Sprint(l.b.alarms()), "dhcp-server-other") {
		t.Error("an alarm with no other server")
	}
	l.lan.IP("addr", "add", "192.0.2.250/24", "dev", "c0")
	cmd := exec.Command("ip", "netns", "exec", l.lan.Name, "dnsmasq", "--no-daemon", "--port=0", "--interface=c0", "--bind-interfaces",
		"--dhcp-range=192.0.2.200,192.0.2.210,2m", "--dhcp-leasefile="+filepath.Join(l.dir, "rogue.leases"), "--pid-file="+filepath.Join(l.dir, "rogue.pid"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Signal(syscall.SIGTERM); cmd.Wait() })
	time.Sleep(time.Second)
	r := l.b.Action("/rest/ip/dhcp-server/lan/action/probe", obj{})
	if !strings.Contains(fmt.Sprint(r["other-servers"]), "192.0.2.250") {
		t.Errorf("the probe didn't find the other server: %v", r)
	}
	// The alarm comes with the next pass: a commit makes one.
	x = l.b.Begin()
	x.Set("/ip/dhcp-server", "lan", obj{"comment": "probed"})
	x.Commit()
	until(t, 40*time.Second, "the other-server alarm", func() (bool, string) {
		a := fmt.Sprint(l.b.alarms())
		return strings.Contains(a, "dhcp-server-other:lan0"), "alarms: " + a
	})
	// A-534: rogue-detection=no on the server keeps its interface quiet: the alarm clears, while a
	// probe asked for still finds the other server. yes brings the alarm back, the control.
	x = l.b.Begin()
	x.Set("/ip/dhcp-server", "lan", obj{"rogue-detection": false})
	x.Commit()
	until(t, 40*time.Second, "the alarm to clear with rogue-detection=no", func() (bool, string) {
		a := fmt.Sprint(l.b.alarms())
		return !strings.Contains(a, "dhcp-server-other:lan0"), "alarms: " + a
	})
	if r := l.b.Action("/rest/ip/dhcp-server/lan/action/probe", obj{}); !strings.Contains(fmt.Sprint(r["other-servers"]), "192.0.2.250") {
		t.Errorf("with rogue-detection=no a probe asked for didn't list the other server: %v", r)
	}
	time.Sleep(10 * time.Second)
	if a := fmt.Sprint(l.b.alarms()); strings.Contains(a, "dhcp-server-other:lan0") {
		t.Errorf("the alarm came back with rogue-detection=no: %s", a)
	}
	x = l.b.Begin()
	x.Set("/ip/dhcp-server", "lan", obj{"rogue-detection": true})
	x.Commit()
	until(t, 40*time.Second, "the other-server alarm back with rogue-detection=yes", func() (bool, string) {
		a := fmt.Sprint(l.b.alarms())
		return strings.Contains(a, "dhcp-server-other:lan0"), "alarms: " + a
	})
}

// The core restarting leaves Kea serving: the same process, adopted by its pid file. Kea dying is
// noticed and it's started again, with its leases. The lease store is written by the control
// plane too (A-393): a lease added through Kea's lease commands shows in the box's own view, and
// its client gets that address. IPv4.
func TestDHCPKeaAcrossRestarts(t *testing.T) {
	l := newDHCPLAN(t, false)
	l.b.Start()
	x := l.b.Begin()
	lanConfig(x)
	x.Commit()
	env := l.client(t, l.lan, "c0")
	pid := l.keaPID(4)
	if env["ip"] == "" || pid == 0 {
		t.Fatalf("no lease %v or no Kea %d", env, pid)
	}
	l.b.Kill()
	if l.keaPID(4) != pid {
		t.Error("Kea went with the core")
	}
	l.b.Start()
	time.Sleep(3 * time.Second)
	if now := l.keaPID(4); now != pid {
		t.Errorf("the core restarted Kea, %d then %d, rather than adopting it", pid, now)
	}
	// Kea killed: started again, with the lease.
	syscall.Kill(pid, syscall.SIGKILL)
	eventually(t, 40*time.Second, "Kea started again", func() bool { n := l.keaPID(4); return n != 0 && n != pid })
	// The new process has its pid before it listens on its control socket.
	eventually(t, 10*time.Second, "the new Kea's control socket to answer", func() bool {
		c, err := net.Dial("unix", filepath.Join(l.b.dir, "kea", "run", "kea4.sock"))
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	if !strings.Contains(fmt.Sprint(l.keaCall(t, 4, "lease4-get-all", nil)), env["ip"]) {
		t.Error("the lease didn't survive Kea's restart")
	}
	// Written by the control plane, with the product's own lease commands client.
	ctl := dhcpd.Control{Socket: filepath.Join(l.b.dir, "kea", "run", "kea4.sock")}
	if err := ctl.AddLease4(t.Context(), dhcpd.Lease4{Address: "192.0.2.140", HWAddress: "02:00:00:00:00:40", SubnetID: 1, ValidLft: 600}); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "the written lease in the box's view", func() bool {
		return strings.Contains(fmt.Sprint(l.b.Rows("/rest/ip/dhcp-server/active")), "192.0.2.140")
	})
	l.lan.IP("link", "set", "c0", "address", "02:00:00:00:00:40")
	if env := l.client(t, l.lan, "c0"); env["ip"] != "192.0.2.140" {
		t.Errorf("the written lease's client got %q", env["ip"])
	}
}

// Every DHCP object answers on its surfaces: status with every declared field, views with rows,
// and the actions that change nothing. IPv4 and IPv6 objects alike.
func TestDHCPObjectsAnswerOnEverySurface(t *testing.T) {
	l := newRelayLab(t)
	l.b.Start()
	x := l.b.Begin()
	lanConfig(x)
	ids := map[string]string{}
	ids["/ip/dhcp-server/lease"] = x.Add("/ip/dhcp-server/lease", obj{"server": "lan", "mac-address": "02:00:00:00:00:51", "address": "192.0.2.51"})
	ids["/ip/dhcp-server/option"] = x.Add("/ip/dhcp-server/option", obj{"name": "o", "code": 66, "value": "x"})
	ids["/ip/dhcp-server/class"] = x.Add("/ip/dhcp-server/class", obj{"name": "c", "vendor-class": "v"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:0:100::1/64", "interface": "lan0"})
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "up0"})
	x.Add("/ipv6/dhcp-server", obj{"name": "lan6", "interface": "lan0", "addresses": true})
	ids["/ipv6/dhcp-server/lease"] = x.Add("/ipv6/dhcp-server/lease", obj{"server": "lan6", "duid": "00:03:00:01:02:00:00:00:00:52"})
	ids["/ipv6/dhcp-server/option"] = x.Add("/ipv6/dhcp-server/option", obj{"name": "q", "code": 65000, "type": "string", "value": "x"})
	ids["/ipv6/dhcp-server/class"] = x.Add("/ipv6/dhcp-server/class", obj{"name": "d", "vendor-class": "v"})
	ids["/ip/dhcp-relay"] = x.Add("/ip/dhcp-relay", obj{"name": "r", "interface": "up0", "servers": []any{"198.51.100.2"}})
	ids["/ipv6/dhcp-relay"] = x.Add("/ipv6/dhcp-relay", obj{"name": "r6", "interface": "up0", "servers": []any{"2001:db8:ff::2"}})
	x.Commit()
	l.client(t, l.lan, "c0")
	reg, _ := all.Registry()
	rowOf := func(path string) string {
		if id, ok := ids[path]; ok {
			return id
		}
		for _, r := range l.b.Rows("/rest" + path) {
			return fmt.Sprint(r["id"])
		}
		return ""
	}
	n := 0
	for _, path := range reg.Paths() {
		if !(strings.HasPrefix(path, "/ip/dhcp-server") || strings.HasPrefix(path, "/ipv6/dhcp-server") || path == "/ip/pool" || strings.HasSuffix(path, "/dhcp-relay")) {
			continue
		}
		o := reg.Object(path)
		var st obj
		switch {
		case o.View:
			rows := l.b.Rows("/rest" + path)
			if path == "/ip/dhcp-server/active" || path == "/ip/dhcp-server/lease-history" {
				if len(rows) == 0 {
					t.Errorf("%s has no rows, with a lease bound", path)
					continue
				}
			}
			if len(rows) == 0 {
				continue
			}
			st = rows[0]
		case o.Kind == 2: // singleton
			st = l.b.Status(path, "")
		default:
			st = l.b.Status(path, rowOf(path))
		}
		for _, s := range o.Status {
			n++
			if _, ok := st[s.Name]; !ok {
				// A reading the box doesn't know is left out, not written empty: a relay that has relayed
				// nothing has no last request, a configured lease with no client bound to it has none of
				// the live fields, and an empty relay address or DNS state is not written.
				if leftOutWhenUnknown[s.Name] {
					continue
				}
				t.Errorf("%s status has no %s", path, s.Name)
			}
		}
	}
	t.Logf("%d status fields read", n)
	if r := l.b.Action("/rest/ip/dhcp-server/settings/action/reset-statistics", obj{}); r["done"] == nil {
		t.Errorf("reset-statistics: %v", r)
	}
	if r := l.b.Action("/rest/ip/dhcp-server/lease/action/export", obj{"format": "csv"}); !strings.Contains(string(l.b.FileOf(r)), "02:00:00:00:00:51") {
		t.Errorf("export: %v", r)
	}
}

// leftOutWhenUnknown are the DHCP status fields that are absent when their value is not known (empty, or no
// client or request yet), as the typed status leaves out what it doesn't know.
var leftOutWhenUnknown = map[string]bool{
	"last-request": true, "relay-address": true, "dns-state": true, "dns-name": true,
	"active-address": true, "active-mac-address": true, "expires-after": true, "last-seen": true, "age": true,
}
