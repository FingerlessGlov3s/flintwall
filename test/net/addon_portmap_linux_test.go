//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// pidNamed is the pid of a process of a uid whose command name contains name.
func pidNamed(uid int, name string) int {
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		var pid int
		if _, err := fmt.Sscanf(e.Name(), "%d", &pid); err != nil {
			continue
		}
		var st syscall.Stat_t
		if syscall.Stat("/proc/"+e.Name(), &st) == nil && int(st.Uid) == uid {
			if b, _ := os.ReadFile("/proc/" + e.Name() + "/comm"); strings.Contains(string(b), name) {
				return pid
			}
		}
	}
	return 0
}

func hasProblem(r *Report, code string) bool {
	for _, p := range r.Problems {
		if p.Code == code {
			return true
		}
	}
	return false
}

// TestAddonPortMapOrphansAndDeclaredPorts runs the shipped port-mapping addon through the core for
// two things. The ports its manifest declares (NAT-PMP and PCP's udp 5351, SSDP's udp 1900, UPnP's
// tcp 5000) are refused in a port map by the core as E-FW-56 for an operator's entry of either
// family, with the other protocol and another port as controls that commit. And the addon withdraws
// the entries it no longer holds: a mapping made through UPnP survives the addon's restart with its
// state kept (the control), and goes at the next start once the state file is gone, and the WAN
// host stops reaching the device. The orphan part is IPv4 only, as UPnP IGD maps IPv4; its IPv6 side
// is in the unit tests. The container part of the same decision is in TestContainerPublishedPortsAreKeptOutOfPortMaps.
func TestAddonPortMapOrphansAndDeclaredPorts(t *testing.T) {
	l := newADLab(t, true)
	k := newADKey(t)
	l.trust("lab:" + k.Public().String())
	wan, lan := newNS(t, "wan"), newNS(t, "lan")
	veth(t, l.b.NS, "wan0", wan, "e0")
	veth(t, l.b.NS, "lan0", lan, "e0")
	wan.IP("addr", "add", ctWAN4+"/24", "dev", "e0")
	wan.IP("route", "add", "default", "via", ctWANGW4)
	lan.IP("addr", "add", upnpLAN+"/25", "dev", "e0")
	lan.IP("route", "add", "default", "via", ctLANGW4)

	code, out := l.install(l.packAddon("pm.fwa", "port-mapping", "lab", "0.1.0", k), nil)
	if code != 200 || out["installed"] != true {
		t.Fatalf("install: %d %v\n%s", code, out, l.b.Log())
	}
	l.restart()
	x := l.b.Begin()
	x.Set("/ip/settings", "", obj{"forward": true})
	x.Set("/ipv6/settings", "", obj{"forward": true})
	x.Add("/ip/address", obj{"address": ctWANGW4 + "/24", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": ctLANGW4 + "/25", "interface": "lan0"})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}, "role": "wan"})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "default-action": "accept"})
	x.Add("/firewall/policy", obj{"from": "WAN", "to": "LAN", "default-action": "drop"})
	x.Add("/firewall/policy", obj{"from": "WAN", "to": "self", "default-action": "drop"})
	x.Add("/firewall/port-map", obj{"name": "pm"})
	x.Add("/firewall/port-map", obj{"name": "ops"})
	x.Add("/firewall/nat", obj{"name": "pm-dnat", "action": "dest-nat", "family": "ipv4", "port-map": "pm", "in-interface": "wan0"})
	x.Add("/firewall/rule", obj{"name": "pm-allow", "from": "WAN", "to": "LAN", "port-map": "pm"})
	x.Add("/system/addon", obj{"name": "port-mapping", "disabled": false, "listen-zones": []string{"LAN"}, "outbound-zones": []string{"LAN"}})
	x.Commit()
	eventually(t, 60*time.Second, "the addon runs", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "port-mapping")["state"]) == "running" })
	x = l.b.Begin()
	inst := x.Add("/addon/port-mapping/instance", obj{"name": "i1", "port-map": "pm", "wan": "wan0", "interfaces": []string{"lan0"}, "upnp": "igd1"})
	x.Add("/addon/port-mapping/rule", obj{"instance": inst, "action": "allow"})
	x.Commit()

	// The declared ports: refused for both families, the controls commit.
	for _, c := range []struct {
		name, proto, to string
		port            int
		refused         bool
	}{
		{"nat-pmp, IPv4", "udp", "192.0.2.10", 5351, true},
		{"nat-pmp, IPv6", "udp", "2001:db8::10", 5351, true},
		{"ssdp, IPv4", "udp", "192.0.2.11", 1900, true},
		{"upnp control port, IPv6", "tcp", "2001:db8::11", 5000, true},
		{"the other protocol, IPv4", "tcp", "192.0.2.12", 5351, false},
		{"another port, IPv6", "udp", "2001:db8::12", 5352, false},
	} {
		x := l.b.Begin()
		x.Add("/firewall/port-map/entry", obj{"map": "ops", "protocol": c.proto, "external-port": c.port, "to-address": c.to})
		r := x.commitAcked()
		if c.refused && (r.Status == "applied" || !hasProblem(r, "E-FW-56")) {
			t.Errorf("%s: an entry on a port the addon declares: %s\n%s", c.name, r.Status, r.raw)
		}
		if !c.refused && r.Status != "applied" {
			t.Errorf("%s: the control was refused: %s\n%s", c.name, r.Status, r.raw)
		}
	}

	// The orphan part. The device, and the WAN host's reach of it through a mapping.
	serveMany(t, lan, "lan-device", []string{upnpLAN}, []int{8080}, nil)
	reach := func() string {
		out, _ := wan.Try("curl", "-s", "--http0.9", "--max-time", "3", "http://"+ctWANGW4+":40080/")
		return strings.TrimSpace(out)
	}
	eventually(t, 60*time.Second, "the addon answers a description request", func() bool {
		o, _ := lan.Try("curl", "-s", "--max-time", "3", "-o", "/dev/null", "-w", "%{http_code}", "--interface", upnpLAN, "http://"+ctLANGW4+":5000/rootDesc.xml")
		return strings.TrimSpace(o) == "200"
	})
	if c, body := soap(t, lan, upnpLAN, "AddPortMapping", addMapping(40080, 8080, upnpLAN)); c != 200 {
		t.Fatalf("the mapping: %d %s\n%s", c, body, l.b.Log())
	}
	eventually(t, 20*time.Second, "the WAN host reaches the device", func() bool { return reach() == "lan-device" })
	// The published entry is not among the REST listing of configured rows, so the kernel is what is read:
	// the mapping is in the port map's sets as the device's address and port.
	published := func() int {
		rules, _ := l.b.NS.Try("nft", "list", "ruleset")
		return strings.Count(rules, upnpLAN+" . 8080")
	}
	if n := published(); n == 0 {
		t.Fatalf("%d entries for the mapping, want 1", n)
	}

	uid := num(l.b.Status("/system/addon", "port-mapping")["uid"])
	killAddon := func(why string) {
		t.Helper()
		pid := pidNamed(uid, "port-mapping")
		if pid == 0 {
			t.Fatalf("%s: no process of uid %d named port-mapping", why, uid)
		}
		syscall.Kill(pid, syscall.SIGKILL)
		eventually(t, 60*time.Second, why+": the supervisor starts it again", func() bool {
			p := pidNamed(uid, "port-mapping")
			return p != 0 && p != pid && fmt.Sprint(l.b.Status("/system/addon", "port-mapping")["state"]) == "running"
		})
		// Past its first passes, where the start's check runs.
		time.Sleep(15 * time.Second)
	}
	// The control: a restart with its state kept holds the entry.
	killAddon("state kept")
	if n := published(); n == 0 || reach() != "lan-device" {
		t.Fatalf("a restart with the state kept lost the mapping: %d kernel elements, reach %q\n%s", n, reach(), l.b.Log())
	}

	// The state file lost: the entry is an orphan at the next start.
	out2, err := exec.Command("zfs", "get", "-H", "-o", "value", "mountpoint", l.dsData+"/port-mapping").CombinedOutput()
	if err != nil {
		t.Fatalf("the addon's data dataset: %v %s", err, out2)
	}
	state := filepath.Join(fmt.Sprintf("/proc/%d/root", l.b.cmd.Process.Pid), strings.TrimSpace(string(out2)), "instance-"+inst+".json")
	if _, err := os.Stat(state); err != nil {
		t.Fatalf("the instance's state file isn't where expected: %v", err)
	}
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	killAddon("state lost")
	eventually(t, 30*time.Second, "the orphaned entry is withdrawn", func() bool { return published() == 0 })
	eventually(t, 15*time.Second, "the WAN host no longer reaches the device", func() bool { return reach() == "" })

	// The other direction: operator entries already on a declared port, then the addon is turned on.
	x = l.b.Begin()
	x.Set("/system/addon", "port-mapping", obj{"disabled": true})
	x.Commit()
	x = l.b.Begin()
	e4 := x.Add("/firewall/port-map/entry", obj{"map": "ops", "protocol": "udp", "external-port": 5351, "to-address": "192.0.2.30"})
	e6 := x.Add("/firewall/port-map/entry", obj{"map": "ops", "protocol": "udp", "external-port": 5351, "to-address": "2001:db8::30"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("entries on the declared port with the addon off: %s\n%s", r.Status, r.raw)
	}
	x = l.b.Begin()
	x.Set("/system/addon", "port-mapping", obj{"disabled": false})
	r := x.commitAcked()
	n := 0
	for _, p := range r.Problems {
		if p.Code == "E-FW-56" && strings.Contains(p.Message, "udp 5351") && strings.Contains(p.Message, "ops") && strings.Contains(p.Message, "addon port-mapping") {
			n++
		}
	}
	if r.Status == "applied" || n != 2 {
		t.Errorf("enabling the addon over entries on its port: %s, %d matching problems\n%s", r.Status, n, r.raw)
	}
	// The control: with those entries gone, the same commit applies, the entries on other ports still there.
	x = l.b.Begin()
	x.Del("/firewall/port-map/entry", e4)
	x.Del("/firewall/port-map/entry", e6)
	x.Set("/system/addon", "port-mapping", obj{"disabled": false})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Errorf("the control, enabling with no entry on its port: %s\n%s", r.Status, r.raw)
	}
}

// TestContainerPublishedPortsAreKeptOutOfPortMaps is the container half of the port-map check: the
// forwards a container's publish action writes (a dest-nat row to its address, in each family) make
// their external port one the core refuses in a port map, as E-FW-56, for an entry of either family.
// The controls commit: the other protocol and another port. Run on a container VM (9101).
func TestContainerPublishedPortsAreKeptOutOfPortMaps(t *testing.T) {
	l := newCTLab(t)
	l.install("0.13.9")
	ids := l.enable(map[string]obj{"t1": l.toolRow("t1", nil)}, nil)
	l.pullImage(ipv4, ctReference)
	l.waitState(ids["t1"], "running", 60*time.Second)

	x := l.b.Begin()
	code, data := l.b.do("POST", "/rest/container/"+ids["t1"]+"/action/publish", x.id,
		obj{"protocol": "tcp", "port": 8080, "external-port": 18080, "from-zone": "WAN", "family": "both", "candidate": x.id})
	if code != 200 {
		t.Fatalf("publish: %d %s\n%s", code, data, l.b.Log())
	}
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("the published rows: %s\n%s", r.Status, r.raw)
	}
	x = l.b.Begin()
	x.Add("/firewall/port-map", obj{"name": "ops"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("the map: %s\n%s", r.Status, r.raw)
	}
	for _, c := range []struct {
		name, proto, to string
		port            int
		refused         bool
	}{
		{"published port, IPv4 entry", "tcp", "192.0.2.50", 18080, true},
		{"published port, IPv6 entry", "tcp", "2001:db8::50", 18080, true},
		{"the other protocol, IPv4 entry", "udp", "192.0.2.51", 18080, false},
		{"another port, IPv6 entry", "tcp", "2001:db8::51", 18081, false},
	} {
		x := l.b.Begin()
		x.Add("/firewall/port-map/entry", obj{"map": "ops", "protocol": c.proto, "external-port": c.port, "to-address": c.to})
		r := x.commitAcked()
		if c.refused && (r.Status == "applied" || !hasProblem(r, "E-FW-56")) {
			t.Errorf("%s: %s\n%s", c.name, r.Status, r.raw)
		}
		if !c.refused && r.Status != "applied" {
			t.Errorf("%s: the control was refused: %s\n%s", c.name, r.Status, r.raw)
		}
	}
}
