//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The lab checks of the addon fixes (A-4040 to A-4047). Run on a net VM with the addon runner
// (test/lab/setup-addon-box.sh): sh test/lab/run-net-tests.sh -test.run '^TestR8Addon' -test.v

// r8pm is a box with the port-mapping addon serving a LAN of two devices on IPv4 and IPv6 (pinholes on), and a
// WAN host. It is TestAddonPortMapRefusedPortIsFreed's setup.
type r8pm struct {
	l         *adLab
	wan, lan  *NS
	inst      string
	rules     func() string
	natpmp    func(port int) string
	natpmpDel func(port int) string
}

const natpmpDeleteScript = `
import socket,struct,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(4)
s.bind((sys.argv[1],0))
p=int(sys.argv[3])
s.sendto(struct.pack('>BBHHHI',0,1,0,p,0,0),(sys.argv[2],5351))
try:
    d=struct.unpack('>BBHIHHI',s.recvfrom(64)[0]); print(d[2])
except Exception: pass
`

// pcp4Script asks for a PCP MAP of a UDP port from an IPv4 client (an IPv4-mapped address), with a nonce, and
// prints the result code.
const pcp4Script = `
import socket,struct,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(4)
s.bind((sys.argv[1],0))
p=int(sys.argv[3])
cl=bytes(10)+b'\xff\xff'+socket.inet_aton(sys.argv[1])
pkt=struct.pack('>BBHI',2,1,0,600)+cl+bytes([7])*12+struct.pack('>B3xHH',17,p,p)+bytes(16)
s.sendto(pkt,(sys.argv[2],5351))
try:
    d=s.recvfrom(256)[0]; print(d[3])
except Exception: pass
`

func newR8PM(t *testing.T) *r8pm {
	t.Helper()
	l := newADLab(t, true)
	k := newADKey(t)
	l.trust("lab:" + k.Public().String())
	wan, lan := newNS(t, "wan"), newNS(t, "lan")
	veth(t, l.b.NS, "wan0", wan, "e0")
	veth(t, l.b.NS, "lan0", lan, "e0")
	wan.IP("addr", "add", ctWAN4+"/24", "dev", "e0")
	wan.IP("route", "add", "default", "via", ctWANGW4)
	lan.IP("addr", "add", upnpLAN+"/25", "dev", "e0")
	lan.IP("-6", "addr", "add", pmLAN6A+"/64", "dev", "e0", "nodad")
	lan.IP("route", "add", "default", "via", ctLANGW4)
	lan.IP("-6", "route", "add", "default", "via", ctLANGW6)
	if code, out := l.install(l.packAddon("pm.fwa", "port-mapping", "lab", "0.1.0", k), nil); code != 200 || out["installed"] != true {
		t.Fatalf("install: %d %v\n%s", code, out, l.b.Log())
	}
	l.restart()
	x := l.b.Begin()
	x.Set("/ip/settings", "", obj{"forward": true})
	x.Set("/ipv6/settings", "", obj{"forward": true})
	x.Add("/ip/address", obj{"address": ctWANGW4 + "/24", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": ctLANGW4 + "/25", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": ctLANGW6 + "/64", "interface": "lan0", "no-dad": true})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}, "role": "wan"})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "default-action": "accept"})
	x.Add("/firewall/policy", obj{"from": "WAN", "to": "LAN", "default-action": "drop"})
	x.Add("/firewall/policy", obj{"from": "WAN", "to": "self", "default-action": "drop"})
	x.Add("/firewall/port-map", obj{"name": "pm"})
	x.Add("/firewall/nat", obj{"name": "pm-dnat", "action": "dest-nat", "family": "ipv4", "port-map": "pm", "in-interface": "wan0"})
	x.Add("/firewall/rule", obj{"name": "pm-allow", "from": "WAN", "to": "LAN", "port-map": "pm"})
	x.Add("/system/addon", obj{"name": "port-mapping", "disabled": false, "listen-zones": []string{"LAN"}, "outbound-zones": []string{"LAN"}})
	x.Commit()
	eventually(t, 60*time.Second, "the addon runs", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "port-mapping")["state"]) == "running" })
	x = l.b.Begin()
	inst := x.Add("/addon/port-mapping/instance", obj{"name": "i1", "port-map": "pm", "wan": "wan0", "interfaces": []string{"lan0"}, "ipv6-pinholes": true})
	x.Add("/addon/port-mapping/rule", obj{"instance": inst, "action": "allow"})
	x.Commit()
	p := &r8pm{l: l, wan: wan, lan: lan, inst: inst}
	p.rules = func() string { r, _ := l.b.NS.Try("nft", "list", "ruleset"); return r }
	p.natpmp = func(port int) string {
		o, _ := lan.Try("python3", "-c", natpmpScript, upnpLAN, ctLANGW4, fmt.Sprint(port))
		return strings.TrimSpace(o)
	}
	p.natpmpDel = func(port int) string {
		o, _ := lan.Try("python3", "-c", natpmpDeleteScript, upnpLAN, ctLANGW4, fmt.Sprint(port))
		return strings.TrimSpace(o)
	}
	eventually(t, 60*time.Second, "the addon answers NAT-PMP", func() bool {
		o, _ := lan.Try("python3", "-c", natpmpScript, upnpLAN, ctLANGW4, "49999")
		return strings.HasPrefix(strings.TrimSpace(o), "0 ")
	})
	return p
}

// TestR8AddonPortMapEndsAMappingTheBoxComesTo is the check of A-3970, A-4041: a LAN host maps UDP 51820 by NAT-PMP
// and the WAN reaches it through the box; a WireGuard tunnel on auto is then added by the operator and is given
// 51820. The commit is not refused, it says the entry is ended (N-PORTMAP-1), the port map's set loses the
// entry, the addon's status says so, the WAN host no longer reaches the device, and a WAN peer's handshake
// with the tunnel completes. The IPv6 pinhole of the other device on another port is the control that nothing
// else is taken. IPv4 for the mapping and the handshake; the pinhole is IPv6.
func TestR8AddonPortMapEndsAMappingTheBoxComesTo(t *testing.T) {
	p := newR8PM(t)
	l, wan, lan := p.l, p.wan, p.lan
	serveMany(t, lan, "lan-device", []string{upnpLAN}, nil, []int{51820})
	serveMany(t, lan, "lan-device6", []string{pmLAN6A}, []int{9443}, nil)
	reach := func() string {
		o, _ := wan.Try("sh", "-c", "echo hi | nc -u -w2 "+ctWANGW4+" 51820")
		return strings.TrimSpace(o)
	}
	if got := p.natpmp(51820); got != "0 51820" {
		t.Fatalf("the mapping of UDP 51820: %q\n%s", got, l.b.Log())
	}
	if c := pcpMap(lan, pmLAN6A, 9443, 600); c != 0 {
		t.Fatalf("the IPv6 pinhole: result %d", c)
	}
	eventually(t, 20*time.Second, "the WAN host reaches the device through the mapping", func() bool { return reach() == "lan-device" })
	if n := strings.Count(p.rules(), upnpLAN+" . 51820"); n == 0 {
		t.Fatalf("no entry for the mapping:\n%s", p.rules())
	}
	far := newFar(t, wan, 51900, "10.77.0.2/24")

	// The operator's tunnel, on auto, with a rule that lets the peer's handshake in.
	x := l.b.Begin()
	wg := x.Add("/interface/wireguard", obj{"name": "wg1"})
	x.Add("/ip/address", obj{"address": "10.77.0.1/24", "interface": "wg1"})
	x.Add("/interface/wireguard/peer", obj{"interface": wg, "public-key": far.pub, "allowed-address": []string{"10.77.0.2/32"}})
	x.Add("/firewall/rule", obj{"name": "wg-in", "from": "WAN", "to": "self", "protocol": []string{"udp"}, "dst-port": []string{"51820"}})
	r := x.commitAcked()
	if r.Status != "applied" {
		t.Fatalf("the operator's commit was not applied: %s\n%s", r.Status, r.raw)
	}
	if !r.hasProblem("N-PORTMAP-1", "notice") {
		t.Errorf("the commit does not say it ended the device's entry:\n%s", r.raw)
	}
	var port int
	eventually(t, 30*time.Second, "the tunnel has its port", func() bool {
		fmt.Sscan(fmt.Sprint(l.b.Status("/interface/wireguard", "wg1")["listen-port"]), &port)
		return port > 0
	})
	if port != 51820 {
		t.Fatalf("the tunnel was given %d, not the mapped 51820: the check proves nothing", port)
	}
	eventually(t, 30*time.Second, "the entry is gone from the port map's set", func() bool { return strings.Count(p.rules(), upnpLAN+" . 51820") == 0 })
	eventually(t, 30*time.Second, "the addon's status says it ended the mapping", func() bool {
		return strings.Contains(fmt.Sprint(l.b.Status("/addon/port-mapping/instance", p.inst)["message"]), "udp 51820")
	})
	if got := reach(); got == "lan-device" {
		t.Errorf("the WAN host still reaches the device on the box's own port")
	}
	pub := fmt.Sprint(l.b.Status("/interface/wireguard", "wg1")["public-key"])
	far.hub(pub, ctWANGW4+":51820", "10.77.0.1/32", 1)
	eventually(t, 30*time.Second, "a WAN peer's handshake reaches the box", func() bool {
		st, ok := dumpPeers(t, wan, "wg0")[pub]
		return ok && st.Handshake != "0"
	})
	// Controls: the pinhole stays, and the device is not told its mapping again.
	if rules := p.rules(); !strings.Contains(rules, pmLAN6A) {
		t.Errorf("the IPv6 pinhole went with it:\n%s", rules)
	}
	if got := p.natpmp(51820); got == "0 51820" {
		t.Errorf("a refresh of UDP 51820 was given the tunnel's port again: %q", got)
	}
	// The same for a port nothing holds: a device may map it, as before.
	if got := p.natpmp(51821); got != "0 51821" {
		t.Errorf("control: a port nothing holds: %q", got)
	}
}

// TestR8AddonPortMapPCPMappingIsNotChangedByNATPMP is the check of A-4043: a PCP mapping of UDP 52000, then a
// NAT-PMP delete of the same port from the same address, and a NAT-PMP delete-all: the entry stays. The
// controls are a NAT-PMP mapping deleted by NAT-PMP (it goes) and the entry of the PCP mapping still being
// there at the end. IPv4 only: NAT-PMP has no IPv6; the table's rule is read for both families in the unit tests.
func TestR8AddonPortMapPCPMappingIsNotChangedByNATPMP(t *testing.T) {
	p := newR8PM(t)
	pcp := func(port int) string {
		o, _ := p.lan.Try("python3", "-c", pcp4Script, upnpLAN, ctLANGW4, fmt.Sprint(port))
		return strings.TrimSpace(o)
	}
	held := func(port int) bool { return strings.Count(p.rules(), fmt.Sprintf("%s . %d", upnpLAN, port)) > 0 }
	if got := pcp(52000); got != "0" {
		t.Fatalf("the PCP mapping: %q\n%s", got, p.l.b.Log())
	}
	eventually(t, 20*time.Second, "the PCP mapping's entry is in the port map", func() bool { return held(52000) })
	if got := p.natpmp(52001); got != "0 52001" {
		t.Fatalf("the NAT-PMP mapping: %q", got)
	}
	eventually(t, 20*time.Second, "the NAT-PMP mapping's entry is in the port map", func() bool { return held(52001) })

	p.natpmpDel(52000)
	if p.natpmpDel(52001) != "0" {
		t.Errorf("control: the NAT-PMP delete of its own mapping was not answered")
	}
	eventually(t, 30*time.Second, "control: a NAT-PMP mapping is deleted by NAT-PMP", func() bool { return !held(52001) })
	time.Sleep(3 * time.Second)
	if !held(52000) {
		t.Errorf("a NAT-PMP delete took a PCP mapping:\n%s", p.rules())
	}
	p.natpmpDel(0) // delete-all of the device
	time.Sleep(3 * time.Second)
	if !held(52000) {
		t.Errorf("NAT-PMP's delete-all took a PCP mapping:\n%s", p.rules())
	}
}

// TestR8AddonSetAsideKeepsItsData is the check of A-3971, A-4042: an installed addon whose record's manifest
// cannot be read is set aside; installing the same package again keeps its data without replace-data (the
// record still names the publisher and key), and so does uninstalling it (once its row is gone) and installing
// again. The control is a record that names no publisher, which still needs replace-data.
func TestR8AddonSetAsideKeepsItsData(t *testing.T) {
	l := newADLab(t)
	k := newADKey(t)
	l.trust("lab:" + k.Public().String())
	if code, out := l.install(l.pack("a100.fwa", "lab", "1.0.0", k), nil); code != 200 || out["installed"] != true {
		t.Fatalf("install: %d %v\n%s", code, out, l.b.Log())
	}
	l.restart()
	x := l.b.Begin()
	x.Add("/system/addon", obj{"name": "boundicmp", "disabled": false})
	x.Commit()
	eventually(t, 60*time.Second, "the addon runs", func() bool { return fmt.Sprint(l.status()["state"]) == "running" })
	uid := num(l.status()["uid"])
	markerPath := func() string { return filepath.Join(l.dataDir(), "kept.txt") }
	if err := os.WriteFile(markerPath(), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chown(markerPath(), uid, uid)
	kept := func(when string, want bool) {
		t.Helper()
		b, err := os.ReadFile(markerPath())
		if (err == nil && string(b) == "data") != want {
			t.Errorf("%s: the addon's data: %q %v, kept want %v", when, b, err, want)
		}
	}
	rec := filepath.Join(l.b.dir, "root", "addon", "boundicmp.json")
	damage := func(mutate func(map[string]any)) {
		t.Helper()
		l.b.Stop()
		b, err := os.ReadFile(rec)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		json.Unmarshal(b, &m)
		m["manifest"] = map[string]any{"name": 42}
		mutate(m)
		b, _ = json.Marshal(m)
		if err := os.WriteFile(rec, b, 0o600); err != nil {
			t.Fatal(err)
		}
		l.b.Start()
		eventually(t, 60*time.Second, "the alarm names the addon", func() bool { return slices.Contains(l.b.alarms(), "addon-unreadable:boundicmp") })
	}

	// The control first: a record that names no publisher.
	damage(func(m map[string]any) { delete(m, "publisher") })
	code, out := l.install(l.pack("a100.fwa", "lab", "1.0.0", k), nil)
	if code == 200 {
		t.Errorf("control: an install over a record that names no publisher took the data: %v", out)
	}
	kept("after the refused install", true)

	// With replace-data the control's install goes in, and destroys the data, as it always did.
	if code, out := l.install(l.pack("a100.fwa", "lab", "1.0.0", k), obj{"replace-data": true}); code != 200 {
		t.Fatalf("control: reinstalling over the damaged record with replace-data: %d %v", code, out)
	}
	kept("after replace-data", false)
	l.restart()
	eventually(t, 60*time.Second, "the addon runs again", func() bool { return fmt.Sprint(l.status()["state"]) == "running" })
	if err := os.WriteFile(markerPath(), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chown(markerPath(), uid, uid)
	// A record that still names publisher and key: the same package keeps the data.
	damage(func(m map[string]any) {})
	code, out = l.install(l.pack("a100.fwa", "lab", "1.0.0", k), nil)
	if code != 200 || out["installed"] != true {
		t.Fatalf("an install over the set-aside addon with its publisher and key named: %d %v\n%s", code, out, l.b.Log())
	}
	kept("after the install over the set-aside addon", true)
	// The repair changed the addon's objects, so the core ends to load them again.
	l.restart()
	eventually(t, 60*time.Second, "the alarm goes after the repair", func() bool { return !slices.Contains(l.b.alarms(), "addon-unreadable:boundicmp") })

	// Uninstall of a set-aside addon: refused while its row is there, works once it is gone, and the data stays.
	damage(func(m map[string]any) {})
	if code, out := l.b.runAction("/rest/system/addon/action/uninstall", obj{"name": "boundicmp"}); code == 200 {
		t.Errorf("uninstall with the addon's row still there: %v", out)
	}
	x = l.b.Begin()
	x.Del("/system/addon", "boundicmp")
	x.Commit()
	if code, out := l.b.runAction("/rest/system/addon/action/uninstall", obj{"name": "boundicmp"}); code != 200 {
		t.Fatalf("uninstall of a set-aside addon: %d %v\n%s", code, out, l.b.Log())
	}
	eventually(t, 60*time.Second, "the alarm goes", func() bool { return !slices.Contains(l.b.alarms(), "addon-unreadable:boundicmp") })
	kept("after the uninstall", true)
	if code, out := l.install(l.pack("a100.fwa", "lab", "1.0.0", k), nil); code != 200 || out["installed"] != true {
		t.Fatalf("an install after the uninstall of a set-aside addon: %d %v", code, out)
	}
	kept("after the install that follows", true)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestR8AddonRevertPutsTheSignerBack is the check of A-4046: an upgrade signed by another trusted key is a change
// of signer and needs approval; the revert of it shows the change and asks for the same, and puts the first
// key back as the addon's signer. The control is the version and the signer before the upgrade.
func TestR8AddonRevertPutsTheSignerBack(t *testing.T) {
	l := newADLab(t)
	k1, k2 := newADKey(t), newADKey(t)
	l.trust("lab:"+k1.Public().String(), "lab:"+k2.Public().String())
	if code, out := l.install(l.pack("a100.fwa", "lab", "1.0.0", k1), nil); code != 200 || out["installed"] != true {
		t.Fatalf("install: %d %v\n%s", code, out, l.b.Log())
	}
	l.restart()
	x := l.b.Begin()
	x.Add("/system/addon", obj{"name": "boundicmp", "disabled": false})
	x.Commit()
	eventually(t, 60*time.Second, "the addon runs", func() bool { return fmt.Sprint(l.status()["state"]) == "running" })
	first := fmt.Sprint(l.status()["signer"])
	if first == "" {
		t.Fatal("the addon's status names no signer")
	}
	file := l.pack("a110.fwa", "lab", "1.1.0", k2)
	code, out := l.b.runAction("/rest/system/addon/action/upgrade", obj{"file": file})
	if code != 200 || out["installed"] == true {
		t.Fatalf("an upgrade signed by another key went in without approval: %d %v", code, out)
	}
	code, out = l.b.runAction("/rest/system/addon/action/upgrade", obj{"file": file, "approve": out["approval-hash"]})
	if code != 200 {
		t.Fatalf("the approved upgrade: %d %v\n%s", code, out, l.b.Log())
	}
	eventually(t, 60*time.Second, "the new version runs", func() bool {
		st := l.status()
		return fmt.Sprint(st["version"]) == "1.1.0" && fmt.Sprint(st["state"]) == "running"
	})
	if second := fmt.Sprint(l.status()["signer"]); second == first {
		t.Fatalf("the upgrade did not change the signer: %s", second)
	}
	code, out = l.b.runAction("/rest/system/addon/boundicmp/action/revert", obj{})
	if code != 200 || out["reverted"] != false || out["signer-change"] == "" {
		t.Fatalf("a revert to another signer asked for no approval: %d %v", code, out)
	}
	if fmt.Sprint(l.status()["version"]) != "1.1.0" {
		t.Fatalf("it reverted without approval: %v", l.status()["version"])
	}
	if code, out := l.b.runAction("/rest/system/addon/boundicmp/action/revert", obj{"approve": "wrong"}); code == 200 {
		t.Fatalf("a wrong approval reverted: %v", out)
	}
	code, out = l.b.runAction("/rest/system/addon/boundicmp/action/revert", obj{"approve": out["approval-hash"]})
	if code != 200 {
		// out is the refusal of the wrong approval here: ask again for the hash.
		_, pv := l.b.runAction("/rest/system/addon/boundicmp/action/revert", obj{})
		code, out = l.b.runAction("/rest/system/addon/boundicmp/action/revert", obj{"approve": pv["approval-hash"]})
	}
	if code != 200 || out["reverted"] != "boundicmp" {
		t.Fatalf("the approved revert: %d %v\n%s", code, out, l.b.Log())
	}
	eventually(t, 60*time.Second, "the first version runs again", func() bool {
		st := l.status()
		return fmt.Sprint(st["version"]) == "1.0.0" && fmt.Sprint(st["state"]) == "running"
	})
	if got := fmt.Sprint(l.status()["signer"]); got != first {
		t.Errorf("after the revert the signer is %s, want %s", got, first)
	}
}

// TestR8AddonVPNManagerHearsTheRole is the plumbing of A-3972, A-4047 on one box with no pair:
// vpn-manager opens the event connection the core now lets it, hears the role "disabled" (a box with no HA is
// its own active box) and so goes to work, where a role not heard, or a standby, would leave its tunnel row
// saying standby and asking the provider nothing. The fake provider's server keys are not WireGuard keys, so
// the peer is refused by the box and the row says not-connected, with a message: what is read is that the row
// is not standby and that the status carries the message. The standby itself needs the pair (the HA-capable net VM) and
// is held by the unit tests and the API-level test.
func TestR8AddonVPNManagerHearsTheRole(t *testing.T) {
	l := newADLab(t)
	k := newADKey(t)
	l.trust("lab:" + k.Public().String())
	if code, out := l.install(l.packAddon("vpn.fwa", "vpn-manager", "lab", "0.1.0", k), nil); code != 200 || out["installed"] != true {
		t.Fatalf("install: %d %v\n%s", code, out, l.b.Log())
	}
	l.restart()
	x := l.b.Begin()
	x.Add("/system/addon", obj{"name": "vpn-manager", "disabled": false})
	x.Commit()
	eventually(t, 60*time.Second, "the addon runs", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "vpn-manager")["state"]) == "running" })
	x = l.b.Begin()
	wg := x.Add("/interface/wireguard", obj{"name": "vpn0"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("the tunnel: %s\n%s", r.Status, r.raw)
	}
	x = l.b.Begin()
	tun := x.Add("/addon/vpn-manager/tunnel", obj{"name": "t0", "interface": wg, "region": "north"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("the tunnel row: %s\n%s", r.Status, r.raw)
	}
	eventually(t, 90*time.Second, "the tunnel row is reported, and not as a standby", func() bool {
		st := l.b.Status("/addon/vpn-manager/tunnel", tun)
		return st["state"] != nil && fmt.Sprint(st["state"]) != "standby" && fmt.Sprint(st["message"]) != ""
	})
	t.Logf("the row: %v", l.b.Status("/addon/vpn-manager/tunnel", tun))
}
