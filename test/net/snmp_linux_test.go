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

// T-SNMP-1, on IPv4 and IPv6: what snmpd answers is read with net-snmp's own snmpget and snmpwalk
// from client namespaces, and what it sends with snmptrapd, never through the product.

const (
	snmpAuth = "alicepass1"
	snmpPriv = "alicepriv1"
)

func v3Args(user, auth, priv string) []string {
	return []string{"-v3", "-l", "authPriv", "-u", user, "-a", "SHA-256", "-A", auth, "-x", "AES", "-X", priv, "-r", "0", "-t", "2"}
}

// snmpAddr is how net-snmp's tools name an agent: udp6 wants brackets.
func snmpAddr(addr string, port int) string {
	if strings.Contains(addr, ":") {
		return fmt.Sprintf("udp6:[%s]:%d", addr, port)
	}
	return fmt.Sprintf("udp:%s:%d", addr, port)
}

func snmpget(n *NS, args []string, agent string, oids ...string) (string, error) {
	return n.Try("snmpget", append(append(append([]string{}, args...), agent), oids...)...)
}

func snmpwalk(n *NS, args []string, agent, oid string) (string, error) {
	return n.Try("snmpwalk", append(append([]string{}, args...), agent, oid)...)
}

type snmpLab struct {
	b            *Box
	mon, other   *fwHost
	user, target string
}

// newSNMPLab is a box with its firewall on, an allowed monitor and another host in one zone that
// names snmp in its management, and one v3 user allowed from the monitor alone.
func newSNMPLab(t *testing.T, args ...string) *snmpLab {
	t.Helper()
	b := newFWBox(t, "fw")
	b.Args = append(b.Args, "--reconcile-interval", "2s")
	b.Args = append(b.Args, args...)
	b.Start()
	l := &snmpLab{b: b}
	x := b.Begin()
	l.mon = addHost(t, b, "mon", 80)
	l.other = addHost(t, b, "other", 81)
	l.mon.addrRows(x)
	l.other.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "MGMT", "interfaces": []string{"mon", "other"}, "management": []string{"snmp"}})
	x.Set("/system/identity", "", obj{"name": "fw-snmp"})
	x.Set("/system/snmp", "", obj{"disabled": false, "listen-address": []string{l.mon.gw4, l.mon.gw6, l.other.gw4, l.other.gw6},
		"contact": "noc@example.net", "location": "Rack 1"})
	l.user = x.Add("/system/snmp/user", obj{"name": "alice", "authentication-password": snmpAuth, "encryption-password": snmpPriv,
		"allowed-from": []string{l.mon.addr4, l.mon.addr6}})
	x.Commit()
	return l
}

// TestSNMPv3FromItsSource: v3 priv from the allowed source reads the standard MIBs and the system
// strings set, over udp and udp6, and another host in the same zone gets nothing, with the monitor
// as the control. A wrong key is refused and counted. hrSWRunParameters isn't readable, with sysDescr
// as the control, and a user whose view names it can. The engine id status gives is the agent's.
func TestSNMPv3FromItsSource(t *testing.T) {
	l := newSNMPLab(t)
	args := v3Args("alice", snmpAuth, snmpPriv)
	for _, f := range fams {
		agent := snmpAddr(l.mon.gw(f), 161)
		out, err := snmpget(l.mon.ns, args, agent, "SNMPv2-MIB::sysDescr.0", "SNMPv2-MIB::sysName.0", "SNMPv2-MIB::sysContact.0",
			"SNMPv2-MIB::sysLocation.0", "SNMPv2-MIB::sysServices.0")
		if err != nil {
			t.Fatalf("%s: the monitor couldn't read the agent: %v\n%s", f.name, err, out)
		}
		for _, want := range []string{"STRING: Linux", "sysName.0 = STRING: fw-snmp", "noc@example.net", "Rack 1", "sysServices.0 = INTEGER: 78"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: %q not in\n%s", f.name, want, out)
			}
		}
		// 64-bit counters, of the monitor's own cable.
		walk, err := snmpwalk(l.mon.ns, args, agent, "IF-MIB::ifName")
		if err != nil || !strings.Contains(walk, "STRING: mon") {
			t.Errorf("%s: ifName: %v\n%s", f.name, err, walk)
		}
		if m := regexp.MustCompile(`ifName\.(\d+) = STRING: mon`).FindStringSubmatch(walk); m != nil {
			hc, err := snmpget(l.mon.ns, args, agent, "IF-MIB::ifHCInOctets."+m[1])
			if err != nil || !strings.Contains(hc, "Counter64:") {
				t.Errorf("%s: ifHCInOctets: %v\n%s", f.name, err, hc)
			}
		}
		// Another host in the same zone, which no user allows: nothing.
		out, err = snmpget(l.other.ns, args, snmpAddr(l.other.gw(f), 161), "SNMPv2-MIB::sysDescr.0")
		if err == nil || !strings.Contains(out, "Timeout") {
			t.Errorf("%s: a source no user allows got an answer: %v\n%s", f.name, err, out)
		}
		// The box's own address on that cable answers the monitor, so the drop is the source, not the address.
		if out, err := snmpget(l.mon.ns, args, snmpAddr(l.other.gw(f), 161), "SNMPv2-MIB::sysDescr.0"); err != nil {
			t.Errorf("%s: the monitor couldn't read the other cable's address, so the denial says nothing: %s", f.name, out)
		}
		// process arguments stay out, with sysDescr just read as the control.
		hr, _ := snmpwalk(l.mon.ns, args, agent, "HOST-RESOURCES-MIB::hrSWRunParameters")
		if !strings.Contains(hr, "No Such Object") && !strings.Contains(hr, "No more variables") || strings.Contains(hr, "STRING:") {
			t.Errorf("%s: hrSWRunParameters was readable:\n%s", f.name, hr)
		}
		// A wrong key is refused.
		out, err = snmpget(l.mon.ns, v3Args("alice", "wrongpass1", snmpPriv), agent, "SNMPv2-MIB::sysDescr.0")
		if err == nil || !strings.Contains(out, "Authentication failure") {
			t.Errorf("%s: a wrong key: %v\n%s", f.name, err, out)
		}
	}
	st := l.b.Status("/system/snmp", "")
	if st["state"] != "running" || !strings.Contains(fmt.Sprint(st["auth-failures"]), "alice") || !strings.HasPrefix(fmt.Sprint(st["auth-failures"]), "2,") {
		t.Errorf("status: %v", st)
	}
	listening := fmt.Sprint(st["listening-on"])
	for _, a := range []string{l.mon.gw4 + ":161", "[" + l.mon.gw6 + "]:161"} {
		if !strings.Contains(listening, a) {
			t.Errorf("listening-on %s, without %s", listening, a)
		}
	}
	// The engine id status says is the one the agent reports.
	out, _ := snmpget(l.mon.ns, append(args, "-Ox"), snmpAddr(l.mon.gw4, 161), "SNMP-FRAMEWORK-MIB::snmpEngineID.0")
	hexs := strings.ToLower(strings.Join(strings.Fields(strings.SplitN(out, "Hex-STRING:", 2)[len(strings.SplitN(out, "Hex-STRING:", 2))-1]), ""))
	if id := fmt.Sprint(st["engine-id"]); id == "" || hexs != id {
		t.Errorf("status engine-id %q, the agent says %q (%s)", id, hexs, out)
	}
	// A user whose view names hrSWRun reads it: the control for the exclusion above.
	x := l.b.Begin()
	x.Add("/system/snmp/user", obj{"name": "ops", "authentication-password": "opspass12", "encryption-password": "opspriv12",
		"allowed-from": []string{l.mon.addr4, l.mon.addr6}, "view": []string{".1.3.6.1.2.1.1", ".1.3.6.1.2.1.25.4"}})
	x.Commit()
	eventually(t, 10*time.Second, "the ops user to read hrSWRunName", func() bool {
		hr, _ := snmpwalk(l.mon.ns, v3Args("ops", "opspass12", "opspriv12"), snmpAddr(l.mon.gw6, 161), "HOST-RESOURCES-MIB::hrSWRunName")
		return strings.Contains(hr, "STRING:")
	})
	if out, _ := snmpwalk(l.mon.ns, v3Args("ops", "opspass12", "opspriv12"), snmpAddr(l.mon.gw6, 161), "IF-MIB::ifName"); strings.Contains(out, "STRING:") {
		t.Errorf("a view of system and hrSWRun read ifName:\n%s", out)
	}
}

// TestSNMPv2cCommunity: a v2c community answers from its source and not with a wrong community, and
// its source limit is snmpd's own as well as the firewall's.
func TestSNMPv2cCommunity(t *testing.T) {
	l := newSNMPLab(t)
	x := l.b.Begin()
	x.Add("/system/snmp/user", obj{"name": "pollers", "version": "v2c", "community": "c0mmun1ty",
		"allowed-from": []string{l.mon.addr4, l.mon.addr6}})
	x.Commit()
	for _, f := range fams {
		agent := snmpAddr(l.mon.gw(f), 161)
		if out, err := snmpget(l.mon.ns, []string{"-v2c", "-c", "c0mmun1ty", "-r", "0", "-t", "2"}, agent, "SNMPv2-MIB::sysName.0"); err != nil || !strings.Contains(out, "fw-snmp") {
			t.Errorf("%s: the community: %v\n%s", f.name, err, out)
		}
		if out, err := snmpget(l.mon.ns, []string{"-v2c", "-c", "wrongcomm", "-r", "0", "-t", "2"}, agent, "SNMPv2-MIB::sysName.0"); err == nil {
			t.Errorf("%s: a wrong community was answered:\n%s", f.name, out)
		}
	}
	// snmpd's own limit: the community is written with its sources. Read from the file snmpd reads.
	conf, err := os.ReadFile(filepath.Join(l.b.dir, "root", "snmp", "snmpd.conf"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`rocommunity "c0mmun1ty" ` + l.mon.addr4 + "/32", `rocommunity6 "c0mmun1ty" ` + l.mon.addr6 + "/128"} {
		if !strings.Contains(string(conf), want) {
			t.Errorf("snmpd.conf has no %q", want)
		}
	}
	// And it is in snmpd.conf on those two lines only, quoted: nowhere else in the file.
	if n := strings.Count(string(conf), "c0mmun1ty"); n != 2 {
		t.Errorf("snmpd.conf holds the community %d times, want 2 (the two quoted rocommunity lines)", n)
	}
	if st, err := os.Stat(filepath.Join(l.b.dir, "root", "snmp", "snmpd.conf")); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("snmpd.conf, which holds the secrets: %v %v", st.Mode(), err)
	}
	if strings.Contains(l.b.Log(), "c0mmun1ty") || l.b.onDisk("c0mmun1ty") && !onlyInSNMPConf(t, l.b, "c0mmun1ty") {
		t.Error("the community is somewhere other than snmpd.conf")
	}
}

// TestSNMPUserSettings: each protocol pair and security level, read by a client that has to use
// them, against the same user asked with another protocol as the control; disabled; and a set
// engine-id, as the agent reports it.
func TestSNMPUserSettings(t *testing.T) {
	l := newSNMPLab(t)
	x := l.b.Begin()
	from := []string{l.mon.addr4, l.mon.addr6}
	x.Add("/system/snmp/user", obj{"name": "strong", "authentication-protocol": "SHA-512", "encryption-protocol": "AES-256",
		"authentication-password": "strongauth1", "encryption-password": "strongpriv1", "allowed-from": from})
	x.Add("/system/snmp/user", obj{"name": "signed", "security": "auth", "authentication-protocol": "SHA-384",
		"authentication-password": "signedauth1", "allowed-from": from})
	x.Add("/system/snmp/user", obj{"name": "gone", "authentication-password": "goneauth12", "encryption-password": "gonepriv12",
		"allowed-from": from, "disabled": true})
	x.Set("/system/snmp", "", obj{"engine-id": "80001f8805aabbccddeeff00112233"})
	x.Commit()
	for _, f := range fams {
		agent := snmpAddr(l.mon.gw(f), 161)
		strong := []string{"-v3", "-l", "authPriv", "-u", "strong", "-a", "SHA-512", "-A", "strongauth1", "-x", "AES-256", "-X", "strongpriv1", "-r", "0", "-t", "2"}
		if out, err := snmpget(l.mon.ns, strong, agent, "SNMPv2-MIB::sysName.0"); err != nil {
			t.Errorf("%s: SHA-512 with AES-256: %v\n%s", f.name, err, out)
		}
		weaker := []string{"-v3", "-l", "authPriv", "-u", "strong", "-a", "SHA-256", "-A", "strongauth1", "-x", "AES", "-X", "strongpriv1", "-r", "0", "-t", "2"}
		if out, err := snmpget(l.mon.ns, weaker, agent, "SNMPv2-MIB::sysName.0"); err == nil {
			t.Errorf("%s: the strong user answered SHA-256 with AES:\n%s", f.name, out)
		}
		signed := []string{"-v3", "-l", "authNoPriv", "-u", "signed", "-a", "SHA-384", "-A", "signedauth1", "-r", "0", "-t", "2"}
		if out, err := snmpget(l.mon.ns, signed, agent, "SNMPv2-MIB::sysName.0"); err != nil {
			t.Errorf("%s: security=auth: %v\n%s", f.name, err, out)
		}
		// security=priv refuses a request that's only signed: alice, the control, needs priv.
		if out, err := snmpget(l.mon.ns, []string{"-v3", "-l", "authNoPriv", "-u", "alice", "-a", "SHA-256", "-A", snmpAuth, "-r", "0", "-t", "2"}, agent, "SNMPv2-MIB::sysName.0"); err == nil && !strings.Contains(out, "authorizationError") && strings.Contains(out, "fw-snmp") {
			t.Errorf("%s: a signed request read a priv user's agent:\n%s", f.name, out)
		}
		if out, err := snmpget(l.mon.ns, v3Args("gone", "goneauth12", "gonepriv12"), agent, "SNMPv2-MIB::sysName.0"); err == nil {
			t.Errorf("%s: a disabled user read the agent:\n%s", f.name, out)
		}
	}
	out, _ := snmpget(l.mon.ns, append(v3Args("alice", snmpAuth, snmpPriv), "-Ox"), snmpAddr(l.mon.gw4, 161), "SNMP-FRAMEWORK-MIB::snmpEngineID.0")
	if got := strings.ToLower(strings.Join(strings.Fields(strings.SplitN(out, "Hex-STRING:", 2)[len(strings.SplitN(out, "Hex-STRING:", 2))-1]), "")); got != "80001f8805aabbccddeeff00112233" {
		t.Errorf("engine-id set, and the agent reports %q (%s)", got, out)
	}
}

// onlyInSNMPConf reports whether text is in the box's files only in snmpd.conf.
func onlyInSNMPConf(t *testing.T, b *Box, text string) bool {
	t.Helper()
	ok := true
	filepath.Walk(b.dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		data, _ := os.ReadFile(p)
		if strings.Contains(string(data), text) && filepath.Base(p) != "snmpd.conf" {
			t.Logf("%s holds it", p)
			ok = false
		}
		return nil
	})
	return ok
}

// TestSNMPKeepsOneRowForAReturningInterface: a ppp0 that goes and comes back with a new index is one
// row in ifTable, by interface_replace_old. The control: snmpd started by hand on the same box
// without it shows two.
func TestSNMPKeepsOneRowForAReturningInterface(t *testing.T) {
	l := newSNMPLab(t)
	args := v3Args("alice", snmpAuth, snmpPriv)
	agent := snmpAddr(l.mon.gw4, 161)
	// A plain snmpd beside it, as the control.
	dir := t.TempDir()
	conf := filepath.Join(dir, "snmpd.conf")
	os.WriteFile(conf, []byte(fmt.Sprintf("[snmp] persistentDir %s\nagentaddress udp:%s:1161\nrocommunity plainplain %s\n", dir, l.mon.gw4, l.mon.addr4)), 0o600)
	l.b.NS.Run("snmpd", "-C", "-c", conf, "-p", filepath.Join(dir, "pid"), "-Lf", filepath.Join(dir, "log"))
	// The firewall lets the monitor reach it, as it does Flintwall's agent.
	x := l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "MGMT", "to": "self", "protocol": []string{"udp"}, "dst-port": []string{"1161"}})
	x.Commit()
	plain := []string{"-v2c", "-c", "plainplain", "-r", "0", "-t", "2"}
	plainAgent := snmpAddr(l.mon.gw4, 1161)
	count := func(a []string, ag string) int {
		out, _ := snmpwalk(l.mon.ns, a, ag, "IF-MIB::ifDescr")
		return strings.Count(out, "STRING: ppp0\n")
	}
	l.b.NS.IP("link", "add", "ppp0", "type", "dummy")
	l.b.NS.IP("link", "set", "ppp0", "up")
	eventually(t, 15*time.Second, "ppp0 in both agents' ifTable", func() bool { return count(args, agent) == 1 && count(plain, plainAgent) == 1 })
	for i := 0; i < 2; i++ {
		l.b.NS.IP("link", "del", "ppp0")
		count(args, agent)
		count(plain, plainAgent)
		l.b.NS.IP("link", "add", "ppp0", "type", "dummy")
		l.b.NS.IP("link", "set", "ppp0", "up")
	}
	eventually(t, 15*time.Second, "the plain agent to show ppp0 more than once, as the control", func() bool { return count(plain, plainAgent) > 1 })
	if n := count(args, agent); n != 1 {
		out, _ := snmpwalk(l.mon.ns, args, agent, "IF-MIB::ifDescr")
		t.Errorf("Flintwall's agent has %d ppp0 rows after it came back twice:\n%s", n, out)
	}
}

// snmptrapd runs a receiver in a namespace, with alice's keys under the agent's engine id, and the
// community, and returns what it has printed so far. -n, as it otherwise looks up each sender's name
// before it acknowledges an inform, which with no resolver in the namespace takes 5 s, longer than
// snmpd waits.
func snmptrapd(t *testing.T, n *NS, engineID string, listen ...string) func() string {
	t.Helper()
	dir := t.TempDir()
	conf := fmt.Sprintf("[snmp] persistentDir %s\ncreateUser -e 0x%s alice SHA-256 %s AES %s\nauthUser log alice\nauthCommunity log c0mmun1ty\n", dir, engineID, snmpAuth, snmpPriv)
	os.WriteFile(filepath.Join(dir, "trapd.conf"), []byte(conf), 0o600)
	logf, _ := os.Create(filepath.Join(dir, "out"))
	cmd := exec.Command("ip", append([]string{"netns", "exec", n.Name, "snmptrapd", "-f", "-n", "-Lo", "-C", "-c", filepath.Join(dir, "trapd.conf"), "-p", filepath.Join(dir, "pid")}, listen...)...)
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	read := func() string { b, _ := os.ReadFile(filepath.Join(dir, "out")); return string(b) }
	eventually(t, 10*time.Second, "snmptrapd to start", func() bool { return strings.Contains(read(), "NET-SNMP version") })
	return read
}

// TestSNMPTraps: a link going down sends a v3 trap to a receiver on IPv6, from src-address, which the
// receiver decrypts with the user's keys; and a v2c inform on IPv4. Nothing reaches a receiver no
// target names, the control. auth-failure follows traps.
func TestSNMPTraps(t *testing.T) {
	l := newSNMPLab(t)
	rcv := addHost(t, l.b, "rcv", 82)
	x := l.b.Begin()
	rcv.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "NMS", "interfaces": []string{"rcv"}})
	x.Commit()
	l.b.NS.IP("link", "add", "watch0", "type", "dummy")
	l.b.NS.IP("link", "set", "watch0", "up")
	// watch1 stays down throughout: a restart of snmpd mustn't send a linkDown for it.
	l.b.NS.IP("link", "add", "watch1", "type", "dummy")
	id := fmt.Sprint(l.b.Status("/system/snmp", "")["engine-id"])
	traps := snmptrapd(t, rcv.ns, id, snmpAddr(rcv.addr4, 162), snmpAddr(rcv.addr6, 162))
	// No target yet: a link going down sends nothing.
	l.b.NS.IP("link", "set", "watch0", "down")
	time.Sleep(12 * time.Second)
	if strings.Contains(traps(), "linkDown") {
		t.Fatalf("a trap arrived with no target:\n%s", traps())
	}
	l.b.NS.IP("link", "set", "watch0", "up")
	x = l.b.Begin()
	x.Add("/system/snmp/trap-target", obj{"address": rcv.addr6, "user": "alice", "src-address": l.mon.gw6})
	x.Add("/system/snmp/user", obj{"name": "pollers", "version": "v2c", "community": "c0mmun1ty", "allowed-from": []string{l.mon.addr4}})
	x.Add("/system/snmp/trap-target", obj{"address": rcv.addr4, "user": "pollers", "inform": true})
	x.Commit()
	eventually(t, 15*time.Second, "a cold start on each family", func() bool {
		out := traps()
		return strings.Contains(out, "coldStart") && strings.Contains(out, "UDP/IPv6: ["+l.mon.gw6+"]") && strings.Contains(out, "UDP: ["+rcv.gw4+"]")
	})
	time.Sleep(time.Second)
	l.b.NS.IP("link", "set", "watch0", "down")
	both := func() bool {
		var v6, v4 bool
		for _, block := range strings.Split(traps(), "\n20") {
			if !strings.Contains(block, "IF-MIB::linkDown") {
				continue
			}
			v6 = v6 || strings.Contains(block, "UDP/IPv6: ["+l.mon.gw6+"]")
			v4 = v4 || strings.Contains(block, "UDP: ["+rcv.gw4+"]")
		}
		return v6 && v4
	}
	for end := time.Now().Add(25 * time.Second); !both(); time.Sleep(500 * time.Millisecond) {
		if time.Now().After(end) {
			log := "(snmpd's log goes to the log daemon)"
			conf, _ := os.ReadFile(filepath.Join(l.b.dir, "root", "snmp", "snmpd.conf"))
			t.Logf("snmpd.conf:\n%s", conf)
			ct, _ := l.b.NS.Try("conntrack", "-L", "-p", "udp", "--dport", "162")
			t.Fatalf("no linkDown on each family in 25 s:\n%s\nsnmpd's log:\n%s\nconntrack:\n%s\nnft:\n%s", traps(), log, ct, nftList(t, l.b.NS))
		}
	}
	// Only watch0 went down, and its row says so: no linkDown for interfaces that were down already.
	if n := strings.Count(traps(), "IF-MIB::linkDown"); n != 2 {
		t.Errorf("%d linkDown traps, for one interface on two targets:\n%s", n, traps())
	}
	// The inform was answered, and the trap wasn't: read from conntrack, not from anything snmpd says.
	if ct, _ := l.b.NS.Try("conntrack", "-L", "-p", "udp", "--dport", "162", "-d", rcv.addr4); !regexp.MustCompile(`sport=162 dport=\d+ packets=[1-9]`).MatchString(ct) {
		t.Errorf("the IPv4 inform had no answer:\n%s", ct)
	}
	if ct, _ := l.b.NS.Try("conntrack", "-L", "-f", "ipv6", "-p", "udp", "--dport", "162"); !strings.Contains(ct, "UNREPLIED") {
		t.Errorf("the IPv6 trap was answered, so it went as an inform:\n%s", ct)
	}
	// auth-failure: a wrong key sends one, and once traps leaves it out, doesn't.
	first := strings.Count(traps(), "authenticationFailure")
	if first > 0 {
		t.Logf("%d authenticationFailure traps before any wrong key:\n%s", first, traps())
	}
	snmpget(l.mon.ns, v3Args("alice", "wrongpass1", snmpPriv), snmpAddr(l.mon.gw4, 161), "SNMPv2-MIB::sysDescr.0")
	eventually(t, 10*time.Second, "an authenticationFailure trap for the wrong key, on each target", func() bool {
		return strings.Count(traps(), "authenticationFailure") >= first+2
	})
	x = l.b.Begin()
	x.Set("/system/snmp", "", obj{"traps": []string{"link-up-down"}})
	x.Commit()
	before := strings.Count(traps(), "authenticationFailure")
	snmpget(l.mon.ns, v3Args("alice", "wrongpass1", snmpPriv), snmpAddr(l.mon.gw4, 161), "SNMPv2-MIB::sysDescr.0")
	time.Sleep(3 * time.Second)
	if n := strings.Count(traps(), "authenticationFailure"); n != before {
		t.Errorf("auth-failure is off, and %d more authenticationFailure traps came", n-before)
	}
}

// TestSNMPComesBackAndGoesAway: snmpd killed is restarted by the periodic pass, with no commit, and
// disabled it stops, its port closes and the file holding the secrets goes.
func TestSNMPComesBackAndGoesAway(t *testing.T) {
	l := newSNMPLab(t)
	args := v3Args("alice", snmpAuth, snmpPriv)
	pidFile := filepath.Join(l.b.dir, "root", "snmp", "snmpd.pid")
	pid, _ := os.ReadFile(pidFile)
	revs := l.b.revisions()
	l.b.NS.Run("kill", "-9", strings.TrimSpace(string(pid)))
	eventually(t, 15*time.Second, "snmpd to be back", func() bool {
		_, err := snmpget(l.mon.ns, args, snmpAddr(l.mon.gw6, 161), "SNMPv2-MIB::sysName.0")
		return err == nil
	})
	if l.b.revisions() != revs {
		t.Error("bringing snmpd back took a commit")
	}
	x := l.b.Begin()
	x.Set("/system/snmp", "", obj{"disabled": true})
	x.Commit()
	if out, err := snmpget(l.mon.ns, args, snmpAddr(l.mon.gw4, 161), "SNMPv2-MIB::sysName.0"); err == nil {
		t.Errorf("answered after enabled=no:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(l.b.dir, "root", "snmp", "snmpd.conf")); err == nil {
		t.Error("snmpd.conf, with its secrets, stayed after enabled=no")
	}
	if out := l.b.NS.Run("ss", "-lnu"); strings.Contains(out, ":161 ") {
		t.Errorf("port 161 still open:\n%s", out)
	}
	if st := l.b.Status("/system/snmp", ""); st["state"] != "disabled" {
		t.Errorf("status %v", st)
	}
}
