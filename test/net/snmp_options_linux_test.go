//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// extendOID is where NET-SNMP-EXTEND-MIB puts one line of an extend program's output: its name's
// length and then its bytes, as the instance.
func extendOID(name string) string {
	s := ".1.3.6.1.4.1.8072.1.3.2.3.1.1." + strconv.Itoa(len(name))
	for _, c := range []byte(name) {
		s += "." + strconv.Itoa(int(c))
	}
	return s
}

// snmpValue reads one object from the agent with net-snmp's own snmpget, over the family given, and
// returns what is after the "= TYPE:".
func (l *snmpLab) value(t *testing.T, f family, oid string, extra ...string) string {
	t.Helper()
	args := append(v3Args("alice", snmpAuth, snmpPriv), extra...)
	out, err := snmpget(l.mon.ns, args, snmpAddr(l.mon.gw(f), 161), oid)
	if err != nil {
		return "ERR: " + strings.TrimSpace(out)
	}
	_, v, _ := strings.Cut(strings.TrimSpace(out), " = ")
	return v
}

// TestSNMPOptions is T-SNMP-2 (the service-options round): the agent's new options, each read from
// the running snmpd with snmpget, snmpbulkget and snmpwalk over both families, after the default it
// replaces is read first. The status programs are read in NET-SNMP-EXTEND-MIB against what the
// kernel and zpool say themselves, and the object temperature serves has its own test.
func TestSNMPOptions(t *testing.T) {
	l := newSNMPLab(t)
	set := func(f obj) {
		t.Helper()
		x := l.b.Begin()
		x.Set("/system/snmp", "", f)
		x.apply()
		time.Sleep(time.Second)
	}
	for _, f := range fams {
		if v := l.value(t, f, "SNMPv2-MIB::sysDescr.0"); !strings.Contains(v, "Linux") {
			t.Fatalf("%s: sysDescr starts as %q", f.name, v)
		}
		if v := l.value(t, f, "SNMPv2-MIB::sysObjectID.0", "-On"); !strings.Contains(v, ".1.3.6.1.4.1.8072.3.2.10") {
			t.Fatalf("%s: sysObjectID starts as %q", f.name, v)
		}
	}
	// sys-descr and sys-object-id.
	set(obj{"sys-descr": "Edge box 7, rack 1", "sys-object-id": ".1.3.6.1.4.1.32473.2.1"})
	for _, f := range fams {
		if v := l.value(t, f, "SNMPv2-MIB::sysDescr.0"); !strings.Contains(v, "STRING: Edge box 7, rack 1") {
			t.Errorf("%s: sysDescr is %q", f.name, v)
		}
		if v := l.value(t, f, "SNMPv2-MIB::sysObjectID.0", "-On"); !strings.Contains(v, ".1.3.6.1.4.1.32473.2.1") {
			t.Errorf("%s: sysObjectID is %q", f.name, v)
		}
	}
	set(obj{"sys-descr": nil, "sys-object-id": nil})
	if v := l.value(t, ipv4, "SNMPv2-MIB::sysDescr.0"); !strings.Contains(v, "Linux") {
		t.Errorf("sys-descr taken out: %q", v)
	}

	// GETBULK limits: more rows than either limit, a bulk request for 30 repetitions of ifDescr.
	for i := 0; i < 8; i++ {
		l.b.NS.IP("link", "add", fmt.Sprintf("sd%d", i), "type", "dummy")
	}
	bulk := func(f family) int {
		t.Helper()
		out, err := l.mon.ns.Try("snmpbulkget", append(v3Args("alice", snmpAuth, snmpPriv), "-Cn0", "-Cr30", "-Oqn", snmpAddr(l.mon.gw(f), 161), "IF-MIB::ifDescr")...)
		if err != nil {
			t.Fatalf("snmpbulkget over %s: %v\n%s", f.name, err, out)
		}
		return len(strings.Fields(strings.TrimSpace(out))) / 2
	}
	for _, f := range fams {
		if n := bulk(f); n < 10 {
			t.Fatalf("%s: with the defaults a bulk request for 30 got %d rows: not enough interfaces to tell a limit", f.name, n)
		}
	}
	set(obj{"max-getbulk-responses": 5})
	for _, f := range fams {
		if n := bulk(f); n != 5 {
			t.Errorf("%s: max-getbulk-responses=5, and a bulk request got %d rows", f.name, n)
		}
	}
	set(obj{"max-getbulk-responses": nil, "max-getbulk-repeats": 3})
	for _, f := range fams {
		if n := bulk(f); n != 3 {
			t.Errorf("%s: max-getbulk-repeats=3, and a bulk request got %d rows", f.name, n)
		}
	}
	set(obj{"max-getbulk-repeats": nil})
	if n := bulk(ipv6); n < 10 {
		t.Errorf("the limits taken out, a bulk request got %d rows", n)
	}
	for i := 0; i < 8; i++ {
		l.b.NS.IP("link", "del", fmt.Sprintf("sd%d", i))
	}

	// interface-fadeout: an interface that is gone stays in the table for the time, and then leaves it.
	listed := func(name string) bool {
		out, _ := snmpwalk(l.mon.ns, v3Args("alice", snmpAuth, snmpPriv), snmpAddr(l.mon.gw4, 161), "IF-MIB::ifName")
		return strings.Contains(out, "STRING: "+name+"\n") || strings.HasSuffix(strings.TrimSpace(out), "STRING: "+name)
	}
	// The agent reads the interface table every few seconds, so each step waits for it to catch up.
	l.b.NS.IP("link", "add", "fade0", "type", "dummy")
	eventually(t, 30*time.Second, "the new interface to be listed", func() bool { return listed("fade0") })
	l.b.NS.IP("link", "del", "fade0")
	time.Sleep(25 * time.Second)
	if !listed("fade0") {
		t.Error("with the default fadeout, an interface gone for 25 s has left the table")
	}
	set(obj{"interface-fadeout": 5})
	l.b.NS.IP("link", "add", "fade1", "type", "dummy")
	eventually(t, 30*time.Second, "the new interface to be listed", func() bool { return listed("fade1") })
	l.b.NS.IP("link", "del", "fade1")
	if !eventually2(40*time.Second, func() bool { return !listed("fade1") }) {
		t.Error("interface-fadeout=5, and an interface gone for 40 s is still in the table")
	}
	set(obj{"interface-fadeout": nil})

	// engine-id-type: the id snmpd builds itself, read from the agent; generated is the control.
	engine := func(f family) string {
		v := l.value(t, f, "SNMP-FRAMEWORK-MIB::snmpEngineID.0", "-Ox")
		_, hex, _ := strings.Cut(v, "Hex-STRING:")
		return strings.ToLower(strings.Join(strings.Fields(hex), ""))
	}
	if id := engine(ipv4); !strings.HasPrefix(id, "80001f8805") {
		t.Fatalf("the generated engine id is %q", id)
	}
	// The id is built from the interface's own address or MAC, so what it holds is known beforehand.
	mac := strings.ReplaceAll(strings.TrimSpace(l.b.NS.Run("cat", "/sys/class/net/mon/address")), ":", "")
	for _, c := range []struct{ typ, want string }{
		{"mac", "80001f8803" + mac},
	} {
		set(obj{"engine-id-type": c.typ, "engine-id-interface": "mon"})
		for _, f := range fams {
			if id := engine(f); id != c.want {
				t.Errorf("engine-id-type=%s over %s: the agent's engine id is %q, want %q", c.typ, f.name, id, c.want)
			}
		}
		if st := fmt.Sprint(l.b.Status("/system/snmp", "")["engine-id"]); st != engine(ipv4) {
			t.Errorf("engine-id-type=%s: status says %q, the agent %q", c.typ, st, engine(ipv4))
		}
	}
	set(obj{"engine-id-type": nil, "engine-id-interface": nil})
	if id := engine(ipv6); !strings.HasPrefix(id, "80001f8805") {
		t.Errorf("the type taken out, the engine id is %q", id)
	}

	// The status programs, each against what the system says itself, over both families.
	set(obj{"extend": []string{"conntrack", "version", "pool-health"}})
	maxOut, _ := exec.Command("ip", "netns", "exec", l.b.NS.Name, "cat", "/proc/sys/net/netfilter/nf_conntrack_max").Output()
	release, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	zpool, _ := exec.Command("sh", "-c", `zpool list -H -o name,health | awk '{printf "%s%s=%s", (n++ ? " " : ""), $1, $2}'`).Output()
	for _, f := range fams {
		if v := l.value(t, f, extendOID("conntrack")); !regexp.MustCompile(`^STRING: \d+ ` + strings.TrimSpace(string(maxOut)) + `$`).MatchString(strings.TrimSpace(v)) {
			t.Errorf("%s: conntrack says %q, the kernel's limit is %s", f.name, v, strings.TrimSpace(string(maxOut)))
		}
		if v := l.value(t, f, extendOID("version")); !strings.Contains(v, "kernel "+strings.TrimSpace(string(release))+",") {
			t.Errorf("%s: version says %q, the kernel is %s", f.name, v, release)
		}
		if v := l.value(t, f, extendOID("pool-health")); string(zpool) == "" || !strings.Contains(v, "STRING: "+string(zpool)) {
			t.Errorf("%s: pool-health says %q, zpool says %q", f.name, v, zpool)
		}
	}
	// The programs that read the core's own statuses (A-1883): each is compared with the REST status
	// it is made from, read at the same time, over both families. An alarm is raised on purpose so the
	// count is not the empty one, and the control is the same programs before it, and a program not
	// named, which answers nothing.
	set(obj{"extend": []string{"alarms", "update-state", "ntp-offset", "ha-role"}})
	wantStatus := func(path, field string) string {
		v := fmt.Sprint(l.b.Status(path, "")[field])
		if v == "" || v == "<nil>" {
			return "none"
		}
		return v
	}
	count := func() string {
		code, data := l.b.do("GET", "/rest/alarm", "", nil)
		if code != 200 {
			t.Fatalf("alarm: %d %s", code, data)
		}
		var out struct {
			Alarms []struct {
				Ack any `json:"ack"`
			} `json:"alarms"`
		}
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("alarm: %v %s", err, data)
		}
		acked := 0
		for _, a := range out.Alarms {
			if a.Ack != nil {
				acked++
			}
		}
		return fmt.Sprintf("%d %d", len(out.Alarms), acked)
	}
	check := func(when string) {
		t.Helper()
		for _, f := range fams {
			f := f
			for name, want := range map[string]func() string{
				"alarms":       count,
				"update-state": func() string { return wantStatus("/system/update", "state") },
				"ntp-offset":   func() string { return wantStatus("/system/ntp/client", "offset") },
				"ha-role":      func() string { return wantStatus("/system/ha/status", "role") },
			} {
				name, want := name, want
				eventually(t, 40*time.Second, when+": "+name+" over "+f.name, func() bool {
					return strings.TrimSpace(l.value(t, f, extendOID(name))) == "STRING: "+want()
				})
			}
		}
	}
	check("before an alarm")
	if v := l.value(t, ipv4, extendOID("alarms")); !strings.HasPrefix(v, "STRING: 0 ") {
		t.Logf("the box starts with alarms: %s", v)
	}
	before := count()
	x := l.b.Begin()
	x.Set("/system/backup", "", obj{"include-secrets": false})
	x.Commit()
	if code, _ := l.b.runAction("/rest/system/backup/action/run-now", obj{}); code == 200 {
		t.Fatal("a backup with no passphrase worked")
	}
	eventually(t, 20*time.Second, "the backup alarm", func() bool { return count() != before })
	check("after an alarm")
	for _, f := range fams {
		for _, n := range []string{"alarms", "update-state", "ntp-offset", "ha-role"} {
			t.Logf("%s: %s reads %s", f.name, n, l.value(t, f, extendOID(n)))
		}
		walk, _ := snmpwalk(l.mon.ns, v3Args("alice", snmpAuth, snmpPriv), snmpAddr(l.mon.gw(f), 161), ".1.3.6.1.4.1.8072.1.3.2.3.1.1")
		rows := 0
		for _, ln := range strings.Split(walk, "\n") {
			if strings.Contains(ln, "STRING: ") {
				rows++
			}
		}
		if rows != 4 {
			t.Errorf("%s: a walk of nsExtendOutput1Line lists %d programs, the four asked for: %q", f.name, rows, walk)
		}
	}
	// A program not named is not run: nothing answers for it.
	if v := l.value(t, ipv4, extendOID("id")); !strings.Contains(v, "No Such") && !strings.HasPrefix(v, "ERR") {
		t.Errorf("a program that wasn't asked for answered: %q", v)
	}
	set(obj{"extend": []string{"version"}})
	if v := l.value(t, ipv4, extendOID("conntrack")); !strings.Contains(v, "No Such") {
		t.Errorf("conntrack removed, and it still answers: %q", v)
	}
	set(obj{"extend": nil})
}

// TestSNMPTemperature is T-SNMP-3: temperature serves the hottest thermal zone in thousandths of a
// degree, by a pass script that reads a thermal tree made for the test (the daemon's
// --snmp-sys-dir), over both families. A zone that cools changes the answer, the controls are a
// wrong OID, which answers nothing, a walk of the subtree, and the switch off, which takes the
// object away. With no thermal zone at all the object isn't there.
func TestSNMPTemperature(t *testing.T) {
	sys, err := os.MkdirTemp("", "sysfs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sys) })
	os.Chmod(sys, 0o755) // the agent reads it as its own user
	l := newSNMPLab(t, "--snmp-sys-dir", sys)
	const base = ".1.3.6.1.4.1.32473.1.1"
	set := func(f obj) {
		t.Helper()
		x := l.b.Begin()
		x.Set("/system/snmp", "", f)
		x.apply()
		time.Sleep(time.Second)
	}
	set(obj{"temperature": true})
	for _, f := range fams {
		if v := l.value(t, f, base+".1.0"); !strings.Contains(v, "No Such") {
			t.Errorf("%s: with no thermal zone, the object answers: %q", f.name, v)
		}
	}
	for z, temp := range map[string]string{"thermal_zone0": "45000", "thermal_zone1": "61500", "thermal_zone2": "52000"} {
		os.MkdirAll(filepath.Join(sys, "class", "thermal", z), 0o755)
		os.WriteFile(filepath.Join(sys, "class", "thermal", z, "temp"), []byte(temp+"\n"), 0o644)
	}
	// snmpd keeps an object that was not there for up to half a minute, measured, so a zone that appears is served after that.
	if !eventually2(60*time.Second, func() bool {
		time.Sleep(5 * time.Second)
		return strings.Contains(l.value(t, ipv4, base+".1.0"), "INTEGER: 61500")
	}) {
		t.Fatal("the hottest zone was not served within a minute")
	}
	for _, f := range fams {
		if v := l.value(t, f, base+".1.0"); !strings.Contains(v, "INTEGER: 61500") {
			t.Errorf("%s: the hottest zone is 61500, and the agent says %q", f.name, v)
		}
		if v := l.value(t, f, base+".2.0"); !strings.Contains(v, "No Such") {
			t.Errorf("%s: an object that isn't there answers: %q", f.name, v)
		}
		walk, _ := snmpwalk(l.mon.ns, v3Args("alice", snmpAuth, snmpPriv), snmpAddr(l.mon.gw(f), 161), base)
		if !strings.Contains(walk, "INTEGER: 61500") || strings.Count(walk, "\n") != 1 {
			t.Errorf("%s: walking the subtree: %q", f.name, walk)
		}
	}
	os.WriteFile(filepath.Join(sys, "class", "thermal", "thermal_zone1", "temp"), []byte("30000\n"), 0o644)
	eventually(t, 20*time.Second, "the cooled zone to show", func() bool { return strings.Contains(l.value(t, ipv4, base+".1.0"), "INTEGER: 52000") })
	set(obj{"temperature": false})
	if v := l.value(t, ipv6, base+".1.0"); !strings.Contains(v, "No Such") {
		t.Errorf("temperature off, and it still answers: %q", v)
	}
}
