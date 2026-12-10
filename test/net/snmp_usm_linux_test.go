//go:build linux

package nettest

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// usmOIDs are SNMP-USER-BASED-SM-MIB's usmStats, and SNMPv2-MIB's snmpInASNParseErrs, by the names
// status uses.
var usmOIDs = map[string]string{
	"unsupported-security-levels": ".1.3.6.1.6.3.15.1.1.1.0", "not-in-time-windows": ".1.3.6.1.6.3.15.1.1.2.0",
	"unknown-user-names": ".1.3.6.1.6.3.15.1.1.3.0", "unknown-engine-ids": ".1.3.6.1.6.3.15.1.1.4.0",
	"wrong-digests": ".1.3.6.1.6.3.15.1.1.5.0", "decryption-errors": ".1.3.6.1.6.3.15.1.1.6.0",
	"asn-parse-errors": ".1.3.6.1.2.1.11.6.0",
}

// TestSNMPUSMErrors (A-456, A-234): each counter rises for the request that should raise it, sent from
// the monitor on each family, read in status and, as the control, from the agent itself by a v3 user
// over the network, with the engine id given so the reading isn't a discovery of its own. A good
// request raises none. A discovery raises unknown-engine-ids alone, and no alarm. snmp-usm-errors comes
// with a rise and goes when acknowledged.
func TestSNMPUSMErrors(t *testing.T) {
	l := newSNMPLab(t)
	x := l.b.Begin()
	x.Add("/system/snmp/user", obj{"name": "signed", "security": "auth", "authentication-password": "signedauth1",
		"allowed-from": []string{l.mon.addr4, l.mon.addr6}})
	// The counters are read by v2c, which USM doesn't see, so reading them moves none.
	x.Add("/system/snmp/user", obj{"name": "pollers", "version": "v2c", "community": "c0mmun1ty", "allowed-from": []string{l.mon.addr4, l.mon.addr6}})
	x.Commit()
	engine := "0x" + fmt.Sprint(l.b.Status("/system/snmp", "")["engine-id"])
	good := append(v3Args("alice", snmpAuth, snmpPriv), "-e", engine)
	names := make([]string, 0, len(usmOIDs))
	for n := range usmOIDs {
		names = append(names, n)
	}
	sort.Strings(names)
	agentSays := func(agent string) map[string]int {
		args := []string{}
		for _, n := range names {
			args = append(args, usmOIDs[n])
		}
		s, err := snmpget(l.mon.ns, []string{"-v2c", "-c", "c0mmun1ty", "-r", "0", "-t", "2", "-Ovq"}, agent, args...)
		f := strings.Fields(s)
		if err != nil || len(f) != len(names) {
			t.Fatalf("reading the counters from the agent: %v %s", err, s)
		}
		out := map[string]int{}
		for i, n := range names {
			out[n], _ = strconv.Atoi(f[i])
		}
		return out
	}
	status := func() map[string]int {
		out := map[string]int{}
		// A line for each counter, its name and its count.
		lines, ok := l.b.Status("/system/snmp", "")["usm-errors"].([]any)
		if !ok || len(lines) != len(names) {
			t.Fatalf("usm-errors: %v", l.b.Status("/system/snmp", "")["usm-errors"])
		}
		for _, ln := range lines {
			f := strings.Fields(fmt.Sprint(ln))
			if len(f) != 2 {
				t.Fatalf("usm-errors line %q is not a name and a count", ln)
			}
			n, err := strconv.Atoi(f[1])
			if err != nil {
				t.Fatalf("usm-errors line %q: %v", ln, err)
			}
			out[f[0]] = n
		}
		return out
	}
	// The counters that mean a refused request, and alarm. The other two count every new poller's
	// discovery of the engine id and its time.
	alarming := []string{"unsupported-security-levels", "unknown-user-names", "wrong-digests", "decryption-errors", "asn-parse-errors"}
	for _, f := range fams {
		agent := snmpAddr(l.mon.gw(f), 161)
		before := agentSays(agent)
		if got := status(); fmt.Sprint(got) != fmt.Sprint(before) {
			t.Errorf("%s: status %v, the agent says %v", f.name, got, before)
		}
		// The control: a good request, with the engine id given, raises none of the counters that alarm.
		if out, err := snmpget(l.mon.ns, good, agent, "SNMPv2-MIB::sysName.0"); err != nil {
			t.Fatalf("%s: a good request failed: %s", f.name, out)
		}
		after := agentSays(agent)
		for _, n := range alarming {
			if after[n] != before[n] {
				t.Errorf("%s: a good request moved %s: %d to %d", f.name, n, before[n], after[n])
			}
		}
		before = after
		// A good request with a discovery, as any new poller makes, raises unknown-engine-ids alone.
		snmpget(l.mon.ns, v3Args("alice", snmpAuth, snmpPriv), agent, "SNMPv2-MIB::sysName.0")
		disc := agentSays(agent)
		for _, n := range names {
			switch {
			case n == "unknown-engine-ids" && disc[n] <= before[n]:
				t.Errorf("%s: a discovery didn't raise unknown-engine-ids: %d to %d", f.name, before[n], disc[n])
			case slices.Contains(alarming, n) && disc[n] != before[n]:
				t.Errorf("%s: a discovery moved %s: %d to %d", f.name, n, before[n], disc[n])
			}
		}
		time.Sleep(3 * time.Second)
		if contains(l.b.alarms(), "snmp-usm-errors") {
			t.Errorf("%s: a discovery alone raised snmp-usm-errors", f.name)
		}
		bad := []struct {
			counter string
			args    []string
		}{
			{"unknown-user-names", append(v3Args("nobody", snmpAuth, snmpPriv), "-e", engine)},
			{"wrong-digests", append(v3Args("alice", "wrongpass1", snmpPriv), "-e", engine)},
			// A wrong privacy key decrypts to what doesn't parse: net-snmp 5.9.5.2 counts it there.
			{"asn-parse-errors", append(v3Args("alice", snmpAuth, "wrongpriv1"), "-e", engine)},
			{"unsupported-security-levels", append(v3Args("signed", "signedauth1", "signedpriv1"), "-e", engine)},
			{"unknown-engine-ids", append(v3Args("alice", snmpAuth, snmpPriv), "-e", "0x80001f8805000102030405060708090a0b")},
			{"not-in-time-windows", append(v3Args("alice", snmpAuth, snmpPriv), "-e", engine, "-Z", "1,1")},
		}
		for _, b := range bad {
			was := agentSays(agent)
			snmpget(l.mon.ns, b.args, agent, "SNMPv2-MIB::sysName.0")
			now := agentSays(agent)
			for _, n := range names {
				switch {
				case n == b.counter && now[n] <= was[n]:
					t.Errorf("%s: %s didn't rise: %d to %d", f.name, n, was[n], now[n])
				case n != b.counter && slices.Contains(alarming, n) && now[n] != was[n]:
					t.Errorf("%s: the request for %s moved %s too: %d to %d", f.name, b.counter, n, was[n], now[n])
				}
			}
			if st := status(); st[b.counter] != now[b.counter] {
				t.Errorf("%s: status says %s is %d, the agent %d", f.name, b.counter, st[b.counter], now[b.counter])
			}
		}
		if got := agentSays(agent)["decryption-errors"]; got != before["decryption-errors"] {
			t.Logf("%s: decryption-errors moved to %d", f.name, got)
		}
		eventually(t, 10*time.Second, f.name+": snmp-usm-errors to raise", func() bool { return contains(l.b.alarms(), "snmp-usm-errors") })
		l.b.Action("/rest/system/snmp/action/acknowledge-usm-errors", obj{})
		eventually(t, 10*time.Second, f.name+": snmp-usm-errors to clear once acknowledged", func() bool { return !contains(l.b.alarms(), "snmp-usm-errors") })
	}
}
