//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// T-HA-9 (A-2210): an instance whose row id changes is the same instance to keepalived, which
// matches it across a reload by interface, VRID and family. Renamed while master, it stays master and
// keepalived writes nothing to the FIFO. The config sync's first copy gives the secondary the
// primary's row ids, so it renames every instance on B. Each row's state, as /system/ha/vrrp's status
// shows it, must be what keepalived's own dump says, read on the box: master after a rename made while
// B is active (the primary removes an instance and adds it back under a new row id), with B still
// active, its gate open and its VIPs held. Without the fix the renamed row read init beside
// keepalived's MASTER (2 of 2 runs on the lab), and a box whose takeover was read after the rename
// stayed standby (TestHAInstanceAddedKeepsRole, 8 of 11 runs). The controls: A's own rows, never
// renamed, read master against the same dump; B after the first copy, renamed while backup, reads
// backup, which held without the fix too; and after the rename a failback, which only the renamed
// instances' own events can show, moves B to fault and A to active. Instances on both families (lan4
// IPv4, lan6 and wan6 IPv6).
func TestHARenamedInstancesKeepState(t *testing.T) {
	p := newHAPair(t, nil)
	ids := func(b *Box) map[string]string {
		out := map[string]string{}
		for _, r := range b.Rows("/rest/system/ha/vrrp") {
			out[fmt.Sprint(r["name"])] = fmt.Sprint(r["id"])
		}
		return out
	}
	same := func(want map[string]string) func() bool {
		return func() bool {
			got := ids(p.b)
			if len(got) != len(want) {
				return false
			}
			for n, id := range want {
				if got[n] != id {
					return false
				}
			}
			return true
		}
	}
	before := ids(p.b)
	eventually(t, 60*time.Second, "B has A's row ids", same(ids(p.a)))
	for n, id := range ids(p.b) {
		if before[n] == id {
			t.Fatalf("setup: B's %s had A's row id before the first copy, so nothing was renamed", n)
		}
	}
	// agree waits for every row's state on a box to be keepalived's, and want.
	agree := func(who string, b *Box, want string) {
		t.Helper()
		var last string
		ok := eventually2(10*time.Second, func() bool {
			dump := keepalivedDump(t, b)
			last = ""
			good := true
			for n, id := range ids(b) {
				st := fmt.Sprint(b.Status("/system/ha/vrrp", id)["state"])
				kd := dump["fw_"+strings.ToLower(id)]
				last += fmt.Sprintf(" %s: status %s, keepalived %s;", n, st, kd)
				if st != want || kd != strings.ToUpper(want) {
					good = false
				}
			}
			return good
		})
		t.Logf("%s:%s", who, last)
		if !ok {
			t.Errorf("%s: each row's state should be %s, as keepalived's dump says:%s", who, want, last)
		}
	}
	agree("A, the control", p.a, "master")
	agree("B after the first copy", p.b, "backup")

	// B active, then a rename: the primary removes lan4 and adds it back, a new row id.
	plannedFailover(t, p.a)
	p.waitRoles(t, "fault", "active")
	x := p.a.Begin()
	x.Del("/system/ha/vrrp", ids(p.a)["lan4"])
	x.Add("/system/ha/vrrp", obj{"name": "lan4", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []string{"192.0.2.1/24"}, "priority": 150, "advert-interval": "200ms"})
	applied(t, x.commitAcked())
	if ids(p.a)["lan4"] == before["lan4"] {
		t.Fatal("setup: lan4 kept its row id")
	}
	eventually(t, 60*time.Second, "B has A's new lan4", same(ids(p.a)))
	agree("B after the rename while active", p.b, "master")
	if r := p.role(p.b); r != "active" {
		t.Errorf("B's role after the rename: %s", r)
	}
	if out, _ := p.b.NS.Try("nft", "list", "set", "inet", "flintwall", "ha_gate_open"); !strings.Contains(out, "ipv4") || !strings.Contains(out, "ipv6") {
		t.Errorf("B's gate after the rename:\n%s", out)
	}
	for _, v := range [][2]string{{"lan0", "192.0.2.1"}, {"lan0", "2001:db8:1::1"}, {"wan0", "2001:db8:2::1"}} {
		if !hasVIP(p.b, v[0], v[1]) {
			t.Errorf("B lost %s on %s", v[1], v[0])
		}
	}

	// The control: a failback. A's hold cleared, B fails over: B's renamed instances report fault.
	p.a.Action("/rest/system/ha/action/clear-failover", obj{})
	eventually(t, 30*time.Second, "B sees A standby", func() bool { return p.b.Status("/system/ha/status", "")["peer-role"] == "standby" })
	plannedFailover(t, p.b)
	p.waitRoles(t, "active", "fault")
	agree("B after the failback", p.b, "fault")
}

var dumpInstance = regexp.MustCompile(`(?m)^\s*VRRP Instance = (\S+)\s*$`)
var dumpState = regexp.MustCompile(`(?m)^\s*State = (\S+)\s*$`)

// keepalivedDump is each instance's state by keepalived's name, from the dump keepalived writes to
// its state_dump_file on SIGUSR1: keepalived's own word, not the control plane's.
func keepalivedDump(t *testing.T, b *Box) map[string]string {
	t.Helper()
	run := filepath.Join(b.dir, "ha-run")
	data, err := os.ReadFile(filepath.Join(run, "keepalived.pid"))
	if err != nil {
		t.Fatalf("keepalived's pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatalf("keepalived's pid: %q", data)
	}
	file := filepath.Join(run, "keepalived.data")
	os.Remove(file)
	if out, err := b.NS.Try("kill", "-USR1", strconv.Itoa(pid)); err != nil {
		t.Fatalf("kill -USR1 %d: %v %s", pid, err, out)
	}
	var text string
	eventually2(5*time.Second, func() bool {
		d, err := os.ReadFile(file)
		text = string(d)
		return err == nil && strings.Contains(text, "VRRP Instance")
	})
	out := map[string]string{}
	starts := dumpInstance.FindAllStringSubmatchIndex(text, -1)
	for i, m := range starts {
		end := len(text)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		if s := dumpState.FindStringSubmatch(text[m[1]:end]); s != nil {
			out[text[m[2]:m[3]]] = s[1]
		}
	}
	return out
}
