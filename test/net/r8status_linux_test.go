//go:build linux

package nettest

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

// status that says what the box has, on a real kernel, on IPv4 and IPv6.

// statusNumber reads a number the status gives, or says it is not there.
func statusNumber(st obj, name string) (int64, bool) {
	switch v := st[name].(type) {
	case float64:
		return int64(v), true
	case int64:
		return v, true
	case int:
		return int64(v), true
	}
	return 0, false
}

// TestConntrackStatusHasItsCountersAndTheyMove: the connection tracking status
// gives the kernel's counters over netlink, as numbers, and expect-count too, and counts the table as connections are
// made, on IPv4 and on IPv6 alike (different kernel code tracks each). The control is the table after a flush.
// T-STATUS-5.
func TestConntrackStatusHasItsCountersAndTheyMove(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
	x.apply()
	st := b.Status("/firewall/conntrack", "")
	for _, f := range []string{"stats-found", "stats-invalid", "stats-insert", "stats-insert-failed", "stats-drop", "stats-early-drop", "stats-error", "stats-search-restart", "expect-count"} {
		if _, ok := statusNumber(st, f); !ok {
			t.Errorf("%s is not a number in the status: %v", f, st[f])
		}
	}
	if _, bad := st["status-faults"]; bad {
		t.Errorf("status-faults: %v", st["status-faults"])
	}
	// The kernel's own counters (found, insert) are obsolete in this kernel and read 0 with traffic flowing, as
	// conntrack -S says; what moves is the table. The status says what the kernel says: the entries now, after a
	// flush (the control: none), then after a ping through the box on each family.
	b.NS.Try("conntrack", "-F")
	if n, _ := statusNumber(b.Status("/firewall/conntrack", ""), "total-entries"); n != 0 {
		t.Errorf("after a flush the status says %d entries", n)
	}
	for _, c := range []struct {
		name string
		ping func() bool
	}{{"ipv4", func() bool { return lan.ns.Ping(wan.addr4) }}, {"ipv6", func() bool { return lan.ns.Ping(wan.addr6) }}} {
		b.NS.Try("conntrack", "-F")
		if !c.ping() {
			t.Fatalf("%s: a ping through the box did not get through", c.name)
		}
		eventually(t, 5*time.Second, c.name+": total-entries to count the connection", func() bool {
			n, ok := statusNumber(b.Status("/firewall/conntrack", ""), "total-entries")
			return ok && n >= 1
		})
		out, _ := b.NS.Try("conntrack", "-S")
		t.Logf("%s: the kernel's own counters: %s", c.name, strings.Join(strings.Fields(out)[:4], " "))
	}
}

// TestSNMPStateSaysFailedWhenItCannotBind: with the agent's port held by another process on every address
// it listens on, the state is "failed" with the daemon's own line after it, and not left out; the status carries no
// fault for it. Both families hold the port. The control is the state before (running) and after the port is let go.
func TestSNMPStateSaysFailedWhenItCannotBind(t *testing.T) {
	l := newSNMPLab(t)
	state := func() (string, any) {
		st := l.b.Status("/system/snmp", "")
		s, _ := st["state"].(string)
		return s, st["status-faults"]
	}
	eventually(t, 20*time.Second, "snmpd to run", func() bool { s, _ := state(); return s == "running" })
	var holders []*exec.Cmd
	t.Cleanup(func() {
		for _, c := range holders {
			if c.Process != nil {
				c.Process.Kill()
				c.Wait()
			}
		}
	})
	hold := func() {
		for _, a := range []string{l.mon.gw4, l.mon.gw6, l.other.gw4, l.other.gw6} {
			// A plain datagram socket with no SO_REUSEADDR, so snmpd's own bind of the address fails (nc and socat both
			// share the port with it, which an earlier version of this test learned).
			fam := "AF_INET"
			if strings.Contains(a, ":") {
				fam = "AF_INET6"
			}
			prog := "import socket,time; s=socket.socket(socket." + fam + ", socket.SOCK_DGRAM); s.bind(('" + a + "', 161)); time.sleep(3600)"
			args := []string{"netns", "exec", l.b.NS.Name, "python3", "-c", prog}
			c := exec.Command("ip", args...)
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			holders = append(holders, c)
		}
	}
	// snmpd goes first, then the port is taken before the pass brings it back.
	pid := strings.TrimSpace(l.b.NS.Run("sh", "-c", "cat "+l.b.dir+"/root/snmp/snmpd.pid"))
	hold()
	// The ports really are held, on every address the agent listens on: without this a pass that came back would
	// say nothing about a failed one.
	eventually(t, 5*time.Second, "the port to be held on every address", func() bool {
		out := l.b.NS.Run("ss", "-lunH")
		for _, a := range []string{l.mon.gw4, l.other.gw4, "[" + l.mon.gw6 + "]", "[" + l.other.gw6 + "]"} {
			if !strings.Contains(out, a+":161") {
				return false
			}
		}
		return true
	})
	l.b.NS.Run("kill", "-9", pid)
	eventually(t, 40*time.Second, "the state to say failed", func() bool {
		s, _ := state()
		return strings.HasPrefix(s, "failed")
	})
	// It stays failed over several passes while the port is held (the control for the restart above).
	for i := 0; i < 6; i++ {
		time.Sleep(time.Second)
		if s, f := state(); f != nil || !strings.HasPrefix(s, "failed") {
			t.Fatalf("pass %d: state %q, status-faults %v: a failed agent must keep its state", i, s, f)
		}
	}
	for _, c := range holders {
		c.Process.Kill()
		c.Wait()
	}
	holders = nil
	eventually(t, 40*time.Second, "snmpd to be back", func() bool { s, _ := state(); return s == "running" })
}
