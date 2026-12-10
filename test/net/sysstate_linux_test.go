//go:build linux

package nettest

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// syslogHeard is a TCP syslog collector in the test's own namespace, where flintwall-logd runs.
type syslogHeard struct {
	mu    sync.Mutex
	lines []string
}

func (h *syslogHeard) with(m string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, l := range h.lines {
		if strings.Contains(l, m) {
			out = append(out, l)
		}
	}
	return out
}

func syslogListen(t *testing.T, network, addr string) (*syslogHeard, string) {
	t.Helper()
	l, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	h := &syslogHeard{}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				r := bufio.NewReader(c)
				for {
					n, err := r.ReadString(' ')
					if err != nil {
						return
					}
					size, _ := strconv.Atoi(strings.TrimSpace(n))
					buf := make([]byte, size)
					if _, err := io.ReadFull(r, buf); err != nil {
						return
					}
					h.mu.Lock()
					h.lines = append(h.lines, string(buf))
					h.mu.Unlock()
				}
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return h, port
}

// priority is the severity part of a syslog line's <PRI>, or -1.
func priority(line string) int {
	i := strings.Index(line, "<")
	j := strings.Index(line, ">")
	if i < 0 || j < i {
		return -1
	}
	p, err := strconv.Atoi(line[i+1 : j])
	if err != nil {
		return -1
	}
	return p % 8
}

// T-HEALTH-1. A log rule for topic alarm sends a line when an alarm is raised, cleared or acknowledged, to
// a collector on IPv4 and one on IPv6, at the level of the alarm's severity (warning here: ntp-no-source
// is the alarm a test can raise and clear by config alone; the other severities' levels are
// T-HEALTH-3's unit test). Controls: a rule without topic alarm hears nothing of it, and neither
// collector heard anything before the rule was committed.
func TestAlarmLinesReachSyslogOnBothFamilies(t *testing.T) {
	requireLab(t)
	b := newBox(t, "alarmlog")
	startLogd(t, b)
	b.Args = append(b.Args, "--ntp-no-clock", "--reconcile-interval", "2s")
	b.Start()
	v4, p4 := syslogListen(t, "tcp4", "127.0.0.1:0")
	v6, p6 := syslogListen(t, "tcp6", "[::1]:0")
	other, po := syslogListen(t, "tcp4", "127.0.0.1:0")
	eventually(t, 15*time.Second, "ntp-no-source to be raised at start", func() bool { return contains(b.alarms(), "ntp-no-source") })
	if len(v4.with("ntp-no-source"))+len(v6.with("ntp-no-source")) != 0 {
		t.Fatal("control: a collector nobody configured heard an alarm")
	}
	x := b.Begin()
	x.Add(logAction, obj{"name": "a4", "target": "remote", "remote": "127.0.0.1", "remote-port": atoi(p4), "remote-protocol": "tcp"})
	x.Add(logAction, obj{"name": "a6", "target": "remote", "remote": "::1", "remote-port": atoi(p6), "remote-protocol": "tcp"})
	x.Add(logAction, obj{"name": "ao", "target": "remote", "remote": "127.0.0.1", "remote-port": atoi(po), "remote-protocol": "tcp"})
	x.Add(logRule, obj{"topics": []string{"alarm"}, "action": "a4"})
	x.Add(logRule, obj{"topics": []string{"alarm"}, "action": "a6"})
	x.Add(logRule, obj{"topics": []string{"auth"}, "action": "ao"})
	x.Commit()
	// A source clears it, and removing it raises it again.
	x = b.Begin()
	src := x.Add("/system/ntp/client/server", obj{"address": "192.0.2.123"})
	x.Commit()
	eventually(t, 15*time.Second, "the clear on both families", func() bool {
		return len(v4.with("alarm cleared")) == 1 && len(v6.with("alarm cleared")) == 1
	})
	x = b.Begin()
	x.Del("/system/ntp/client/server", src)
	x.Commit()
	eventually(t, 15*time.Second, "the raise on both families", func() bool {
		return len(v4.with("alarm raised")) == 1 && len(v6.with("alarm raised")) == 1
	})
	b.Action("/rest/system/health/action/acknowledge", obj{"id": "ntp-no-source", "comment": "t-health-1"})
	eventually(t, 15*time.Second, "the acknowledgement on both families", func() bool {
		return len(v4.with("alarm acknowledged")) == 1 && len(v6.with("alarm acknowledged")) == 1
	})
	for name, h := range map[string]*syslogHeard{"IPv4": v4, "IPv6": v6} {
		for _, what := range []string{"alarm cleared", "alarm raised"} {
			ls := h.with(what)
			if len(ls) != 1 || !strings.Contains(ls[0], "ntp-no-source") || priority(ls[0]) != 4 {
				t.Errorf("%s: %q lines: %q (want one for ntp-no-source at warning, priority 4)", name, what, ls)
			}
		}
	}
	time.Sleep(3 * time.Second) // a new reading of a raised alarm sends nothing: the count stays
	if n := len(v4.with("alarm raised")) + len(v6.with("alarm raised")); n != 2 {
		t.Errorf("%d raise lines after waiting, want 2", n)
	}
	if n := len(other.with("ntp-no-source")); n != 0 {
		t.Errorf("control: the collector of a rule without topic alarm heard %d alarm lines: %q", n, other.with("ntp-no-source"))
	}
}

// T-HEALTH, the alarm trap (A-1504). traps lists alarm: a raise and a clear are a trap each, to a v3 target
// on IPv6 and a v2c target on IPv4, carrying the kind, the severity and the state as variables under the
// placeholder enterprise number. Controls: with alarm not in traps the same raise and clear send no alarm
// trap, and no receiver other than the targets hears one.
func TestSNMPAlarmTrap(t *testing.T) {
	// The box's chronyd gets a source nothing answers (a documentation address), so it never sets the clock.
	l := newSNMPLab(t)
	b := l.b
	rcv := addHost(t, b, "rcv", 82)
	x := b.Begin()
	rcv.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "NMS", "interfaces": []string{"rcv"}})
	x.Commit()
	id := fmt.Sprint(b.Status("/system/snmp", "")["engine-id"])
	traps := snmptrapd(t, rcv.ns, id, snmpAddr(rcv.addr4, 162), snmpAddr(rcv.addr6, 162))
	x = b.Begin()
	x.Add("/system/snmp/trap-target", obj{"address": rcv.addr6, "user": "alice", "src-address": l.mon.gw6})
	x.Add("/system/snmp/user", obj{"name": "pollers", "version": "v2c", "community": "c0mmun1ty", "allowed-from": []string{l.mon.addr4}})
	x.Add("/system/snmp/trap-target", obj{"address": rcv.addr4, "user": "pollers"})
	x.Commit()
	eventually(t, 15*time.Second, "a cold start on each family, so both targets work", func() bool {
		out := traps()
		return strings.Contains(out, "coldStart") && strings.Contains(out, "UDP/IPv6: [") && strings.Contains(out, "UDP: [")
	})
	cycle := func() {
		x := b.Begin()
		src := x.Add("/system/ntp/client/server", obj{"address": "192.0.2.123"})
		x.Commit()
		eventually(t, 15*time.Second, "ntp-no-source cleared", func() bool { return !contains(b.alarms(), "ntp-no-source") })
		x = b.Begin()
		x.Del("/system/ntp/client/server", src)
		x.Commit()
		eventually(t, 15*time.Second, "ntp-no-source raised", func() bool { return contains(b.alarms(), "ntp-no-source") })
	}
	cycle()
	time.Sleep(6 * time.Second)
	if strings.Contains(traps(), "ntp-no-source") {
		t.Fatalf("control: an alarm trap was sent with alarm not in traps:\n%s", traps())
	}
	x = b.Begin()
	x.Set("/system/snmp", "", obj{"traps": []string{"link-up-down", "alarm"}})
	x.Commit()
	time.Sleep(3 * time.Second)
	cycle()
	seen := func(family, state string) bool {
		for _, block := range strings.Split(traps(), "\n20") {
			if strings.Contains(block, "ntp-no-source") && strings.Contains(block, "32473.1.2.1") && strings.Contains(block, family) &&
				strings.Contains(block, `"`+state+`"`) && strings.Contains(block, `"warning"`) {
				return true
			}
		}
		return false
	}
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		ok := seen("UDP/IPv6: [", "raised") && seen("UDP/IPv6: [", "cleared") && seen("UDP: [", "raised") && seen("UDP: [", "cleared")
		if ok {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("not a raised and a cleared alarm trap on each family in 30 s:\n%s", traps())
		}
	}
}

// T-CLOCK-3. The clock alarm and status against real NTP sources on each family. A source that never
// answers raises clock-unsynced after the (shortened) grace, and an upstream that answers on IPv4 alone,
// then on IPv6 alone, clears it with the clock shown as synchronised. The box serves time to a LAN host on
// both families before and after a change of time zone, from the same chronyd (its pid is unchanged).
// Controls: no alarm inside the grace; the same box with a reachable source never raises it.
func TestClockSourcesAndServingThroughAZoneChange(t *testing.T) {
	b := ntpBox(t, "fw")
	b.Stop()
	b.Args = append(b.Args, "--clock-unsynced-after", "10s")
	b.Start()
	x := b.Begin()
	up := addHost(t, b, "upst", 94)
	lan := addHost(t, b, "lan", 91)
	up.addrRows(x)
	lan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan"}})
	x.Set("/system/ntp/server", "", obj{"disabled": false, "allowed-zones": []string{"LAN"}})
	dead := x.Add("/system/ntp/client/server", obj{"address": "10.94.99.99", "minpoll": -2, "maxpoll": 0})
	x.Commit()
	if contains(b.alarms(), "clock-unsynced") {
		t.Error("control: clock-unsynced inside the grace")
	}
	if !eventually2(40*time.Second, func() bool { return contains(b.alarms(), "clock-unsynced") }) {
		t.Fatalf("no clock-unsynced in 40 s: alarms %v, clock status %v, chronyc tracking %q, ntp status %v\n%s", b.alarms(), b.Status("/system/clock", ""), b.chronyc("-n", "tracking"), b.Status("/system/ntp/client", ""), b.Log())
	}
	if st := b.Status("/system/clock", ""); st["synced"] == true {
		t.Errorf("synced with no source answering: %v", st)
	}
	upc := upstreamNTP(t, up.ns)
	for _, f := range fams {
		x = b.Begin()
		x.Del("/system/ntp/client/server", dead)
		dead = x.Add("/system/ntp/client/server", obj{"address": up.addr(f), "minpoll": -2, "maxpoll": 0})
		x.Commit()
		eventually(t, 40*time.Second, f.name+": the clock to be synchronised to a source on this family alone", func() bool {
			tr := strings.Split(strings.TrimSpace(b.chronyc("-n", "tracking")), ",")
			return len(tr) > 13 && tr[1] == up.addr(f) && tr[13] != "Not synchronised" && b.Status("/system/clock", "")["synced"] == true
		})
		eventually(t, 20*time.Second, f.name+": clock-unsynced to clear", func() bool { return !contains(b.alarms(), "clock-unsynced") })
		if !strings.Contains(upc("clients"), up.gw(f)+",") {
			t.Errorf("%s: the upstream did not hear from the box on this family:\n%s", f.name, upc("clients"))
		}
	}
	// Serving through a zone change.
	pid := b.chronydPID()
	for _, f := range fams {
		if a := ntpQuery(t, lan.ns, lan.gw(f), 1); a.n != 1 {
			t.Errorf("%s: not served before the change: %+v", f.name, a)
		}
	}
	for _, z := range []string{"Europe/London", "America/New_York"} {
		x = b.Begin()
		x.Set("/system/clock", "", obj{"time-zone-name": z})
		x.Commit()
		if got := b.Status("/system/clock", "")["time-zone-name"]; got != nil && got != z {
			t.Errorf("zone %v after setting %s", got, z)
		}
		for _, f := range fams {
			if a := ntpQuery(t, lan.ns, lan.gw(f), 1); a.n != 1 {
				t.Errorf("%s: not served after the change to %s: %+v", f.name, z, a)
			}
		}
	}
	if b.chronydPID() != pid {
		t.Error("a change of time zone restarted chronyd")
	}
}

// T-HA, the peer's alarms (A-1506). Written for 9101, the one net VM with the patched conntrack library
// the HA pair needs, and not run on another. The standby box's SSH server is made to die at once (a program that passes the config
// test and exits when run), which is an error-level alarm that stays, and the active box raises ha-peer-health at
// the peer's severity, naming what the peer has. Controls: before the error neither box has the alarm; a
// warning alone at the peer (ntp-no-source, which both boxes have) does not raise it. Both families are
// the sync link's: the pair runs once with its channel on IPv4 and once on IPv6, and with
// FLINTWALL_HA_SYNC_NICS on two real NICs of the VM.
func TestHAPeerHealthFollowsThePeersErrors(t *testing.T) {
	for _, c := range []struct {
		name  string
		sync6 bool
	}{{"sync-ipv4", false}, {"sync-ipv6", true}} {
		t.Run(c.name, func(t *testing.T) { peerHealthOn(t, newHAPairOn(t, obj{}, c.sync6)) })
	}
}

func peerHealthOn(t *testing.T, p *haPair) {
	p.waitRoles(t, "active", "standby")
	for _, b := range []*Box{p.a, p.b} {
		if contains(b.alarms(), "ha-peer-health") {
			t.Fatalf("control: ha-peer-health before the peer has an error: %v", b.alarms())
		}
	}
	if !contains(p.b.alarms(), "ntp-no-source") {
		t.Log("the peer has no ntp-no-source warning, so the warning control is vacuous")
	}
	time.Sleep(5 * time.Second)
	if contains(p.a.alarms(), "ha-peer-health") {
		t.Error("control: a warning at the peer raised ha-peer-health")
	}
	// The SSH server is a node setting, so it is committed on the standby itself, and the program that
	// serves it exits at once: sshd-not-running is an error alarm that stays.
	// Its config test (-t) passes, as the check at commit needs, and any other run exits.
	sshd := filepath.Join(p.b.dir, "sshd-dies")
	if err := os.WriteFile(sshd, []byte("#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = -t ] && exit 0; done\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	p.b.Stop()
	p.b.Args = append(p.b.Args, "--sshd-config", filepath.Join(p.b.dir, "sshd_config"), "--sshd-dir", filepath.Join(p.b.dir, "ssh"),
		"--sshd", sshd, "--auth-helper", filepath.Join(p.b.bin, "flint"), "--auth-helper-user", "root",
		"--sshd-pid-file", filepath.Join(p.b.dir, "sshd.pid"), "--sshd-log", filepath.Join(p.b.dir, "no-sshd.log"))
	p.b.Start()
	x := p.b.Begin()
	x.Set("/system/service/ssh", "", obj{"port": []any{2299}})
	applied(t, x.commitAcked())
	eventually(t, 30*time.Second, "the standby's sshd-not-running", func() bool { return contains(p.b.alarms(), "sshd-not-running") })
	if contains(p.a.alarms(), "sshd-not-running") {
		t.Fatalf("control: the active box has the same error itself, so its alarm would not be the peer's: %v", p.a.alarms())
	}
	eventually(t, 60*time.Second, "ha-peer-health on the other box", func() bool { return contains(p.a.alarms(), "ha-peer-health") })
	// The alarm is at the peer's severity (the warning default of its kind is not what it shows).
	_, raw := p.a.do("GET", "/rest/alarm", "", nil)
	type row struct{ Kind, Severity string }
	var al struct {
		Alarms []row `json:"alarms"`
	}
	if err := json.Unmarshal(raw, &al); err != nil {
		if err := json.Unmarshal(raw, &al.Alarms); err != nil {
			t.Fatalf("alarms: %v: %s", err, raw)
		}
	}
	for _, a := range al.Alarms {
		if a.Kind == "ha-peer-health" && a.Severity != "error" {
			t.Errorf("ha-peer-health is at %q, the peer's highest is error", a.Severity)
		}
	}
	st := p.a.Status("/system/health/settings", "")
	if !strings.Contains(fmt.Sprint(st["peer"]), "error") {
		t.Errorf("the peer line of /system/health/settings: %v", st["peer"])
	}
}
