package sshd

import (
	"context"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A literal listen-address the box doesn't have is left out, as an interface with no
// address is, with an alarm naming it; the ones it has stay (the control). With none left, sshd
// binds loopback. Both families.
func TestLiteralListenAddressNotOnTheBox(t *testing.T) {
	have := map[netip.Addr]bool{netip.MustParseAddr("192.0.2.1"): true, netip.MustParseAddr("2001:db8::1"): true}
	s := New(Options{ConfigFile: "/x/sshd_config", Dir: "/d", Helper: "/h", HasAddr: func(a netip.Addr) bool { return have[a] }})
	st, _ := s.Desired(effective(t, map[string]any{"listen-address": []any{"192.0.2.1", "198.51.100.5", "2001:db8::1", "2001:db8:9::9"}}))
	d := st.(State)
	has(t, d.Config, "ListenAddress 192.0.2.1", "ListenAddress [2001:db8::1]")
	if strings.Contains(d.Config, "198.51.100.5") || strings.Contains(d.Config, "2001:db8:9::9") || strings.Contains(d.Config, "127.0.0.1") {
		t.Errorf("an address the box hasn't got, or loopback:\n%s", d.Config)
	}
	why, ok := alertText(d.Alerts, "sshd-listen-address-absent")
	if !ok || !strings.Contains(why, "198.51.100.5") || !strings.Contains(why, "2001:db8:9::9") || strings.Contains(why, "192.0.2.1,") {
		t.Errorf("the alarm: %q %v", why, ok)
	}
	st, _ = s.Desired(effective(t, map[string]any{"listen-address": []any{"198.51.100.5", "2001:db8:9::9"}}))
	d = st.(State)
	has(t, d.Config, "ListenAddress 127.0.0.1", "ListenAddress [::1]")
	if _, ok := alertText(d.Alerts, "sshd-listen-nothing"); !ok || strings.Contains(d.Config, "198.51.100.5") {
		t.Errorf("none on the box: %v\n%s", d.Alerts, d.Config)
	}
	// All there: no alarm.
	st, _ = s.Desired(effective(t, map[string]any{"listen-address": []any{"192.0.2.1", "2001:db8::1"}}))
	if len(st.(State).Alerts) != 0 {
		t.Errorf("alarms with every address there: %v", st.(State).Alerts)
	}
}

var portLine = regexp.MustCompile(`(?m)^Port (\d+)$`)

// listener is the kernel's socket table for the fake sshd: on a start or a HUP it binds the ports
// its config file names, both families, each a new socket, unless told what else to do.
type listener struct {
	f      *sshdProc
	config string
	socks  []Socket
	inode  uint64
	// onHUP is what a HUP does: "rebind", "die" (it can't bind and exits) or "ignore".
	onHUP string
}

func (l *listener) bind() {
	b, _ := os.ReadFile(l.config)
	l.socks = nil
	for _, m := range portLine.FindAllStringSubmatch(string(b), -1) {
		p, _ := strconv.Atoi(m[1])
		for _, a := range []string{"0.0.0.0", "::"} {
			l.inode++
			l.socks = append(l.socks, Socket{Addr: a, Port: p, Inode: l.inode})
		}
	}
}

func (l *listener) sockets(ports map[int]bool) []Socket {
	var out []Socket
	for _, s := range l.socks {
		if ports[s.Port] {
			out = append(out, s)
		}
	}
	return out
}

func reloadRig(t *testing.T) (*Subsystem, *sshdProc, *listener) {
	s, f := sshdRig(t)
	l := &listener{f: f, config: s.o.ConfigFile, onHUP: "rebind"}
	s.o.Sockets, s.o.Settle = l.sockets, 200*time.Millisecond
	s.o.Start = func(ctx context.Context) error { f.start(ctx); l.bind(); return nil }
	s.o.Signal = func(pid int, sig string) error {
		f.signal(pid, sig)
		if sig == "HUP" {
			switch l.onHUP {
			case "rebind":
				l.bind()
			case "die":
				f.die()
				l.socks = nil
			}
		}
		return nil
	}
	return s, f, l
}

// After a HUP, sshd has to be alive and listening on new sockets. One that exited on the
// reload, or never re-bound, has the previous config put back and is started or reloaded from it,
// and the apply fails, so a commit reverts. The control: a reload that re-binds passes.
func TestReloadIsChecked(t *testing.T) {
	for _, how := range []string{"die", "ignore"} {
		t.Run(how, func(t *testing.T) {
			s, f, l := reloadRig(t)
			p22 := map[string]any{"port": []any{22}}
			p2222 := map[string]any{"port": []any{2222}}
			if _, err := sshdPass(t, s, p22); err != nil || s.pid() == 0 {
				t.Fatalf("first pass: %v", err)
			}
			old, _ := os.ReadFile(s.o.ConfigFile)
			l.onHUP = how
			k, err := sshdPass(t, s, p2222)
			if k != "update" || err == nil || !strings.Contains(err.Error(), "put back") {
				t.Fatalf("a reload that left no listener: %q %v", k, err)
			}
			if now, _ := os.ReadFile(s.o.ConfigFile); string(now) != string(old) {
				t.Errorf("the previous config isn't back:\n%s", now)
			}
			if s.pid() == 0 || len(l.sockets(map[int]bool{22: true})) != 2 {
				t.Errorf("sshd isn't back on port 22, both families: pid %d, %v", s.pid(), l.socks)
			}
			if how == "die" && f.starts != 2 {
				t.Errorf("a sshd that exited wasn't started again: %d starts", f.starts)
			}
			// The next pass tries again, and with a sshd that re-binds, it passes.
			l.onHUP = "rebind"
			if k, err := sshdPass(t, s, p2222); k != "update" || err != nil {
				t.Fatalf("the retry: %q %v", k, err)
			}
			if len(l.sockets(map[int]bool{2222: true})) != 2 {
				t.Errorf("not on 2222: %v", l.socks)
			}
			if k, _ := sshdPass(t, s, p2222); k != "" {
				t.Errorf("after it worked: %q", k)
			}
		})
	}
}

// A start from the core is checked the same way: a sshd that runs and listens on nothing is the
// sshd-not-running alarm's business only once it's gone, so the start waits for its sockets.
func TestStartWaitsForSockets(t *testing.T) {
	s, f, l := reloadRig(t)
	on := map[string]any{"port": []any{22}}
	if _, err := sshdPass(t, s, on); err != nil || f.starts != 1 || len(l.sockets(map[int]bool{22: true})) != 2 {
		t.Fatalf("start: %v, %d starts, %v", err, f.starts, l.socks)
	}
	if _, ok := alertText(alerts(t, s, on), "sshd-not-running"); ok {
		t.Error("an alarm with sshd running and listening")
	}
}
