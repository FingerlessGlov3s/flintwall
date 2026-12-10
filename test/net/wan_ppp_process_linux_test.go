//go:build linux

package nettest

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// What the box's PPP clients leave in the process table and the core's fd table: one pppd per
// enabled client, never two and never a leftover, and no descriptor kept from an attempt
// that failed. Both are read from /proc, the kernel's view, not from the core's own
// bookkeeping.

// pppdProcs lists the pppd processes in a box's network namespace: running ones, and zombies,
// which a core that doesn't wait on a pppd it signalled would leave.
func pppdProcs(t testing.TB, n *NS) (live, zombies []int) {
	t.Helper()
	out, err := try("ip", "netns", "pids", n.Name)
	if err != nil {
		t.Fatalf("ip netns pids %s: %v", n.Name, err)
	}
	for _, f := range strings.Fields(out) {
		pid, err := strconv.Atoi(f)
		if err != nil {
			continue
		}
		comm, err := os.ReadFile("/proc/" + f + "/comm")
		if err != nil || strings.TrimSpace(string(comm)) != "pppd" {
			continue
		}
		stat, err := os.ReadFile("/proc/" + f + "/stat")
		if err != nil {
			continue
		}
		// The state is the field after the command's closing bracket.
		s := string(stat)
		if i := strings.LastIndex(s, ") "); i >= 0 && i+2 < len(s) && s[i+2] == 'Z' {
			zombies = append(zombies, pid)
			continue
		}
		live = append(live, pid)
	}
	sort.Ints(live)
	return live, zombies
}

// pidGone reports whether a process is not in the table at all, zombie or not.
func pidGone(pid int) bool {
	_, err := os.Stat("/proc/" + strconv.Itoa(pid))
	return err != nil
}

// onePppd watches a box's pppd processes for the window: there is exactly one, with no zombie, at
// every look, and it is always the same one. It returns that pid.
func onePppd(t testing.TB, n *NS, what string, window time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(window)
	pid := 0
	for {
		live, zombies := pppdProcs(t, n)
		if len(live) != 1 || len(zombies) != 0 {
			t.Fatalf("%s: %d pppd running %v and %d zombies %v, want exactly one", what, len(live), live, len(zombies), zombies)
		}
		if pid != 0 && live[0] != pid {
			t.Fatalf("%s: pppd %d became %d inside the window", what, pid, live[0])
		}
		pid = live[0]
		if !time.Now().Before(deadline) {
			return pid
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// sessionCarries reads both families of an open session: the negotiated states, and a ping of a
// target behind the concentrator in each.
func sessionCarries(t testing.TB, b *Box, what string) {
	t.Helper()
	st := statusOf(b, "ppp0")
	if st["status"] != "connected" || st["ipcp-state"] != "opened" || st["ipv6cp-state"] != "opened" {
		t.Errorf("%s: status %v ipcp %v ipv6cp %v", what, st["status"], st["ipcp-state"], st["ipv6cp-state"])
	}
	if _, err := b.NS.Try("ping", "-c", "2", "-i", "0.2", "-W", "2", "203.0.113.1"); err != nil {
		t.Errorf("%s: no IPv4 traffic through the session", what)
	}
	if !b.NS.Ping("fe80::1%ppp0") {
		t.Errorf("%s: no IPv6 traffic through the session (the peer's link-local address)", what)
	}
}

// T-PPP-PROC-1: pppd processes after changes. A setting that needs a new pppd ends the old one and
// starts one, a setting that doesn't leaves the pppd alone, a burst of changes ends with one, and
// a pppd of settings that changed while the core was down is ended and waited for before the new
// one dials. After every step the table has exactly one pppd, and a pid that was replaced is gone
// from /proc, zombie included.
func TestPPPDCountAfterSettingsChange(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	isp.IP("addr", "add", "203.0.113.1/32", "dev", "lo")
	startConcentrator(t, isp, concConf{Iface: "isp0.7", ACName: "test-ac"})
	b.Start()
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(nil))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	waitConnected(t, b, "ppp0", 20*time.Second)
	first := onePppd(t, b.NS, "the first session", 3*time.Second)
	sessionCarries(t, b, "the first session")

	// Settings that restart pppd: each ends the old one, and the new one is the only one.
	restarts := []obj{{"max-mtu": 1400, "max-mru": 1400}, {"lcp-echo-interval": 3, "lcp-echo-failure": 4}, {"service-name": ""}, {"use-ipv6": "no", "add-default-route6": false}, {"use-ipv6": "yes", "add-default-route6": true}}
	old := first
	for _, set := range restarts {
		if v, ok := set["service-name"]; ok && v == "" {
			set = obj{"ac-name": "test-ac"}
		}
		x := b.Begin()
		x.Set("/interface/pppoe-client", "ppp0", set)
		x.Commit()
		var now int
		eventually(t, 25*time.Second, "a new pppd for "+toJSON(set), func() bool {
			live, _ := pppdProcs(t, b.NS)
			if len(live) == 1 && live[0] != old {
				now = live[0]
				return true
			}
			return false
		})
		waitConnected(t, b, "ppp0", 25*time.Second)
		if got := onePppd(t, b.NS, "after "+toJSON(set), 6*time.Second); got != now {
			t.Errorf("after %s the pppd is %d, not the %d that appeared", toJSON(set), got, now)
		}
		if !pidGone(old) {
			t.Errorf("after %s the old pppd %d is still in the process table", toJSON(set), old)
		}
		if set["use-ipv6"] == "no" {
			if st := statusOf(b, "ppp0"); st["ipv6cp-state"] == "opened" {
				t.Errorf("use-ipv6 no, and IPv6CP is %v", st["ipv6cp-state"])
			}
		} else {
			sessionCarries(t, b, "after "+toJSON(set))
		}
		old = now
	}

	// The control that the count sees a stable pppd: a setting that needs no restart (the comment is
	// kept by the control plane) leaves the same pid, and the interface.
	idx := b.NS.Index("ppp0")
	x = b.Begin()
	x.Set("/interface/pppoe-client", "ppp0", obj{"comment": "changed"})
	x.Commit()
	if got := onePppd(t, b.NS, "after a comment", 5*time.Second); got != old || b.NS.Index("ppp0") != idx {
		t.Errorf("a comment changed the pppd from %d to %d, or remade the interface", old, got)
	}

	// A burst: three commits as fast as they go. However they interleave, one pppd is left, and it
	// is not any that was there before.
	before := map[int]bool{old: true}
	for _, set := range []obj{{"max-mtu": 1380, "max-mru": 1380}, {"max-mtu": 1390, "max-mru": 1390}, {"max-mtu": 1400, "max-mru": 1400}} {
		x := b.Begin()
		x.Set("/interface/pppoe-client", "ppp0", set)
		x.Commit()
	}
	waitConnected(t, b, "ppp0", 30*time.Second)
	last := onePppd(t, b.NS, "after a burst of commits", 8*time.Second)
	if before[last] {
		t.Errorf("after a burst the pppd is still the old %d", last)
	}
	for p := range before {
		if !pidGone(p) {
			t.Errorf("pppd %d from before the burst is still in the process table", p)
		}
	}
	if mtu := b.NS.MTU("ppp0"); mtu != 1400 {
		t.Errorf("the last of the burst, max-mtu 1400, left an MTU of %d", mtu)
	}
	sessionCarries(t, b, "after a burst")

	// Disabled: none. Enabled: one.
	x = b.Begin()
	x.Set("/interface/pppoe-client", "ppp0", obj{"disabled": true})
	x.Commit()
	eventually(t, 20*time.Second, "no pppd once disabled", func() bool {
		live, z := pppdProcs(t, b.NS)
		return len(live) == 0 && len(z) == 0 && pidGone(last)
	})
	x = b.Begin()
	x.Set("/interface/pppoe-client", "ppp0", obj{"disabled": false})
	x.Commit()
	waitConnected(t, b, "ppp0", 25*time.Second)
	again := onePppd(t, b.NS, "after enabling again", 4*time.Second)
	sessionCarries(t, b, "after enabling again")

	// The core's restart with nothing changed: the same pppd is taken over, never a second one
	// beside it (the control for the next step).
	b.Kill()
	b.Start()
	waitConnected(t, b, "ppp0", 20*time.Second)
	if got := onePppd(t, b.NS, "after a restart of the core", 5*time.Second); got != again {
		t.Errorf("a restart with nothing changed replaced pppd %d with %d", again, got)
	}
	if !strings.Contains(b.Log(), "taking over a running pppd") {
		t.Error("the restart with nothing changed didn't say it took the pppd over")
	}

	// The settings changed while the core was down, as the core's record of what its pppd was
	// started with: the record is made to name settings the config no longer has. The old pppd is
	// still running when the core comes back; it is told to stop, waited for, and only then is the
	// new one started, so at no look are there two.
	b.Kill()
	stale := false
	filepath.Walk(filepath.Join(b.dir, "root"), func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || info.Name() != "ppp.json" {
			return nil
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		var rec map[string]any
		if json.Unmarshal(raw, &rec) != nil {
			return nil
		}
		clients, _ := rec["clients"].(map[string]any)
		for _, c := range clients {
			if cm, ok := c.(map[string]any); ok && cm["pid"] != nil {
				cm["restart"] = "settings-from-before"
				stale = true
			}
		}
		out, _ := json.Marshal(rec)
		os.WriteFile(p, out, 0o600)
		return nil
	})
	if !stale {
		t.Fatal("the core's record of the running pppd wasn't found, so there is nothing to make stale")
	}
	if live, _ := pppdProcs(t, b.NS); len(live) != 1 || live[0] != again {
		t.Fatalf("with the core down the pppd should still be %d: %v", again, live)
	}
	// The old pppd is stopped, as a hung one is, so it ignores the SIGTERM until it is killed: the
	// new one must not dial beside it. A core that doesn't wait would show two pppd for seconds.
	if err := syscall.Kill(again, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	b.Start()
	// Look at the table as fast as it can be read until the new session is up: never two.
	most := 0
	var saw []int
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		live, zombies := pppdProcs(t, b.NS)
		if len(live)+len(zombies) > most {
			most = len(live) + len(zombies)
		}
		for _, p := range live {
			if len(saw) == 0 || saw[len(saw)-1] != p {
				saw = append(saw, p)
			}
		}
		if st := statusOf(b, "ppp0"); st["status"] == "connected" && len(live) == 1 && live[0] != again {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if waited := time.Since(started); waited < 9*time.Second {
		t.Errorf("the new pppd was up %s after the core started, while the old one ignored SIGTERM for the grace period of 10 s", waited.Round(100*time.Millisecond))
	}
	if !strings.Contains(b.Log(), "the old pppd ignored the stop, killing it") {
		t.Error("the core didn't say it had to kill the old pppd")
	}
	if most > 1 {
		t.Errorf("up to %d pppd (or zombies) at one look while the stale one was replaced; pids seen in order %v", most, saw)
	}
	replaced := onePppd(t, b.NS, "after the stale pppd was replaced", 6*time.Second)
	if replaced == again || !pidGone(again) {
		t.Errorf("the stale pppd %d is still there, or was kept (now %d)", again, replaced)
	}
	sessionCarries(t, b, "after the stale pppd was replaced")
	if strings.Contains(b.Log(), "taking over a running pppd") {
		t.Error("the pppd of other settings was taken over instead of being replaced")
	}
}

func toJSON(v any) string {
	out, _ := json.Marshal(v)
	return string(out)
}

// coreFDs reads the core's open descriptors from /proc: how many, and what each is.
func coreFDs(t testing.TB, b *Box) (int, map[string]int) {
	t.Helper()
	pid := b.corePid(t)
	ents, err := os.ReadDir("/proc/" + strconv.Itoa(pid) + "/fd")
	if err != nil {
		t.Fatalf("the core's descriptors: %v", err)
	}
	kinds := map[string]int{}
	for _, e := range ents {
		target, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/fd/" + e.Name())
		if err != nil {
			continue // closed since the listing
		}
		if i := strings.Index(target, ":["); i > 0 {
			target = target[:i]
		}
		kinds[target]++
	}
	return len(ents), kinds
}

// corePid is the daemon's own pid: the process the harness started is ip, which becomes unshare,
// which becomes the daemon, but the one to read is whichever carries the daemon's name.
func (b *Box) corePid(t testing.TB) int {
	t.Helper()
	if b.cmd == nil {
		t.Fatal("the core isn't running")
	}
	pid := b.cmd.Process.Pid
	if comm, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm"); err == nil && strings.TrimSpace(string(comm)) == "flintwalld" {
		return pid
	}
	out, _ := try("ip", "netns", "pids", b.NS.Name)
	for _, f := range strings.Fields(out) {
		if comm, err := os.ReadFile("/proc/" + f + "/comm"); err == nil && strings.TrimSpace(string(comm)) == "flintwalld" {
			n, _ := strconv.Atoi(f)
			return n
		}
	}
	t.Fatalf("no flintwalld in %s", b.NS.Name)
	return 0
}

// failedAttempts counts the attempts the core logged as failed before pppd, from its own log.
func failedAttempts(b *Box, reason string) int {
	n := 0
	for _, l := range strings.Split(b.Log(), "\n") {
		if strings.Contains(l, "attempt failed") && strings.Contains(l, reason) {
			n++
		}
	}
	return n
}

// T-PPP-PROC-2: the core's descriptors across L2TP attempts that fail after the tunnel is up. An
// attempt that gets a PPPoL2TP socket and then can't go on (the password can't be read) must close
// it; one that goes on to pppd and is refused must too. Counted from /proc/<core>/fd with the client
// disabled and everything torn down, before and after many attempts, and the kinds of descriptor
// compared, so a leak of sockets is named. A session working again afterwards is the control that
// these were real attempts, and a session up holding more descriptors than idle is the control that
// the count sees what a client holds.
func TestL2TPFailedAttemptsKeepNoDescriptors(t *testing.T) {
	b := newBox(t, "fw")
	isp, k := l2tpISP(t, b, "lns-fd", "")
	_ = isp
	// With the collector off, a descriptor the code forgets to close stays open: the finalizer of
	// an os.File would close it at the next collection and hide the leak from the count.
	b.Env = append(b.Env, "GOGC=off")
	b.Start()
	secretsBefore := secretFiles(b)
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "203.0.113.2/24", "interface": "lte0"})
	x.Add("/interface/l2tp-client", obj{"name": "l2tp0", "connect-to": "192.0.2.1", "user": "alice", "password": "secret1",
		"underlay-gateway": "203.0.113.1", "reconnect-delay": "1s", "reconnect-max-delay": "1s"})
	x.Commit()
	defer pppDebug(t, b, "l2tp0")
	defer func() {
		if t.Failed() {
			t.Logf("server log: %s", k.Log())
		}
	}()
	connected := func(what string) {
		eventually(t, 40*time.Second, "l2tp0 connected "+what, func() bool {
			st := b.Status("/interface/l2tp-client", "l2tp0")
			return st["status"] == "connected" && st["ipcp-state"] == "opened" && st["ipv6cp-state"] == "opened"
		})
	}
	connected("first")
	if _, err := b.NS.Try("ping", "-c", "2", "-W", "2", "192.0.2.1"); err != nil {
		t.Error("no IPv4 traffic through the first session")
	}
	if !b.NS.Ping("fe80::1%l2tp0") {
		t.Error("no IPv6 traffic through the first session")
	}
	// The client's password is the one secret its commit made.
	secret := ""
	for p := range secretFiles(b) {
		if !secretsBefore[p] {
			if secret != "" {
				t.Fatalf("the commit made more than one secret: %s and %s", secret, p)
			}
			secret = p
		}
	}
	if secret == "" {
		t.Fatal("the client's secret wasn't found under the core's root")
	}
	good, err := os.ReadFile(secret)
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	json.Unmarshal(good, &f)
	f["ciphertext"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
	bad, _ := json.Marshal(f)

	// idle turns the client off and reads the core's descriptors once nothing of it is left.
	idle := func() (int, map[string]int) {
		x := b.Begin()
		x.Set("/interface/l2tp-client", "l2tp0", obj{"disabled": true})
		x.Commit()
		eventually(t, 30*time.Second, "the client to be gone", func() bool {
			live, z := pppdProcs(t, b.NS)
			return len(live) == 0 && len(z) == 0 && b.Status("/interface/l2tp-client", "l2tp0")["status"] == "disabled"
		})
		time.Sleep(3 * time.Second)
		return coreFDs(t, b)
	}
	enable := func() {
		x := b.Begin()
		x.Set("/interface/l2tp-client", "l2tp0", obj{"disabled": false})
		x.Commit()
	}
	base, baseKinds := idle()
	t.Logf("idle: %d descriptors %v", base, baseKinds)

	// 1. The password can't be read. The secret's file is damaged, so each attempt dials the tunnel,
	// gets its socket, and fails on the secret.
	if err := os.WriteFile(secret, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	attempts0 := failedAttempts(b, "the password can't be read")
	enable()
	eventually(t, 90*time.Second, "20 attempts that fail on the password", func() bool { return failedAttempts(b, "the password can't be read")-attempts0 >= 20 })
	// A reading taken while an attempt may be in flight, logged beside the idle ones.
	mid, midKinds := coreFDs(t, b)
	after, afterKinds := idle()
	n := failedAttempts(b, "the password can't be read") - attempts0
	t.Logf("password unreadable: %d descriptors idle before, %d idle after %d failed attempts (%d mid-attempt); before %v after %v mid %v", base, after, n, mid, baseKinds, afterKinds, midKinds)
	if after > base {
		t.Errorf("the core holds %d descriptors after %d attempts that failed on the password, %d before: %v then %v", after, n, base, baseKinds, afterKinds)
	}
	if err := os.WriteFile(secret, good, 0o600); err != nil {
		t.Fatal(err)
	}
	enable()
	connected("once the secret is readable again")
	if _, err := b.NS.Try("ping", "-c", "2", "-W", "2", "192.0.2.1"); err != nil {
		t.Error("no IPv4 traffic once the secret is readable again")
	}
	if !b.NS.Ping("fe80::1%l2tp0") {
		t.Error("no IPv6 traffic once the secret is readable again")
	}

	// 2. The login is refused: the tunnel and session come up, pppd is started with the socket and
	// the server turns it away, over and over.
	x = b.Begin()
	x.Set("/interface/l2tp-client", "l2tp0", obj{"password": "not-the-password"})
	x.Commit()
	dials0 := strings.Count(b.Log(), "msg=dialling")
	eventually(t, 150*time.Second, "10 attempts that pppd runs and the server refuses", func() bool {
		return strings.Count(b.Log(), "msg=dialling")-dials0 >= 10 && b.Status("/interface/l2tp-client", "l2tp0")["status"] != "connected"
	})
	after2, afterKinds2 := idle()
	t.Logf("login refused: %d descriptors idle after %d attempts, %d at the start; after %v", after2, strings.Count(b.Log(), "msg=dialling")-dials0, base, afterKinds2)
	if after2 > base {
		t.Errorf("the core holds %d descriptors after refused logins, %d before: %v then %v", after2, base, baseKinds, afterKinds2)
	}
	// And no pppd left behind by all those attempts.
	if live, z := pppdProcs(t, b.NS); len(live) > 0 || len(z) > 0 {
		t.Errorf("%d pppd and %d zombies after the refused logins: %v %v", len(live), len(z), live, z)
	}

	// The control: the right password gets the session back.
	x = b.Begin()
	x.Set("/interface/l2tp-client", "l2tp0", obj{"password": "secret1", "disabled": false})
	x.Commit()
	connected("with the right password")
	up, _ := coreFDs(t, b)
	t.Logf("a session is up: %d descriptors", up)
	if up <= base {
		t.Errorf("with a session up the core holds %d descriptors, %d idle: the count doesn't see a session", up, base)
	}
}

// secretFiles lists the stored secrets under the core's root.
func secretFiles(b *Box) map[string]bool {
	out := map[string]bool{}
	filepath.Walk(filepath.Join(b.dir, "root"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && filepath.Base(filepath.Dir(p)) == "secrets" && strings.HasSuffix(p, ".json") {
			out[p] = true
		}
		return nil
	})
	return out
}

// pppPeerRig is a rig on the peer for one kind of client, committed and waiting to be looked at.
func pppPeerRig(t *testing.T, p *peerLab, kind string) *ispRig {
	t.Helper()
	switch kind {
	case "pppoe":
		r := newISPRig(t, p, "pppoe", "GOGC=off")
		r.parentMTU, r.pd = 1508, p.pd
		client := obj{"name": "ppp0", "interface": "wan0"}
		if p.service != "" {
			client["service-name"] = p.service
		}
		r.parent = "wan0"
		r.commit(func(x *Tx) { x.Add("/interface/ethernet", obj{"default-name": "wan0", "mtu": 1508}) }, client)
		return r
	case "l2tp-ipv4":
		if p.l2tpServer == "" || p.l2tpLocal == "" {
			t.Skip("FW_PEER_L2TP_SERVER or FW_PEER_L2TP_LOCAL unset: the peer has no L2TP address here")
		}
		r := newISPRig(t, p, "l2tp", "GOGC=off")
		r.server, r.pd = p.l2tpServer, p.l2tpPD
		r.commit(func(x *Tx) {
			x.Add("/interface/ethernet", obj{"default-name": "wan0"})
			x.Add("/ip/address", obj{"address": p.l2tpLocal, "interface": "wan0"})
		}, obj{"name": "l2tp0", "connect-to": p.l2tpServer, "underlay-interface": "wan0"})
		return r
	default: // l2tp-ipv6
		if p.l2tpServer6 == "" || p.l2tpLocal6 == "" {
			t.Skip("FW_PEER_L2TP_SERVER6 or FW_PEER_L2TP_LOCAL6 unset: the peer has no IPv6 L2TP address here")
		}
		r := newISPRig(t, p, "l2tp", "GOGC=off")
		r.server = netip.MustParseAddr(p.l2tpServer6).String()
		r.maxMTU = 1440
		r.b.NS.IP("link", "set", "wan0", "up")
		r.commit(func(x *Tx) {
			x.Add("/interface/ethernet", obj{"default-name": "wan0"})
			x.Add("/ipv6/address", obj{"address": p.l2tpLocal6, "interface": "wan0", "no-dad": true})
		}, obj{"name": "l2tp0", "connect-to": r.server, "underlay-interface": "wan0", "max-mtu": 1440, "max-mru": 1440})
		return r
	}
}

// T-PEER-6: the same two checks against the independent server: after a setting that restarts pppd
// there is one pppd, the old one gone, and the new session carries traffic; and for L2TP, many
// refused logins (the peer turns a wrong password away) leave the core's descriptors where they
// were, over an IPv4 underlay and an IPv6 one. PPPoE has no socket of its own to leak, so it has
// the count only. What the peer can't do (RA on PPP, so the IPv6 default and SLAAC checks of back)
// is a skip with its reason, from the wire.
func TestPeerPPPDAndDescriptors(t *testing.T) {
	p := peerLabOf(t)
	for _, kind := range []string{"pppoe", "l2tp-ipv4", "l2tp-ipv6"} {
		t.Run(kind, func(t *testing.T) {
			r := pppPeerRig(t, p, kind)
			defer r.debug()
			r.waitUp(t, 90*time.Second, 0)
			first := onePppd(t, r.b.NS, kind+": the first session", 3*time.Second)
			r.back(t)
			n := len(r.history())
			x := r.b.Begin()
			x.Set(r.path, r.name, obj{"lcp-echo-interval": 3, "lcp-echo-failure": 4})
			x.Commit()
			eventually(t, 30*time.Second, "a new pppd", func() bool {
				live, _ := pppdProcs(t, r.b.NS)
				return len(live) == 1 && live[0] != first
			})
			r.waitUp(t, 90*time.Second, n)
			second := onePppd(t, r.b.NS, kind+": after a setting that restarts pppd", 6*time.Second)
			if !pidGone(first) {
				t.Errorf("the old pppd %d is still in the process table", first)
			}
			if got := strings.Join(strings.Fields(pppdArgsOf(second)), " "); !strings.Contains(got, "lcp-echo-interval 3 lcp-echo-failure 4") {
				t.Errorf("the new pppd %d doesn't have the new settings: %s", second, got)
			}
			r.back(t)
			if kind == "pppoe" {
				return
			}
			// Refused logins.
			idle := func() (int, map[string]int) {
				x := r.b.Begin()
				x.Set(r.path, r.name, obj{"disabled": true})
				x.Commit()
				eventually(t, 40*time.Second, "the client to be gone", func() bool {
					live, z := pppdProcs(t, r.b.NS)
					return len(live) == 0 && len(z) == 0 && r.status()["status"] == "disabled"
				})
				time.Sleep(r.p.settle)
				return coreFDs(t, r.b)
			}
			base, baseKinds := idle()
			x = r.b.Begin()
			x.Set(r.path, r.name, obj{"password": "not-the-password", "disabled": false, "reconnect-delay": "1s", "reconnect-max-delay": "2s"})
			x.Commit()
			dials0 := strings.Count(r.b.Log(), "msg=dialling")
			eventually(t, 240*time.Second, "8 attempts the peer refuses", func() bool {
				return strings.Count(r.b.Log(), "msg=dialling")-dials0 >= 8
			})
			after, afterKinds := idle()
			t.Logf("%s: %d descriptors idle before, %d idle after %d refused attempts; %v then %v", kind, base, after, strings.Count(r.b.Log(), "msg=dialling")-dials0, baseKinds, afterKinds)
			if after > base {
				t.Errorf("the core holds %d descriptors after refused logins, %d before: %v then %v", after, base, baseKinds, afterKinds)
			}
			// The control: the right password gets a session back, which holds more.
			x = r.b.Begin()
			x.Set(r.path, r.name, obj{"password": p.password, "disabled": false})
			x.Commit()
			r.waitUp(t, 90*time.Second, len(r.history()))
			if up, _ := coreFDs(t, r.b); up <= base {
				t.Errorf("with a session up the core holds %d descriptors, %d idle: the count doesn't see a session", up, base)
			}
		})
	}
}

// pppdArgsOf reads a pppd's arguments from /proc by pid.
func pppdArgsOf(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return ""
	}
	return strings.Map(func(r rune) rune {
		if r == 0 {
			return ' '
		}
		return r
	}, string(b))
}
