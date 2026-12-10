//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// T-CT-9: an active-only container moves with failover.
//
// WRITTEN, NOT RUN: HA tests need the patched libnetfilter_conntrack, which only the HA-capable net VM has, and
// that VM was held by another run when this was written. Run it there, alone:
//
//	env -C <worktree> VM=root@<9101> SSH=/c/Windows/System32/OpenSSH/ssh.exe SCP="/c/Windows/System32/OpenSSH/scp.exe -O" \
//	  DIR=/opt/fw-ctha RUN=ctha NET_ONLY=1 FW_CT_REG=/root/reg FW_CT_CRUN=/root/ctlab/crun \
//	  sh test/lab/run-net-tests.sh -test.v -test.run '^TestContainerFailsOver$'
//
// 9101 needs what a container box needs (test/lab/setup-container-box.sh and
// setup-container-registry.sh, and rawsend at /root/rawsend for the image), and keepalived and
// conntrackd (requireHADaemons).
//
// What it does not settle, because it could not be tried: two cores on one VM share the pool
// zroot, the cgroup parent flintwall-containers, /run/flintwall/ctr and the manager's socket path,
// where the 2026-11-08 round had one VM each. The container is held `disabled` on the standby, so the
// two managers are never up together except across a failover, where the giving-up box stops
// first; the test relies on that. It also relies on `install` and `pull` on the second box
// tolerating what the first made in the shared pool. If either fails, the failure says which step,
// and the answer is a core flag for the run directory and pool, or two VMs (CT-HA-1).

// ctPairRegistry serves the lab registry from the pair's server namespace over TLS on both families,
// with the CA, the key that signed it and the pieces of a component, like newCTLab does for one box.
func ctPairRegistry(t *testing.T, p *haPair) *ctLab {
	t.Helper()
	regSrc := os.Getenv("FW_CT_REG")
	if regSrc == "" {
		regSrc = "/root/reg"
	}
	for _, f := range []string{"data", "cosign.pub", "other.pub", "digests.txt"} {
		if _, err := os.Stat(filepath.Join(regSrc, f)); err != nil {
			prereq(t, "the registry's directory %s lacks %s (test/lab/setup-container-registry.sh makes it)", regSrc, f)
		}
	}
	if _, err := exec.LookPath("docker-registry"); err != nil {
		prereq(t, "no docker-registry on this VM")
	}
	l := &ctLab{t: t, regSrc: regSrc, parts: ctParts(t), key: newCTKey(t), digests: map[string]string{}, wan: p.server}
	l.regDir = filepath.Join(t.TempDir(), "reg")
	run(t, "cp", "-a", regSrc, l.regDir)
	run(t, "rm", "-rf", filepath.Join(l.regDir, "img"))
	rd := func(n string) string {
		d, err := os.ReadFile(filepath.Join(l.regDir, n))
		if err != nil {
			t.Fatal(err)
		}
		return string(d)
	}
	l.trusted, l.other = rd("cosign.pub"), rd("other.pub")
	l.caPEM = ctCA(t, l.regDir)
	for _, ln := range strings.Split(rd("digests.txt"), "\n") {
		if f := strings.Fields(ln); len(f) == 2 {
			l.tags = append(l.tags, f[0])
		}
	}
	cfg := fmt.Sprintf("version: 0.1\nstorage:\n  filesystem:\n    rootdirectory: %s\nhttp:\n  addr: :443\n  tls:\n    certificate: %s\n    key: %s\n",
		filepath.Join(l.regDir, "data"), filepath.Join(l.regDir, "srv.pem"), filepath.Join(l.regDir, "srv.key"))
	cfgPath := filepath.Join(l.regDir, "config.yml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := exec.Command("ip", "netns", "exec", p.server.Name, "docker-registry", "serve", cfgPath)
	var regLog lockedBuffer
	reg.Stdout, reg.Stderr = &regLog, &regLog
	if err := reg.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reg.Process.Kill(); reg.Wait() })
	eventually(t, 15*time.Second, "the registry answers", func() bool {
		_, err := p.server.Try("curl", "-sS", "--max-time", "2", "--cacert", filepath.Join(l.regDir, "ca.pem"), "--resolve", ctReg+":443:127.0.0.1", "https://"+ctReg+"/v2/")
		return err == nil
	})
	return l
}

// forBox makes the lab's view of one box of the pair: the same registry, trust and pieces, the box's
// own upload directory, and its registry names.
func (l *ctLab) forBox(b *Box) *ctLab {
	c := *l
	c.b = b
	c.upload = filepath.Join(b.dir, "root", "upload", "container")
	if err := os.MkdirAll(c.upload, 0o755); err != nil {
		l.t.Fatal(err)
	}
	return &c
}

// TestContainerFailsOver is T-CT-9: a container in /system/ha active-only runs on the active box alone,
// held disabled on the standby with no manager, and moves with a planned failover each way and with an
// unplanned one (the active losing its links), reached from the far side of the WAN through the VIP
// on IPv4 and IPv6 each time. Read from the kernel: the host end and the processes on each box, the
// container's address answering from the peer. The controls: before any of it the container answers
// through the VIP, and after each move the box that gave it up is the one that is held.
func TestContainerFailsOver(t *testing.T) {
	requireHADaemons(t)
	ctForceClean(t)
	// Each core resolves the registry names to the pair's server: a copy of /etc/hosts with them added
	// is bound over it in the core's mount namespace, as the cores start before the test knows more.
	hosts := fmt.Sprintf("%s %s\n%s %s\n%s %s\n%s %s\n", "198.51.100.10", ctReg4, "2001:db8:2::10", ctReg6, "198.51.100.10", ctReg, "2001:db8:2::10", ctReg)
	run(t, "sysctl", "-qw", "user.max_user_namespaces=63000")
	// The registry's CA reaches both boxes as the registry row's ca-pem, which replicates (HA-CT-3): it is in
	// neither core's system bundle, so a pull that works on B proves the replicated row carried it.
	haPre = "mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup; " +
		"h=$(mktemp) && { printf '" + hosts + "'; grep -v example.net /etc/hosts; } > $h && chmod 644 $h && mount --bind $h /etc/hosts"
	// Two cores on one machine: each gets its own manager directory and datasets (CT-HA-1), so the
	// pair shares only the kernel and the pool's file, where two boxes would share nothing.
	haBoxArgs = func(i int) []string {
		n := []string{"a", "b"}[i]
		return []string{"--container-run-dir", "/run/flintwall/ctr-" + n, "--container-dataset", "zroot/data/ct-" + n, "--container-cgroup", "flintwall-containers-" + n, "--container-ns-dir", "/run/flintwall/ctns-" + n,
			// The user-namespace limit is one number for the whole kernel, which each core sets to what its own
			// containers need (0 on the box holding them disabled). Two cores would undo each other, so each
			// gets a plain file in its place and the real limit is set high here: what is read back is the
			// core's decision, not the kernel's knob (CT-HA-1). (A bind mount over /proc/sys would stop crun
			// mounting proc in the container.)
			"--container-userns-file", filepath.Join(os.TempDir(), "fwnet-userns-"+runTag+n)}
	}
	defer func() { haPre, haBoxArgs = "", nil }()
	p := newHAPair(t, nil)
	t.Cleanup(func() {
		for _, b := range []*Box{p.a, p.b} {
			x := b.Begin()
			x.Set("/container/settings", "", obj{"disabled": true})
			x.commitAcked()
		}
		for i := 0; i < 30 && pidAlive("flintwall-ctr"); i++ {
			time.Sleep(500 * time.Millisecond)
		}
		p.a.Stop()
		p.b.Stop()
		ctForceClean(t)
	})
	// The container network is its own, so the pair's LAN and WAN addressing is left alone. The WAN
	// peer reaches it through the WAN VIP.
	p.server.IP("route", "add", "198.18.0.0/24", "via", "198.51.100.1")
	p.server.IP("-6", "route", "add", "2001:db8:3::/64", "via", "fe80::1", "dev", "e0")

	reg := ctPairRegistry(t, p)
	la, lb := reg.forBox(p.a), reg.forBox(p.b)
	keyFile := filepath.Join(ctKeyDir, "fwnet-"+runTag+"cth.pub")
	if err := os.MkdirAll(ctKeyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte(reg.key.publicFile()), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(keyFile) })
	for _, l := range []*ctLab{la, lb} {
		for _, tag := range l.tags {
			l.digests[tag] = l.registryDigest(tag)
		}
	}

	// The component on both boxes: an action, not config.
	la.install("0.13.9")
	lb.install("0.13.9") // the second install meets what the first made in the shared pool: see the header
	// The pair's config, committed on A, the config primary; it reaches B.
	x := p.a.Begin()
	x.Set("/ip/settings", "", obj{"forward": true})
	x.Set("/ipv6/settings", "", obj{"forward": true})
	x.Add("/interface/bridge", obj{"name": "ctnet-apps"})
	x.Add("/ip/address", obj{"address": "198.18.0.1/24", "interface": "ctnet-apps"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:3::1/64", "interface": "ctnet-apps", "no-dad": true})
	x.Add("/firewall/zone", obj{"name": "APPS", "interfaces": []string{"ctnet-apps"}})
	x.Add("/firewall/policy", obj{"from": "self", "to": "WAN", "default-action": "accept"})
	x.Add("/firewall/policy", obj{"from": "WAN", "to": "APPS", "default-action": "accept"})
	x.Add("/firewall/policy", obj{"from": "APPS", "to": "WAN", "default-action": "accept"})
	if r := x.commitAcked(); r.Status != "applied" && r.Status != "no-change" {
		t.Fatalf("the network config on A: %s\n%s\n%s", r.Status, r.raw, p.a.Log())
	}
	// Addresses are each box's own: B's bridge arrives with the shared config and B gives it its address,
	// as the container rows are refused on a box whose bridge has none (E-CT-17), and B would otherwise
	// refuse the primary's revision.
	eventually(t, 30*time.Second, "B has the bridge", func() bool {
		for _, r := range p.b.Rows("/rest/interface/bridge") {
			if r["name"] == "ctnet-apps" {
				return true
			}
		}
		return false
	})
	y := p.b.Begin()
	y.Add("/ip/address", obj{"address": "198.18.0.1/24", "interface": "ctnet-apps"})
	y.Add("/ipv6/address", obj{"address": "2001:db8:3::1/64", "interface": "ctnet-apps", "no-dad": true})
	if r := y.commitAcked(); r.Status != "applied" && r.Status != "no-change" {
		t.Fatalf("the bridge's addresses on B: %s\n%s\n%s", r.Status, r.raw, p.b.Log())
	}
	x = p.a.Begin()
	for _, h := range []struct{ name, host string }{{"lab4", ctReg4}, {"lab6", ctReg6}, {"lab", ctReg}} {
		x.Add("/container/registry", obj{"name": h.name, "host": h.host, "trusted-key": []string{strings.TrimSpace(reg.trusted)}, "ca-pem": reg.caPEM})
	}
	x.Add("/container/network", obj{"name": "apps", "interface": "ctnet-apps"})
	x.Add("/container/image", obj{"digest": reg.digests[ctReference], "reference": reg.ref(ipv4, ctReference)})
	t1 := x.Add("/container", reg.toolRow("t1", obj{"name": "t1", "address": "198.18.0.10", "address6": "2001:db8:3::10"}))
	x.Set("/container/settings", "", obj{"disabled": false})
	x.Set("/system/ha", "", obj{"active-only": []string{"/container:t1"}})
	if r := x.commitAcked(); r.Status != "applied" && r.Status != "no-change" {
		t.Fatalf("the container config on A: %s\n%s\n%s", r.Status, r.raw, p.a.Log())
	}
	// The image is in A's store. B holds t1 as the standby and its manager runs for pulls (HA-CT-2), so B
	// can be given the image before it needs it, from the registry the replicated row names, with the CA
	// that row carries (HA-CT-3: B has no other way to trust it). B's row has the same ca-pem as A's.
	la.pullImage(ipv4, ctReference)
	eventually(t, 60*time.Second, "B has the registry rows with their CA", func() bool {
		n := 0
		for _, r := range p.b.Rows("/rest/container/registry") {
			if strings.Contains(fmt.Sprint(r["ca-pem"]), "BEGIN CERTIFICATE") {
				n++
			}
		}
		return n == 3
	})
	if st := fmt.Sprint(p.b.Status("/system/ha/status", "")["sync-blocked"]); st != "" {
		t.Errorf("B's sync is blocked with the registries replicated: %s", st)
	}
	eventually(t, 60*time.Second, "B's manager runs while it holds t1", func() bool {
		return fmt.Sprint(p.b.Status("/container/settings", "")["manager-running"]) == "true"
	})
	y = p.b.Begin()
	if code, out := lb.pull(y, lb.ref(ipv4, ctReference)); code != 200 {
		t.Fatalf("pull on the standby B: %d %v\n%s", code, out, p.b.Log())
	}
	y.Discard()

	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for i, b := range []*Box{p.a, p.b} {
			code, data := b.do("GET", "/rest/container/"+t1+"/status", "", nil)
			t.Logf("%s: t1 status %d %.600s", b.NS.Name, code, data)
			var errs []string
			for _, ln := range strings.Split(b.Log(), "\n") {
				if (strings.Contains(ln, "ERROR") || strings.Contains(ln, "panic") || strings.Contains(ln, "ctr")) && !strings.Contains(ln, "zfs event") {
					errs = append(errs, ln)
				}
			}
			t.Logf("%s: log lines: %s", b.NS.Name, lastBytes(strings.Join(errs, "\n"), 2500))
			log, _ := os.ReadFile("/run/flintwall/ctr-" + []string{"a", "b"}[i] + "/manager.log")
			if len(log) > 1500 {
				log = log[len(log)-1500:]
			}
			t.Logf("%s: manager log ends: %s", b.NS.Name, log)
			out, _ := exec.Command("sh", "-c", "for f in $(find /run/flintwall/ctr-"+[]string{"a", "b"}[i]+" /tmp/fwnet*/root/container -type f -size -30k 2>/dev/null | grep -v '/image' | head -12); do echo \"== $f\"; tail -c 700 $f; done").CombinedOutput()
			t.Logf("%s: container output files: %s", b.NS.Name, out)
		}
	})
	state := func(b *Box, id string) string { return fmt.Sprint(b.Status("/container", id)["state"]) }
	hostEnd := func(b *Box, id string) string { return fmt.Sprint(b.Status("/container", id)["veth-interface"]) }
	// reached asks the WAN peer, through the VIP, for both families.
	reached := func(what string, want bool) {
		t.Helper()
		for _, f := range both {
			f := f
			addr := f.pick("198.18.0.10", "2001:db8:3::10")
			if want {
				eventually(t, 30*time.Second, what+": "+f.name+": the peer reaches the container through the VIP", func() bool { return p.server.Ping(addr) })
			} else if p.server.Ping(addr) {
				t.Errorf("%s: %s: the peer reaches the container, which should be on neither box", what, f.name)
			}
		}
	}
	onlyOn := func(what string, on, off *Box) {
		t.Helper()
		eventually(t, 90*time.Second, what+": t1 runs on "+on.NS.Name, func() bool { return state(on, t1) == "running" })
		eventually(t, 60*time.Second, what+": t1 is held on "+off.NS.Name, func() bool { return state(off, t1) != "running" && state(off, t1) != "starting" })
		// The box that holds it has the container manager, for pulls (HA-CT-2), and nothing of t1 in a cgroup.
		eventually(t, 60*time.Second, what+": the container manager runs on "+off.NS.Name+" with t1 not started", func() bool {
			return fmt.Sprint(off.Status("/container/settings", "")["manager-running"]) == "true"
		})
		if b, _ := os.ReadFile("/sys/fs/cgroup/flintwall-containers-" + map[*Box]string{p.a: "a", p.b: "b"}[off] + "/" + t1 + "/cgroup.procs"); strings.TrimSpace(string(b)) != "" {
			t.Errorf("%s: t1 has processes on %s, which holds it: %s", what, off.NS.Name, b)
		}
		if e := hostEnd(on, t1); e == "" || !on.NS.Has(e) {
			t.Errorf("%s: no host end %q for t1 on %s", what, e, on.NS.Name)
		}
		links, _ := off.NS.Try("ip", "-o", "link")
		for _, d := range strings.Split(links, "\n") {
			if strings.Contains(d, "container/t1") {
				t.Errorf("%s: the box holding t1 disabled has its host end: %s", what, d)
			}
		}
	}
	p.waitRoles(t, "active", "standby")
	// The kernel's truth about "never on both at once": every 50 ms, whether each box has a process in
	// t1's cgroup (each core has a cgroup parent of its own). A sample with both is the fault; the
	// counts of A alone, B alone and neither are the controls that the sampler sees each.
	var (
		mu                      sync.Mutex
		onlyA, onlyB, none, bth int
		stopWatch               = make(chan struct{})
		watchDone               = make(chan struct{})
	)
	occupied := func(n string) bool {
		b, _ := os.ReadFile("/sys/fs/cgroup/flintwall-containers-" + n + "/" + t1 + "/cgroup.procs")
		return strings.TrimSpace(string(b)) != ""
	}
	go func() {
		defer close(watchDone)
		for {
			select {
			case <-stopWatch:
				return
			case <-time.After(50 * time.Millisecond):
			}
			a, b := occupied("a"), occupied("b")
			mu.Lock()
			switch {
			case a && b:
				bth++
			case a:
				onlyA++
			case b:
				onlyB++
			default:
				none++
			}
			mu.Unlock()
		}
	}()
	defer func() {
		close(stopWatch)
		<-watchDone
		mu.Lock()
		defer mu.Unlock()
		t.Logf("t1's processes sampled every 50 ms: on A alone %d, on B alone %d, on neither %d, on both %d", onlyA, onlyB, none, bth)
		if bth != 0 {
			t.Errorf("t1 ran on both boxes at once in %d samples", bth)
		}
		if onlyA == 0 || onlyB == 0 {
			t.Errorf("the sampler never saw t1 on each box alone (A %d, B %d): it proves nothing", onlyA, onlyB)
		}
	}()
	// B takes the container row from A with the rest of the config.
	eventually(t, 60*time.Second, "B has t1's row", func() bool {
		for _, r := range p.b.Rows("/rest/container") {
			if fmt.Sprint(r["id"]) == t1 || fmt.Sprint(r["name"]) == "t1" {
				return true
			}
		}
		return false
	})
	onlyOn("A active", p.a, p.b)
	reached("A active", true)

	// A planned failover from A: t1 on B, off A; and back with clear-failover on A.
	planned := func(b *Box, action string) {
		t.Helper()
		if code, data := b.do("POST", "/rest/system/ha/action/"+action, "", obj{}); code != 200 {
			// Without the patched library takeover-ready is false and a planned failover wants force.
			if code, data = b.do("POST", "/rest/system/ha/action/"+action, "", obj{"force": true}); code != 200 {
				t.Fatalf("%s: %d %s", action, code, data)
			}
		}
	}
	planned(p.a, "failover")
	p.waitRoles(t, "fault", "active")
	// B was given the image while it was the standby, so t1 starts on it with no image-missing step.
	onlyOn("after the failover to B", p.b, p.a)
	reached("B active", true)
	// A comes back as the standby: B stays active (no preempt), t1 stays on B.
	planned(p.a, "clear-failover")
	p.waitRoles(t, "standby", "active")
	onlyOn("A cleared, B still active", p.b, p.a)
	reached("A cleared", true)
	// Planned the other way: from B to A. A has the image from its first run, so t1 starts at once.
	planned(p.b, "failover")
	p.waitRoles(t, "active", "fault")
	onlyOn("after the failover back to A", p.a, p.b)
	reached("A active again", true)
	planned(p.b, "clear-failover")
	p.waitRoles(t, "active", "standby")

	// Unplanned: the active box loses its links; the other takes over and t1 moves. Then the links come
	// back and t1 is on the one active box alone.
	for round := 0; round < 2; round++ {
		act, stb := p.a, p.b
		if p.role(p.b) == "active" {
			act, stb = p.b, p.a
		}
		what := "round " + fmt.Sprint(round+1) + ": " + p.name(act) + " lost its links"
		for _, dev := range []string{"lan0", "wan0"} {
			act.NS.IP("link", "set", dev, "down")
		}
		eventually(t, 60*time.Second, what+": the other box is active", func() bool { return p.role(stb) == "active" && p.role(act) != "active" })
		onlyOn(what, stb, act)
		reached(what, true)
		for _, dev := range []string{"lan0", "wan0"} {
			act.NS.IP("link", "set", dev, "up")
		}
		eventually(t, 60*time.Second, what+": one active box again", func() bool {
			ra, rb := p.role(p.a), p.role(p.b)
			return (ra == "active") != (rb == "active")
		})
		now, other := p.a, p.b
		if p.role(p.b) == "active" {
			now, other = p.b, p.a
		}
		onlyOn(what+", links back", now, other)
		reached(what+", links back", true)
	}
}
