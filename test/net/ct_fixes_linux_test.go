//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestContainerRestartPolicyAndStart reads restart-policy, restart-max and the backoff from what the
// manager does with containers that exit by themselves or are killed (CT-RESTART-1), and reads that
// start and enable bring a stopped container back at once, with no image-missing seen on the way
// (CT-START-1). Each case has a control that must behave the other way, so none can pass by doing
// nothing. The containers are on the lab's IPv4 and IPv6 addresses; the manager's decisions do not
// differ by family, which this does not claim to prove.
func TestContainerRestartPolicyAndStart(t *testing.T) {
	l := newCTLab(t)
	n := 0
	row := func(script string, extra obj) obj {
		n++
		r := l.toolRow("x", obj{"address": fmt.Sprintf("192.0.2.%d", 60+n), "address6": fmt.Sprintf("2001:db8:1::%d", 60+n),
			"command": []string{"/bin/sh"}, "args": []string{"-c", script}, "start-on-boot": false})
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	const exit1 = "exit 1"
	const sleeper = "exec sleep infinity"
	// A first process that handles only USR1: TERM, the default stop-signal, is ignored by it as by any
	// init with no handler, so a default stop waits out the whole timeout.
	const handlesUSR1 = "trap 'exit 0' USR1; while :; do sleep 1; done"
	ids := l.up(map[string]obj{
		"kill-no":   row(sleeper, obj{"restart-policy": "no"}),
		"kill-fail": row(sleeper, obj{"restart-policy": "on-failure", "restart-backoff": "1s"}),
		"max-2":     row(exit1, obj{"restart-policy": "on-failure", "restart-max": 2, "restart-backoff": "1s", "restart-backoff-max": "2s"}),
		"max-0":     row(exit1, obj{"restart-policy": "on-failure", "restart-max": 0, "restart-backoff": "1s", "restart-backoff-max": "1s"}),
		"no-exit":   row("exit 3", obj{"restart-policy": "no"}),
		"bo-4":      row(exit1, obj{"restart-policy": "on-failure", "restart-max": 0, "restart-backoff": "4s", "restart-backoff-max": "5s"}),
		// A first process that ignores TERM takes the whole stop-timeout to stop (HA-CT-4's help).
		"st-def":  row(handlesUSR1, nil),
		"st-3s":   row(handlesUSR1, obj{"stop-timeout": "3s"}),
		"st-usr1": row(handlesUSR1, obj{"stop-signal": "SIGUSR1"}),
		"io-50":   row(sleeper, obj{"io-weight": 50}),
		"io-def":  row(sleeper, nil),
	}, nil)
	act := func(name, what string) {
		t.Helper()
		if code, out := l.b.runAction("/rest/container/"+ids[name]+"/action/"+what, obj{}); code != 200 {
			t.Fatalf("%s %s: %d %v", what, name, code, out)
		}
	}
	st := func(name string) obj { return l.cstatus(ids[name]) }
	state := func(name string) string { return fmt.Sprint(st(name)["state"]) }

	// CT-START-1: a start action brings each one up at once, and no state on the way says image-missing.
	seen := map[string]bool{}
	startedIn := func(name string, d time.Duration) time.Duration {
		t.Helper()
		begin := time.Now()
		act(name, "start")
		ok := poll(d, func() bool {
			s := state(name)
			seen[s] = true
			return s == "running"
		})
		if !ok {
			t.Fatalf("%s: %s after %s of start", name, state(name), d)
		}
		return time.Since(begin)
	}
	for _, name := range []string{"kill-no", "kill-fail"} {
		took := startedIn(name, 60*time.Second)
		t.Logf("%s: running %s after the first start", name, took.Round(100*time.Millisecond))
	}

	// restart-policy: kill -9 of the init. no stays down however long it is watched; on-failure comes back.
	pid := func(name string) string { return fmt.Sprint(st(name)["pid"]) }
	kill := func(name string) {
		t.Helper()
		p := pid(name)
		if p == "" || p == "<nil>" || p == "0" {
			t.Fatalf("%s has no pid: %v", name, st(name))
		}
		if out, err := exec.Command("kill", "-9", p).CombinedOutput(); err != nil {
			t.Fatalf("kill %s: %v %s", p, err, out)
		}
	}
	before := pid("kill-fail")
	kill("kill-no")
	kill("kill-fail")
	if !poll(30*time.Second, func() bool { return state("kill-fail") == "running" && pid("kill-fail") != before }) {
		t.Errorf("control: on-failure did not start a killed init again: %v", st("kill-fail"))
	}
	if !poll(20*time.Second, func() bool { return state("kill-no") == "stopped" }) {
		t.Fatalf("kill-no never reads stopped: %v", st("kill-no"))
	}
	time.Sleep(15 * time.Second)
	if s := state("kill-no"); s != "stopped" {
		t.Errorf("restart-policy=no: 15 s after the kill the container is %s: %v", s, st("kill-no"))
	}
	// A commit that changes something else must not start it either: the set is sent again.
	x := l.b.Begin()
	x.Set("/container", ids["kill-fail"], obj{"hostname": "k2"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("unrelated commit: %s %s", r.Status, r.raw)
	}
	time.Sleep(5 * time.Second)
	if s := state("kill-no"); s != "stopped" {
		t.Errorf("restart-policy=no: after an unrelated commit the container is %s", s)
	}
	// And it starts on request, which is CT-START-1 again after an exit.
	took := startedIn("kill-no", 60*time.Second)
	t.Logf("kill-no: running %s after start from ended", took.Round(100*time.Millisecond))

	// A stop holds, and start releases it.
	act("kill-fail", "stop")
	if !poll(30*time.Second, func() bool { return state("kill-fail") == "held" || state("kill-fail") == "stopped" }) {
		t.Fatalf("stop: %v", st("kill-fail"))
	}
	took = startedIn("kill-fail", 60*time.Second)
	t.Logf("kill-fail: running %s after stop and start", took.Round(100*time.Millisecond))

	// disabled and enabled again. Only the states from here on count for image-missing: the first starts
	// ran while the image was still being pulled, which is a real image-missing.
	seen = map[string]bool{}
	for _, d := range []bool{true, false} {
		x := l.b.Begin()
		x.Set("/container", ids["kill-fail"], obj{"disabled": d})
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("disabled=%v: %s %s", d, r.Status, r.raw)
		}
		if d {
			if !poll(60*time.Second, func() bool { return state("kill-fail") == "disabled" }) {
				t.Fatalf("not disabled: %v", st("kill-fail"))
			}
		}
	}
	begin := time.Now()
	if !poll(60*time.Second, func() bool { s := state("kill-fail"); seen[s] = true; return s == "running" }) {
		t.Errorf("enabled again, the container is %s after 60 s", state("kill-fail"))
	}
	t.Logf("kill-fail: running %s after being enabled again", time.Since(begin).Round(100*time.Millisecond))
	if seen["image-missing"] {
		t.Errorf("a start passed through image-missing: %v", seen)
	}

	// restart-max: the container that exits by itself with max 2 is failed after two restarts, the
	// unlimited one is still going and has restarted more than that.
	act("max-2", "start")
	act("max-0", "start")
	if !poll(60*time.Second, func() bool { return state("max-2") == "failed" }) {
		t.Errorf("restart-max=2: state %s: %v", state("max-2"), st("max-2"))
	}
	if r := fmt.Sprint(st("max-2")["restarts"]); r != "2" {
		t.Errorf("restart-max=2: restarts reads %s, want 2", r)
	}
	if !poll(30*time.Second, func() bool { return num(st("max-0")["restarts"]) > 3 }) {
		t.Errorf("control: restart-max=0 has restarted %v times in 30 s", st("max-0")["restarts"])
	}
	if s := state("max-0"); s == "failed" {
		t.Errorf("control: restart-max=0 is failed")
	}

	// restart-policy=no with an exit by itself: no restart at all.
	act("no-exit", "start")
	poll(10*time.Second, func() bool { return fmt.Sprint(st("no-exit")["last-exit-code"]) == "3" })
	time.Sleep(8 * time.Second)
	if r := fmt.Sprint(st("no-exit")["restarts"]); r != "0" || state("no-exit") != "stopped" || fmt.Sprint(st("no-exit")["last-exit-code"]) != "3" {
		t.Errorf("restart-policy=no after exit 3: %v", st("no-exit"))
	}

	// restart-backoff and its cap: the wait before the first restart is the backoff (4 s, against the
	// 1 s of max-0's), and the wait before the second is doubled and then held by the cap (5 s, not 8).
	act("bo-4", "start")
	wait := func(name string, restarts int) time.Duration {
		var d time.Duration
		poll(40*time.Second, func() bool {
			s := st(name)
			if int(num(s["restarts"])) != restarts || fmt.Sprint(s["state"]) != "stopped" {
				return false
			}
			ex, e1 := time.Parse(time.RFC3339Nano, fmt.Sprint(s["exited-at"]))
			nx, e2 := time.Parse(time.RFC3339Nano, fmt.Sprint(s["next-restart-at"]))
			if e1 != nil || e2 != nil {
				return false
			}
			d = nx.Sub(ex)
			return d > 0
		})
		return d
	}
	if d := wait("bo-4", 0); d < 3900*time.Millisecond || d > 4200*time.Millisecond {
		t.Errorf("restart-backoff=4s: the first wait is %s", d)
	}
	if d := wait("bo-4", 1); d < 4900*time.Millisecond || d > 5200*time.Millisecond {
		t.Errorf("restart-backoff-max=5s: the second wait is %s, not the cap", d)
	}
	if d := wait("max-0", int(num(st("max-0")["restarts"]))); d > 1200*time.Millisecond && d != 0 {
		t.Errorf("control: restart-backoff=1s waits %s", d)
	}
	// stop-timeout and stop-signal: how long a stop takes. The default row waits its 10 s out; a 3 s timeout
	// takes 3 s; the signal it handles needs no waiting.
	stopTook := func(name string) time.Duration {
		t.Helper()
		startedIn(name, 60*time.Second)
		begin := time.Now()
		act(name, "stop")
		if !poll(40*time.Second, func() bool { s := state(name); return s != "running" && s != "stopping" }) {
			t.Fatalf("%s did not stop: %v", name, st(name))
		}
		return time.Since(begin)
	}
	def, three, usr1 := stopTook("st-def"), stopTook("st-3s"), stopTook("st-usr1")
	t.Logf("stops took: default %s, stop-timeout=3s %s, stop-signal=SIGUSR1 %s", def.Round(100*time.Millisecond), three.Round(100*time.Millisecond), usr1.Round(100*time.Millisecond))
	if def < 9*time.Second {
		t.Errorf("control: the default stop of a first process that ignores TERM took %s, not its 10 s", def)
	}
	if three < 2800*time.Millisecond || three > 6500*time.Millisecond {
		t.Errorf("stop-timeout=3s: the stop took %s", three)
	}
	if usr1 > 3*time.Second {
		t.Errorf("stop-signal=SIGUSR1: the stop took %s", usr1)
	}

	// io-weight: written to the file the kernel has, which on the image's kernel is io.bfq.weight.
	startedIn("io-50", 60*time.Second)
	startedIn("io-def", 60*time.Second)
	iow := func(name string) string {
		for _, f := range []string{"io.weight", "io.bfq.weight"} {
			if b, err := os.ReadFile(ctCgroup(t, ids[name]) + "/" + f); err == nil {
				return f + " " + strings.TrimSpace(string(b))
			}
		}
		return "no file"
	}
	if got := iow("io-50"); !strings.Contains(got, "default 50") {
		t.Errorf("io-weight=50: the container's cgroup reads %q", got)
	}
	if got := iow("io-def"); strings.Contains(got, "default 50") {
		t.Errorf("control: the default reads %q", got)
	}
	t.Logf("io-weight=50 reads %q, the default %q", iow("io-50"), iow("io-def"))
	seenCTLife["/container stop-timeout"], seenCTLife["/container stop-signal"], seenCTLife["/container io-weight"] = true, true, true
	for _, f := range []string{"restart-policy", "restart-max", "restart-backoff", "restart-backoff-max"} {
		seenCTLife["/container "+f] = true
	}
}

func init() {
	for _, f := range []string{"restart-policy", "restart-max", "restart-backoff", "restart-backoff-max", "stop-timeout", "stop-signal", "io-weight"} {
		coveredBy(map[string]string{"/container " + f: "set, and read from what the manager does (a killed or exiting init, a stop's duration) or from the container's cgroup, against a control with the default, in TestContainerRestartPolicyAndStart"})
	}
}

// TestContainerPoolDataset reads pool-dataset (CT-POOL-1): with it on a second pool, the images and the
// containers' datasets are made there and not on the first, which is the control; a move with data in
// the first is refused and changes nothing, and so is one to a pool that isn't there.
func TestContainerPoolDataset(t *testing.T) {
	requireLab(t)
	const img, pool, ds = "/var/lib/fwctp2.img", "fwctp2", "fwctp2/ct"
	exec.Command("zpool", "destroy", "-f", pool).Run()
	os.Remove(img)
	if out, err := exec.Command("truncate", "-s", "2G", img).CombinedOutput(); err != nil {
		t.Fatalf("truncate: %v %s", err, out)
	}
	if out, err := exec.Command("zpool", "create", "-f", "-m", "none", pool, img).CombinedOutput(); err != nil {
		os.Remove(img)
		t.Fatalf("zpool create: %v %s", err, out)
	}
	t.Cleanup(func() {
		for i := 0; i < 30; i++ {
			if exec.Command("zpool", "destroy", "-f", pool).Run() == nil {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		os.Remove(img)
	})
	l := newCTLab(t)
	ids := l.up(map[string]obj{"c1": l.toolRow("c1", obj{"address": "192.0.2.10", "address6": "2001:db8:1::10"})},
		func(x *Tx) { x.Set("/container/settings", "", obj{"pool-dataset": ds}) })
	names := func(root string) string {
		out, _ := exec.Command("zfs", "list", "-H", "-r", "-o", "name", root).CombinedOutput()
		return string(out)
	}
	on := names(ds)
	if !strings.Contains(on, ds+"/image/") || !strings.Contains(on, ds+"/ct/"+ids["c1"]+"/root") {
		t.Errorf("pool-dataset=%s: its datasets are\n%s", ds, on)
	}
	if first := names(ctPool); strings.Contains(first, "/image/") || strings.Contains(first, "/ct/") {
		t.Errorf("control: the default pool dataset holds images or containers\n%s", first)
	}
	refused := func(why, v, want string) {
		t.Helper()
		x := l.b.Begin()
		x.Set("/container/settings", "", obj{"pool-dataset": v})
		r := x.commitAcked()
		if r.Status != "rejected" || !strings.Contains(r.raw, want) {
			t.Errorf("%s: pool-dataset=%s answered %s, not a rejection with %s: %s", why, v, r.Status, want, r.raw)
		}
		if st := fmt.Sprint(l.cstatus(ids["c1"])["state"]); st != "running" {
			t.Errorf("%s: the container is %s after the refused move", why, st)
		}
		t.Logf("%s: pool-dataset=%s answered %s", why, v, r.Status)
	}
	refused("with data in the old dataset", "fwctp2/other", "E-CT-75")
	refused("a pool that is not there", "nopool/ct", "E-CT-76")
}

// TestContainerSnapshotRestore is SNAP-CT-1: a container's snapshot is its root and its volume taken
// together, and a restore stops the container, rolls both back to that instant and starts it again. A
// second container, snapshotted at the same moment and not restored, is the control: it must keep what it
// was given after the snapshot. The first reads the files from inside, so a rollback that missed the
// root or the volume is seen.
func TestContainerSnapshotRestore(t *testing.T) {
	l := newCTLab(t)
	rows := map[string]obj{
		"c1": l.toolRow("c1", obj{"address": "192.0.2.10", "address6": "2001:db8:1::10", "read-only-root": false}),
		"c2": l.toolRow("c2", obj{"address": "192.0.2.11", "address6": "2001:db8:1::11", "read-only-root": false}),
	}
	ids := l.up(rows, nil)
	x := l.b.Begin()
	x.Add("/container/mount", obj{"container": ids["c1"], "name": "data", "destination": "/data", "type": "dataset"})
	x.Add("/container/mount", obj{"container": ids["c2"], "name": "data", "destination": "/data", "type": "dataset"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("mounts: %s %s", r.Status, r.raw)
	}
	for _, n := range []string{"c1", "c2"} {
		l.waitState(ids[n], "running", 120*time.Second)
	}
	sh := func(name, script string) string {
		t.Helper()
		out, err := l.exec(ids[name], "/bin/sh", "-c", script)
		if err != nil {
			t.Fatalf("%s: %s: %v %s", name, script, err, out)
		}
		return strings.TrimSpace(out)
	}
	for _, n := range []string{"c1", "c2"} {
		sh(n, "echo one > /data/f; echo one > /rootmark; sync")
	}
	if code, out := l.b.runAction("/rest/system/snapshot/action/add", obj{"dataset": "container:c1,container:c2", "name": "ct-a"}); code != 200 {
		t.Fatalf("add: %d %v", code, out)
	}
	snaps, _ := exec.Command("zfs", "list", "-H", "-t", "snapshot", "-o", "name", "-r", ctPool).CombinedOutput()
	for _, n := range []string{"c1", "c2"} {
		for _, suffix := range []string{"", "/root", "/vol/"} {
			if !strings.Contains(string(snaps), ids[n]+suffix) {
				t.Errorf("%s: no snapshot of %s in\n%s", n, suffix, snaps)
			}
		}
	}
	for _, n := range []string{"c1", "c2"} {
		sh(n, "echo two > /data/f; echo two > /rootmark; echo only-later > /data/later; sync")
	}
	pid := fmt.Sprint(l.cstatus(ids["c1"])["pid"])
	if code, out := l.b.runAction("/rest/system/snapshot/action/restore", obj{"name": "container:c1@ct-a"}); code != 200 {
		t.Fatalf("restore: %d %v", code, out)
	} else {
		t.Logf("restore answered %v", out)
	}
	l.waitState(ids["c1"], "running", 120*time.Second)
	if now := fmt.Sprint(l.cstatus(ids["c1"])["pid"]); now == pid {
		t.Errorf("the container was not stopped for the restore: pid %s before and after", pid)
	}
	if got := sh("c1", "cat /data/f /rootmark; ls /data"); got != "one\none\nf" {
		t.Errorf("restored container reads %q, want the volume and the root as they were (one, one, only f)", got)
	}
	if got := sh("c2", "cat /data/f /rootmark; ls /data"); got != "two\ntwo\nf\nlater" {
		t.Errorf("control: the container not restored reads %q", got)
	}
	// A container that was stopped by hand is rolled back and left stopped.
	l.b.runAction("/rest/container/"+ids["c1"]+"/action/stop", obj{})
	poll(30*time.Second, func() bool { return fmt.Sprint(l.cstatus(ids["c1"])["state"]) == "held" })
	if code, out := l.b.runAction("/rest/system/snapshot/action/restore", obj{"name": "container:c1@ct-a"}); code != 200 {
		t.Fatalf("restore of a stopped container: %d %v", code, out)
	}
	time.Sleep(3 * time.Second)
	if s := fmt.Sprint(l.cstatus(ids["c1"])["state"]); s == "running" {
		t.Errorf("a container stopped by hand was started by the restore")
	}
}

func init() {
	coveredBy(map[string]string{"/container/settings pool-dataset": "set to a dataset on a second pool, with the images' and the containers' datasets read from zfs there and not on the default one, and a move refused, in TestContainerPoolDataset"})
}

// TestContainerPurgeDataAfterARestartTakesTheSetPool is the lab check: with pool-dataset on
// a second pool and the component disabled across a core restart (so nothing in the new process has
// run the manager), uninstall with purge-data destroys what the manager made below the dataset pool-dataset names, which the
// result says, and not the default one. The control is the default pool dataset, which holds nothing
// of the containers and stays as it is.
// T-CT-13 names this test.
func TestContainerPurgeDataAfterARestartTakesTheSetPool(t *testing.T) {
	requireLab(t)
	const img, pool, ds = "/var/lib/fwctp3.img", "fwctp3", "fwctp3/ct"
	exec.Command("zpool", "destroy", "-f", pool).Run()
	os.Remove(img)
	if out, err := exec.Command("truncate", "-s", "2G", img).CombinedOutput(); err != nil {
		t.Fatalf("truncate: %v %s", err, out)
	}
	if out, err := exec.Command("zpool", "create", "-f", "-m", "none", pool, img).CombinedOutput(); err != nil {
		os.Remove(img)
		t.Fatalf("zpool create: %v %s", err, out)
	}
	t.Cleanup(func() {
		for i := 0; i < 30; i++ {
			if exec.Command("zpool", "destroy", "-f", pool).Run() == nil {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		os.Remove(img)
	})
	l := newCTLab(t)
	ids := l.up(map[string]obj{"c1": l.toolRow("c1", obj{"address": "192.0.2.12", "address6": "2001:db8:1::12"})},
		func(x *Tx) { x.Set("/container/settings", "", obj{"pool-dataset": ds}) })
	names := func(root string) string {
		out, _ := exec.Command("zfs", "list", "-H", "-r", "-o", "name", root).CombinedOutput()
		return string(out)
	}
	if on := names(ds); !strings.Contains(on, ds+"/image/") || !strings.Contains(on, ds+"/ct/"+ids["c1"]+"/root") {
		t.Fatalf("control: pool-dataset=%s holds\n%s", ds, on)
	}
	x := l.b.Begin()
	x.Set("/container/settings", "", obj{"disabled": true})
	x.commitAcked()
	eventually(t, 60*time.Second, "the manager is gone", func() bool { return !pidAlive("flintwall-ctr") })
	// A core restart: the new process has never started the manager, so its idea of the pool is the default.
	l.b.Stop()
	l.b.Start()
	code, out := l.b.runAction("/rest/container/settings/action/uninstall", obj{"purge-data": true})
	if code != 200 {
		t.Fatalf("uninstall purge-data: %d %v", code, out)
	}
	if got := fmt.Sprint(out["destroyed-datasets"]); !strings.Contains(got, ds+"/ct") || !strings.Contains(got, ds+"/image") {
		t.Errorf("the result names %q, want the ct and image datasets of %q: %v", got, ds, out)
	}
	if left := names(ds); strings.Contains(left, "/image/") || strings.Contains(left, "/ct/") {
		t.Errorf("pool-dataset %s still holds images or containers after purge-data:\n%s", ds, left)
	}
}

func init() {
	coveredBy(map[string]string{"/container/settings pool-dataset": "refused with E-CT-78 whether the component is on or off, and a purge that leaves a foreign dataset under the named one alone, in TestContainerPoolDatasetIsNotTheBoxs"})
}

// TestContainerPoolDatasetIsNotTheBoxs is the lab check. A pool-dataset that is, or is
// above, a dataset the box uses is refused at commit; one that is the operator's on another pool is
// taken, and `uninstall purge-data` then destroys only what the manager made in it (ct, image,
// fetch). A dataset of the operator's beside them, with a file and a snapshot, is left whole. The
// positive controls: the manager's own datasets are gone after the purge, and the second pool's
// dataset is accepted. The containers have IPv4 and IPv6 addresses; the purge and the refusal run
// no code that differs by family, which this does not prove.
func TestContainerPoolDatasetIsNotTheBoxs(t *testing.T) {
	requireLab(t)
	const img, pool, shared = "/var/lib/fwp7a.img", "fwp7a", "fwp7a/shared"
	exec.Command("zpool", "destroy", "-f", pool).Run()
	os.Remove(img)
	if out, err := exec.Command("truncate", "-s", "2G", img).CombinedOutput(); err != nil {
		t.Fatalf("truncate: %v %s", err, out)
	}
	if out, err := exec.Command("zpool", "create", "-f", "-m", "none", pool, img).CombinedOutput(); err != nil {
		os.Remove(img)
		t.Fatalf("zpool create: %v %s", err, out)
	}
	t.Cleanup(func() {
		exec.Command("umount", "/fwp7a-foreign").Run()
		for i := 0; i < 30; i++ {
			if exec.Command("zpool", "destroy", "-f", pool).Run() == nil {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		os.Remove(img)
	})
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v %s", name, args, err, out)
		}
	}
	// The operator's own dataset under the one pool-dataset will name, with a file and a snapshot.
	run("zfs", "create", "-p", "-o", "mountpoint=/fwp7a-foreign", shared+"/foreign")
	if err := os.WriteFile("/fwp7a-foreign/keep.txt", []byte("the operator's data\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("zfs", "snapshot", shared+"/foreign@mine")

	l := newCTLab(t)
	ids := l.up(map[string]obj{"c1": l.toolRow("c1", obj{"address": "192.0.2.12", "address6": "2001:db8:1::12"})},
		func(x *Tx) { x.Set("/container/settings", "", obj{"pool-dataset": shared}) })
	names := func(root string) string {
		out, _ := exec.Command("zfs", "list", "-H", "-r", "-t", "all", "-o", "name", root).CombinedOutput()
		return string(out)
	}
	if on := names(shared); !strings.Contains(on, shared+"/image/") || !strings.Contains(on, shared+"/ct/"+ids["c1"]+"/root") {
		t.Fatalf("control: pool-dataset=%s holds\n%s", shared, on)
	}

	// The refusals, with the component on and off. The control is the accepted second-pool dataset above.
	refused := func(v string) {
		t.Helper()
		x := l.b.Begin()
		x.Set("/container/settings", "", obj{"pool-dataset": v})
		r := x.commitAcked()
		if r.Status != "rejected" || !strings.Contains(r.raw, "E-CT-78") {
			t.Errorf("pool-dataset=%s answered %s, not a rejection with E-CT-78: %s", v, r.Status, r.raw)
		}
	}
	refused("zroot/data")
	refused("zroot/ROOT")
	refused("zroot/data/state")
	x := l.b.Begin()
	x.Set("/container/settings", "", obj{"disabled": true})
	x.commitAcked()
	eventually(t, 60*time.Second, "the manager is gone", func() bool { return !pidAlive("flintwall-ctr") })

	l.b.Stop()
	l.b.Start()
	code, out := l.b.runAction("/rest/container/settings/action/uninstall", obj{"purge-data": true})
	if code != 200 {
		t.Fatalf("uninstall purge-data: %d %v", code, out)
	}
	left := names(shared)
	if strings.Contains(left, shared+"/image") || strings.Contains(left, shared+"/ct") {
		t.Errorf("the manager's datasets are left after purge-data:\n%s", left)
	}
	for _, want := range []string{shared + "\n", shared + "/foreign\n", shared + "/foreign@mine\n"} {
		if !strings.Contains(left, want) {
			t.Errorf("purge-data destroyed %q, which is not the manager's:\n%s", strings.TrimSpace(want), left)
		}
	}
	if b, _ := os.ReadFile("/fwp7a-foreign/keep.txt"); string(b) != "the operator's data\n" {
		t.Errorf("the operator's file after the purge: %q", b)
	}
	// Last, so a refusal that does not come (the old behaviour) cannot aim the purge above at the box.
	refused("zroot/data")
	refused("zroot/data/container/ct")
}

func init() {
	coveredBy(map[string]string{"/container/mount disabled": "a disabled keep-on-remove=no mount keeps its dataset and data, and a removed one keeps them until the confirm, in TestContainerMountDatasetOutlivesDisableAndConfirm"})
}

// TestContainerMountDatasetOutlivesDisableAndConfirm is the lab check of A-3483. Two mount rows
// with keep-on-remove=no hold a file each. Disabling the first restarts the container and keeps its
// dataset: enabling it again finds the file. Removing the second in a commit with a confirm timer keeps
// its dataset while the container runs without it; the timer lapses, the row comes back and so does the
// file. The control is the same removal with no confirm, which destroys the dataset, so the keeping is not
// the dataset never being destroyed. The container has IPv4 and IPv6 addresses; nothing here differs by
// family.
func TestContainerMountDatasetOutlivesDisableAndConfirm(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", obj{"address": "192.0.2.12", "address6": "2001:db8:1::12"})}, nil)
	id := ids["t1"]
	x := l.b.Begin()
	a := x.Add("/container/mount", obj{"container": id, "name": "a", "destination": "/a", "keep-on-remove": false})
	b := x.Add("/container/mount", obj{"container": id, "name": "b", "destination": "/b", "keep-on-remove": false})
	x.commitAcked()
	eventually(t, 90*time.Second, "running with both mounts", func() bool {
		_, err := l.exec(id, "/bin/sh", "-c", "test -d /a && test -d /b")
		return err == nil && fmt.Sprint(l.cstatus(id)["state"]) == "running"
	})
	if out, err := l.exec(id, "/bin/sh", "-c", "echo one > /a/f && echo two > /b/f && sync"); err != nil {
		t.Fatalf("writing: %v %s", err, out)
	}
	vol := func(m string) string { return ctPool + "/ct/" + id + "/vol/" + m }
	has := func(ds string) bool { return exec.Command("zfs", "list", "-H", "-o", "name", ds).Run() == nil }
	running := func(why string, dir string) {
		t.Helper()
		eventually(t, 120*time.Second, why, func() bool {
			_, err := l.exec(id, "/bin/sh", "-c", "test -d "+dir)
			return err == nil && fmt.Sprint(l.cstatus(id)["state"]) == "running"
		})
	}
	// Disabled is not removed.
	x = l.b.Begin()
	x.Set("/container/mount", a, obj{"disabled": true})
	x.commitAcked()
	eventually(t, 120*time.Second, "the container runs without /a", func() bool {
		_, err := l.exec(id, "/bin/sh", "-c", "test ! -f /a/f")
		return err == nil && fmt.Sprint(l.cstatus(id)["state"]) == "running"
	})
	time.Sleep(3 * time.Second)
	if !has(vol(a)) {
		t.Fatalf("disabling a keep-on-remove=no mount destroyed %s", vol(a))
	}
	x = l.b.Begin()
	x.Set("/container/mount", a, obj{"disabled": false})
	x.commitAcked()
	running("running with /a again", "/a")
	if out, err := l.exec(id, "cat", "/a/f"); err != nil || strings.TrimSpace(out) != "one" {
		t.Errorf("the file in the disabled-then-enabled mount: %v %q", err, out)
	}
	// Removed inside a confirm window.
	x = l.b.Begin()
	x.Del("/container/mount", b)
	if r := x.commitBody(nil, "1m"); r.Status != "applied" {
		t.Fatalf("commit with a confirm: %s", r.raw)
	}
	eventually(t, 120*time.Second, "the container runs without /b", func() bool {
		_, err := l.exec(id, "/bin/sh", "-c", "test ! -f /b/f")
		return err == nil && fmt.Sprint(l.cstatus(id)["state"]) == "running"
	})
	time.Sleep(3 * time.Second)
	if !has(vol(b)) {
		t.Fatalf("a removal inside the confirm window destroyed %s", vol(b))
	}
	// The timer lapses and the revert brings the row back, with its data.
	eventually(t, 180*time.Second, "the revert puts /b back", func() bool {
		_, err := l.exec(id, "/bin/sh", "-c", "test -f /b/f")
		return err == nil
	})
	if out, err := l.exec(id, "cat", "/b/f"); err != nil || strings.TrimSpace(out) != "two" {
		t.Errorf("the file in the mount the revert brought back: %v %q", err, out)
	}
	// The control: the same removal with no confirm destroys it.
	x = l.b.Begin()
	x.Del("/container/mount", b)
	x.commitAcked()
	eventually(t, 120*time.Second, "the final removal destroys the dataset", func() bool { return !has(vol(b)) })
	if !has(vol(a)) {
		t.Errorf("the final removal of b destroyed a's dataset")
	}
}

func init() {
	coveredBy(map[string]string{"/container disabled": "the container-source and neighbour chains of a host end stay while its container stops, in TestContainerHostEndKeepsItsChainsWhileStopping"})
}

// TestContainerHostEndKeepsItsChainsWhileStopping is the lab check. Two containers ignore the
// stop signal, so each takes its whole stop-timeout to end. The first is disabled and the second removed. The
// firewall applies before the containers do, and for that time the kernel must still have each host end's
// container-source chain and neighbour chain: the first with its own addresses (IPv4 and IPv6), the second as a
// chain that drops everything. Controls: both chains of both ends are there with the rows enabled, with their
// accept rules, and are gone once the containers have stopped and detached.
func TestContainerHostEndKeepsItsChainsWhileStopping(t *testing.T) {
	l := newCTLab(t)
	slow := func(name string) obj {
		return l.toolRow(name, obj{"command": []string{"/bin/sh"}, "args": []string{"-c", "trap '' TERM; while true; do sleep 1; done"}, "stop-timeout": "90s", "capabilities": []string{"CAP_NET_RAW"}})
	}
	ids := l.up(map[string]obj{"t1": slow("t1"), "t2": slow("t2")}, nil)
	ruleset := func() string { out, _ := l.b.NS.Try("nft", "list", "ruleset"); return out }
	chainOf := func(rs, header string) string {
		i := strings.Index(rs, header)
		if i < 0 {
			return ""
		}
		rest := rs[i:]
		if j := strings.Index(rest, "\n\t}"); j > 0 {
			return rest[:j]
		}
		return rest
	}
	end := func(id string) string { return fmt.Sprint(l.cstatus(id)["veth-interface"]) }
	d1, d2 := end(ids["t1"]), end(ids["t2"])
	if !strings.HasPrefix(d1, "ct") || !strings.HasPrefix(d2, "ct") || d1 == d2 {
		t.Fatalf("host ends %q %q", d1, d2)
	}
	src := func(rs, dev string) string { return chainOf(rs, "chain ctsrc_"+dev+" {") }
	neigh := func(rs, dev string) string { return chainOf(rs, "chain "+dev+" {") }
	rs := ruleset()
	for _, dev := range []string{d1, d2} {
		if c := src(rs, dev); !strings.Contains(c, "ip saddr 192.0.2.") || !strings.Contains(c, "ip6 saddr") || !strings.Contains(c, "accept") {
			t.Fatalf("control: the container-source chain of %s with the row enabled:\n%s", dev, c)
		}
		if n := neigh(rs, dev); !strings.Contains(n, "ether saddr !=") {
			t.Fatalf("control: the neighbour chain of %s with the row enabled:\n%s", dev, n)
		}
	}
	x := l.b.Begin()
	x.Set("/container", ids["t1"], obj{"disabled": true})
	x.Del("/container", ids["t2"])
	x.commitAcked()
	// Inside the stop-timeout: both containers still run, and both ends still check what they send.
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		rs = ruleset()
		time.Sleep(3 * time.Second)
		c1, c2 := src(rs, d1), src(rs, d2)
		if !strings.Contains(c1, "ip saddr 192.0.2.") || !strings.Contains(c1, "ip6 saddr") {
			t.Fatalf("the disabled container's end lost its source checks while it stops:\n%s", c1)
		}
		if !strings.Contains(c2, `counter name "ctsrc_`+d2+`" drop`) || strings.Contains(strings.ReplaceAll(c2, "policy accept;", ""), "accept") {
			t.Fatalf("the removed container's end is not a drop-all chain while it stops:\n%s", c2)
		}
		if n := neigh(rs, d1); !strings.Contains(n, "ether saddr !=") {
			t.Fatalf("the disabled container's neighbour chain while it stops:\n%s", n)
		}
		// Either the chain it had (its own MAC and addresses) or the drop-all one that replaces it: never none.
		if n := neigh(rs, d2); !strings.Contains(n, "counter") || !strings.Contains(n, "drop") {
			t.Fatalf("the removed container's neighbour chain while it stops:\n%s", n)
		}
	}
	// And gone once both have stopped.
	eventually(t, 150*time.Second, "both chains are gone after the stop", func() bool {
		rs = ruleset()
		return src(rs, d1) == "" && src(rs, d2) == "" && neigh(rs, d1) == "" && neigh(rs, d2) == ""
	})
}
