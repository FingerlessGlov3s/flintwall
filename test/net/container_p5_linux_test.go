//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The container fixes, on the real core, manager, crun and ZFS. Each check reads the
// kernel's or the pool's own view (ps, /proc, zfs, mountinfo), not the product's status, where it claims to
// show what the product did. Run on a net VM:
//
//	sh test/lab/run-net-tests.sh -test.run 'TestContainerP5' -test.v  (NET_ONLY=1 FW_CT_REG=/root/reg FW_CT_CRUN=/root/ctlab/crun)

// shimPIDs are the pids of the flintwall-ctr shims whose command line names the container.
func shimPIDs(id string) []string {
	out, _ := try("sh", "-c", "ps -eo pid,args | grep 'flintwall-ctr shim' | grep -v grep")
	var pids []string
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) > 1 && strings.Contains(ln, `"id":"`+id+`"`) {
			pids = append(pids, f[0])
		}
	}
	return pids
}

// A shim that is killed ends its container's run, as the manager now reads the shim's own end. A
// container whose shim was killed comes back under a new one (restart-policy on-failure counts a killed shim
// as a failure), and a stop of a container whose shim is gone finishes: it reaches held, with no manager
// restart. The control: a stop of a container with a living shim reaches held the same way.
func TestContainerP5ShimLoss(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", nil)}, nil)
	id := ids["t1"]
	old := shimPIDs(id)
	if len(old) != 1 {
		t.Fatalf("shims of the container: %v", old)
	}
	run(t, "kill", "-9", old[0])
	eventually(t, 90*time.Second, "the container runs again under a new shim", func() bool {
		now := shimPIDs(id)
		return len(now) == 1 && now[0] != old[0] && fmt.Sprint(l.cstatus(id)["state"]) == "running"
	})
	// Kill the shim and stop at once: the stop has no shim to report its end.
	cur := shimPIDs(id)[0]
	run(t, "kill", "-9", cur)
	if code, out := l.b.runAction("/rest/container/"+id+"/action/stop", obj{}); code != 200 {
		t.Fatalf("stop: %d %v", code, out)
	}
	l.waitState(id, "held", 90*time.Second)
	if out, err := l.exec(id, "true"); err == nil {
		t.Errorf("the container is still there after its stop finished: %q", out)
	}
	// The control: start it, and a stop with the shim alive reaches held too.
	if code, out := l.b.runAction("/rest/container/"+id+"/action/start", obj{}); code != 200 {
		t.Fatalf("start: %d %v", code, out)
	}
	l.waitState(id, "running", 90*time.Second)
	if code, _ := l.b.runAction("/rest/container/"+id+"/action/stop", obj{}); code != 200 {
		t.Fatal("stop")
	}
	l.waitState(id, "held", 90*time.Second)
}

// The secrets' tmpfs is mounted at each start, with its own size, so a secret whose row was removed
// is not shown again. Read from inside the container's own mountinfo: the secrets mount has the 1 MiB size the
// manager gives it (the bundle is under /run, itself a tmpfs, whose size is another).
func TestContainerP5SecretFilesAreFresh(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", nil)}, nil)
	id := ids["t1"]
	x := l.b.Begin()
	a := x.Add("/container/env", obj{"container": id, "name": "SEC_A", "secret": "net-test-secret-a-4Hf", "delivery": "file"})
	b := x.Add("/container/env", obj{"container": id, "name": "SEC_B", "secret": "net-test-secret-b-8Qw", "delivery": "file"})
	_ = a
	x.commitAcked()
	eventually(t, 90*time.Second, "both secrets in the container", func() bool {
		out, err := l.exec(id, "/bin/sh", "-c", "ls /run/secrets")
		return err == nil && strings.Contains(out, "SEC_A") && strings.Contains(out, "SEC_B")
	})
	mi, _ := l.exec(id, "/bin/sh", "-c", "grep ' /run/secrets ' /proc/self/mountinfo")
	if !strings.Contains(mi, "size=1024k") {
		t.Errorf("the secrets are not on a tmpfs of their own: %q", mi)
	}
	x = l.b.Begin()
	x.Del("/container/env", b)
	x.commitAcked()
	eventually(t, 90*time.Second, "the container runs again with one secret", func() bool {
		out, err := l.exec(id, "/bin/sh", "-c", "ls /run/secrets")
		return err == nil && strings.Contains(out, "SEC_A") && !strings.Contains(out, "SEC_B")
	})
	// And no file is left on the host's /run for a secret that is gone from the config.
	out, _ := try("sh", "-c", "grep -rl net-test-secret-b-8Qw "+ctRunDir+" 2>/dev/null")
	if strings.TrimSpace(out) != "" {
		t.Errorf("a removed secret's value is still on /run: %s", out)
	}
}

// Removing a container's row deletes its root clone and bundle, and a volume with
// keep-on-remove=no, once it has stopped; a kept volume is listed as an orphan, and only the destroy action
// takes it, by that exact name. The pool's own listing is the witness.
func TestContainerP5RemovedContainerLeavesNothing(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", nil)}, nil)
	id := ids["t1"]
	x := l.b.Begin()
	keep := x.Add("/container/mount", obj{"container": id, "name": "kept", "destination": "/kept", "keep-on-remove": true})
	drop := x.Add("/container/mount", obj{"container": id, "name": "dropped", "destination": "/dropped", "keep-on-remove": false})
	x.commitAcked()
	eventually(t, 90*time.Second, "running with both mounts", func() bool {
		_, err := l.exec(id, "/bin/sh", "-c", "test -d /kept && test -d /dropped")
		return err == nil && fmt.Sprint(l.cstatus(id)["state"]) == "running"
	})
	pool := func() string { out, _ := try("zfs", "list", "-H", "-o", "name", "-r", ctPool+"/ct"); return out }
	if !strings.Contains(pool(), id+"/root") || !strings.Contains(pool(), "/vol/"+keep) || !strings.Contains(pool(), "/vol/"+drop) {
		t.Fatalf("control: the container's datasets are not all there:\n%s", pool())
	}
	// The mount rows' own status, read while it runs.
	if st := l.b.Status("/container/mount", keep); fmt.Sprint(st["dataset"]) != ctPool+"/ct/"+id+"/vol/"+keep || st["used"] == nil {
		t.Errorf("mount status: %v", st)
	}
	x = l.b.Begin()
	x.Del("/container/mount", keep)
	x.Del("/container/mount", drop)
	x.Del("/container", id)
	x.commitAcked()
	eventually(t, 120*time.Second, "the removed container's root clone and unkept volume are gone", func() bool {
		p := pool()
		return !strings.Contains(p, id+"/root") && !strings.Contains(p, "/vol/"+drop)
	})
	if !strings.Contains(pool(), "/vol/"+keep) {
		t.Errorf("the kept volume was destroyed:\n%s", pool())
	}
	if _, err := os.Stat(filepath.Join(ctRunDir, id)); err == nil {
		t.Errorf("the removed container's bundle directory is still there")
	}
	orphan := ctPool + "/ct/" + id + "/vol/" + keep
	var listed string
	eventually(t, 30*time.Second, "the kept volume is an orphan", func() bool {
		listed = fmt.Sprint(l.b.Status("/container/settings", "")["orphan-datasets"])
		return strings.Contains(listed, orphan)
	})
	// A dataset that is not an orphan is refused; the orphan's own name is taken.
	if code, _ := l.b.runAction("/rest/container/mount/action/destroy", obj{"dataset": ctPool + "/image"}); code == 200 {
		t.Error("destroy took a dataset that is no orphan")
	}
	if code, out := l.b.runAction("/rest/container/mount/action/destroy", obj{"dataset": orphan}); code != 200 {
		t.Fatalf("destroy: %d %v", code, out)
	}
	if strings.Contains(pool(), "/vol/"+keep) {
		t.Errorf("the orphan is still there after destroy:\n%s", pool())
	}
}

// A volume restore cut between its two renames leaves the data under replaced-<mount>. The container
// host puts it back when the container next starts, instead of making an empty volume. Made by hand here, as a
// power cut would leave it: the volume renamed aside with the container stopped. The control is the volume's
// data after an ordinary stop and start.
func TestContainerP5CutSwapIsPutBack(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", nil)}, nil)
	id := ids["t1"]
	x := l.b.Begin()
	mnt := x.Add("/container/mount", obj{"container": id, "name": "data", "destination": "/data"})
	x.commitAcked()
	eventually(t, 90*time.Second, "running with the mount", func() bool {
		_, err := l.exec(id, "/bin/sh", "-c", "test -d /data")
		return err == nil && fmt.Sprint(l.cstatus(id)["state"]) == "running"
	})
	if out, err := l.exec(id, "/bin/sh", "-c", "echo precious > /data/file && sync"); err != nil {
		t.Fatalf("writing: %v %s", err, out)
	}
	stop := func() {
		if code, out := l.b.runAction("/rest/container/"+id+"/action/stop", obj{}); code != 200 {
			t.Fatalf("stop: %d %v", code, out)
		}
		l.waitState(id, "held", 90*time.Second)
	}
	start := func() {
		if code, out := l.b.runAction("/rest/container/"+id+"/action/start", obj{}); code != 200 {
			t.Fatalf("start: %d %v", code, out)
		}
		l.waitState(id, "running", 90*time.Second)
	}
	stop()
	start()
	if out, err := l.exec(id, "cat", "/data/file"); err != nil || strings.TrimSpace(out) != "precious" {
		t.Fatalf("control: the data after a plain restart: %v %q", err, out)
	}
	stop()
	vol := ctPool + "/ct/" + id + "/vol/" + mnt
	aside := ctPool + "/ct/" + id + "/replaced-" + mnt
	try("zfs", "unmount", vol) // the manager has unmounted it already, when the container stopped
	run(t, "zfs", "rename", vol, aside)
	start()
	if out, err := l.exec(id, "cat", "/data/file"); err != nil || strings.TrimSpace(out) != "precious" {
		t.Errorf("the container started on an empty volume, with its data aside: %v %q", err, out)
	}
	if _, err := try("zfs", "list", "-H", aside); err == nil {
		t.Errorf("the dataset set aside is still there after the volume was put back")
	}
}

// Two pulls of one image at once make one dataset and both succeed. The control is the single pull
// before them.
func TestContainerP5TwoPullsOfOneImage(t *testing.T) {
	l := newCTLab(t)
	l.install("0.13.9")
	l.enable(map[string]obj{"t1": l.toolRow("t1", obj{"start-on-boot": false})}, nil)
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			x := l.b.Begin()
			code, out := l.pull(x, l.ref(ipv4, ctReference))
			codes[i] = code
			if code != 200 {
				t.Errorf("pull %d: %d %v", i, code, out)
			}
			x.Discard()
		}(i)
	}
	wg.Wait()
	n := strings.Count(func() string {
		out, _ := try("zfs", "list", "-H", "-o", "name", "-r", ctPool+"/image")
		return out
	}(), ctPool+"/image/")
	if n != 1 {
		t.Errorf("image datasets after two pulls of one image: %d", n)
	}
	// Control: a third, later pull finds it stored and answers the same.
	x := l.b.Begin()
	if code, out := l.pull(x, l.ref(ipv4, ctReference)); code != 200 {
		t.Errorf("control: %d %v", code, out)
	}
	x.Discard()
}

// Recent lines are written when asked, not every second a line comes in; a flood of control bytes
// is kept as it came and shown escaped. recent.json is not there while nothing reads the logs, and is
// after the logs action.
func TestContainerP5RecentLogsOnRequest(t *testing.T) {
	l := newCTLab(t)
	row := l.toolRow("t1", obj{"command": []string{"/bin/sh"}, "args": []string{"-c", `i=0; while [ $i -lt 50 ]; do printf 'line %s \001 end\n' $i; i=$((i+1)); done; sleep 3600`}})
	ids := l.up(map[string]obj{"t1": row}, nil)
	id := ids["t1"]
	time.Sleep(5 * time.Second)
	recent := filepath.Join(ctRunDir, id, "recent.json")
	if _, err := os.Stat(recent); err == nil {
		t.Errorf("recent.json is written with nobody reading the logs")
	}
	code, out := l.b.runAction("/rest/container/"+id+"/action/logs", obj{"lines": 100})
	if code != 200 {
		t.Fatalf("logs: %d %v", code, out)
	}
	s := fmt.Sprint(out)
	if !strings.Contains(s, "line 49") || !strings.Contains(s, `\x01`) {
		t.Errorf("the logs action: %.300s", s)
	}
	if _, err := os.Stat(recent); err != nil {
		t.Errorf("control: recent.json is not there after the logs action: %v", err)
	}
}

// An image pulled while its registry's keys trusted its signer starts under require; when the signer's
// key is withdrawn it no longer does, an alarm says so, and the container is refused at its next start. The
// control: with the key back it starts.
func TestContainerP5PolicyIsHeldAtStart(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", nil)}, nil)
	id := ids["t1"]
	regs := l.b.Rows("/rest/container/registry")
	set := func(key string) {
		x := l.b.Begin()
		for _, r := range regs {
			x.Set("/container/registry", fmt.Sprint(r["id"]), obj{"trusted-key": []string{strings.TrimSpace(key)}})
		}
		x.commitAcked()
	}
	set(l.other)
	restart := func() {
		if code, out := l.b.runAction("/rest/container/"+id+"/action/restart", obj{}); code != 200 {
			t.Fatalf("restart: %d %v", code, out)
		}
	}
	restart()
	eventually(t, 120*time.Second, "the container is refused at its start", func() bool {
		return fmt.Sprint(l.cstatus(id)["state"]) != "running"
	})
	// It stays down: a restart policy brings it back only to be refused again.
	for i := 0; i < 8; i++ {
		time.Sleep(time.Second)
		if st := l.cstatus(id); fmt.Sprint(st["state"]) == "running" {
			t.Fatalf("the image started with its signer's key withdrawn: %v", st)
		}
	}
	if !strings.Contains(l.b.Log(), "E-CT-11") {
		t.Errorf("the refusal is not in the manager's log")
	}
	set(l.trusted)
	restart()
	l.waitState(id, "running", 180*time.Second)
}

// The status fields the catalogue lists are filled, from the kernel and the pool. Every value is
// compared with what the kernel says on its own: the address inside the container, its byte counters, the
// bridge's MTU and addresses, the tables nft lists.
func TestContainerP5StatusFields(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", nil)}, nil)
	id := ids["t1"]
	var st obj
	eventually(t, 60*time.Second, "the container's network status", func() bool {
		st = l.cstatus(id)
		return st["address"] != nil && st["address6"] != nil && st["rx-bytes"] != nil
	})
	if !strings.Contains(fmt.Sprint(st["address"]), "192.0.2.10") {
		t.Errorf("address %v", st["address"])
	}
	if !strings.Contains(fmt.Sprint(st["address6"]), "2001:db8:1::10") {
		t.Errorf("address6 %v", st["address6"])
	}
	inside, _ := l.exec(id, "/bin/sh", "-c", "cat /sys/class/net/eth0/statistics/rx_bytes")
	got, _ := strconv.ParseInt(fmt.Sprint(st["rx-bytes"]), 10, 64)
	want, _ := strconv.ParseInt(strings.TrimSpace(inside), 10, 64)
	if got <= 0 || got > want {
		t.Errorf("rx-bytes %d, the container's own counter is %d", got, want)
	}
	if st["image-signature"] != "verified" || st["network-name"] != "apps" || st["zone"] != "APPS" || st["root-used"] == nil {
		t.Errorf("container status: %v", st)
	}
	// A running container with addresses of both families: its status held to the declared types (A-3462).
	assertStatusTypes(t, l.b)
	net := l.b.Status("/container/network", l.b.Rows("/rest/container/network")[0]["id"].(string))
	mtu, _ := l.b.NS.Try("cat", "/sys/class/net/ctnet-apps/mtu")
	if fmt.Sprint(net["mtu-effective"]) != strings.TrimSpace(mtu) || !strings.Contains(fmt.Sprint(net["gateway"]), "192.0.2.1") ||
		!strings.Contains(fmt.Sprint(net["gateway6"]), "2001:db8:1::1") || !strings.Contains(fmt.Sprint(net["attached"]), "t1") {
		t.Errorf("network status: %v (mtu %s)", net, mtu)
	}
	set := l.b.Status("/container/settings", "")
	if fmt.Sprint(set["crun-version"]) == "" || set["crun-version"] == nil || set["pool-used"] == nil || set["seccomp-profile-hash"] == nil {
		t.Errorf("settings status: %v", set)
	}
	tables, _ := l.b.NS.Try("nft", "list", "tables")
	foreign := 0
	for _, ln := range strings.Split(tables, "\n") {
		if f := strings.Fields(ln); len(f) == 3 && !strings.HasPrefix(f[2], "flintwall") {
			foreign++
		}
	}
	if fmt.Sprint(set["foreign-nft-table"]) != "[]" || foreign != 0 {
		t.Errorf("foreign tables: status %v, nft lists %d", set["foreign-nft-table"], foreign)
	}
	img := l.b.Status("/container/image", l.b.Rows("/rest/container/image")[0]["id"].(string))
	if img["state"] != "ready" || img["signature-state"] != "verified" || img["size-on-disk"] == nil || !strings.Contains(fmt.Sprint(img["used-by"]), "t1") {
		t.Errorf("image status: %v", img)
	}
	for _, r := range l.b.Rows("/rest/container/registry") {
		rs := l.b.Status("/container/registry", fmt.Sprint(r["id"]))
		if rs["key-fingerprints"] == nil || rs["password-is-set"] == nil {
			t.Errorf("registry status: %v", rs)
		}
	}
}
