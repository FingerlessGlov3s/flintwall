//go:build linux

package nettest

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/addon/pkg"
	"flintwall.org/flintwall/internal/update/sign"
)

// The addon lab runs a real installed addon through the real core: the package is packed and signed by
// the test with keys it makes, installed by the install action, run by the supervisor in the real
// sandbox (fw-addon-run, cgroup2, ZFS datasets of its own), and checked from the kernel and the
// datasets.

// adLab is a core with the addon side wired to the VM, and the keys that sign its packages.
type adLab struct {
	t      *testing.T
	b      *Box
	upload string
	dsPkg  string
	dsData string
	cg     string
}

// newADLab starts the core with the addon side wired up. With fw the firewall is on, as on a box.
func newADLab(t *testing.T, fw ...bool) *adLab {
	t.Helper()
	bin := requireLab(t)
	if out, err := exec.Command("zpool", "list", "-H", "-o", "name", "zroot").Output(); err != nil || strings.TrimSpace(string(out)) != "zroot" {
		exec.Command("zpool", "import", "-d", "/var/lib", "zroot").Run()
		if out, err := exec.Command("zpool", "list", "-H", "-o", "name", "zroot").Output(); err != nil || strings.TrimSpace(string(out)) != "zroot" {
			prereq(t, "no ZFS pool zroot (test/lab/setup-addon-box.sh makes one): %v", err)
		}
	}
	for _, f := range []string{"fw-addon-run", "boundicmp", "manifest-boundicmp.json"} {
		if _, err := os.Stat(filepath.Join(bin, f)); err != nil {
			t.Fatalf("%s isn't beside the daemon: %v", f, err)
		}
	}
	tag := "fwnet-ad" + runTag
	l := &adLab{t: t, dsPkg: "zroot/data/" + tag + "-pkg", dsData: "zroot/data/" + tag, cg: "/sys/fs/cgroup/" + tag}
	l.cleanVM()
	// The datasets the host makes inherit their mountpoint, and this VM's pool has none to give.
	for _, ds := range []string{l.dsPkg, l.dsData} {
		run(t, "zfs", "create", "-p", "-o", "mountpoint=/"+filepath.Base(ds), ds)
	}
	b := newBox(t, "ad")
	l.b = b
	if len(fw) > 0 && fw[0] {
		b.Args = nil
		b.NS.Run("sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0")
	}
	keys := filepath.Join(b.dir, "addon-keys")
	os.MkdirAll(keys, 0o755)
	b.Pre = "mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup"
	b.Args = append(b.Args, "--addon-helper", filepath.Join(bin, "fw-addon-run"), "--addon-keys", keys,
		"--addon-pkg-dataset", l.dsPkg, "--addon-data-dataset", l.dsData, "--addon-cgroup", l.cg)
	l.upload = filepath.Join(b.dir, "root", "upload", "addon")
	if err := os.MkdirAll(l.upload, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() && b.cmd != nil {
			t.Logf("core log tail:\n%s", ctTail(b.Log(), 3000))
		}
		b.Stop()
		l.cleanVM()
	})
	b.Start()
	return l
}

// cleanVM ends what a run left: the addons' processes, the cgroup and the datasets.
func (l *adLab) cleanVM() {
	if procs, err := os.ReadFile(filepath.Join(l.cg, "cgroup.procs")); err == nil {
		for _, p := range strings.Fields(string(procs)) {
			exec.Command("kill", "-9", p).Run()
		}
	}
	filepath.Walk(l.cg, func(p string, info os.FileInfo, err error) error { return nil })
	time.Sleep(300 * time.Millisecond)
	if ents, err := os.ReadDir(l.cg); err == nil {
		for _, e := range ents {
			if e.IsDir() {
				os.Remove(filepath.Join(l.cg, e.Name()))
			}
		}
	}
	os.Remove(l.cg)
	for _, ds := range []string{l.dsPkg, l.dsData} {
		for i := 0; i < 5; i++ {
			if exec.Command("zfs", "list", "-H", ds).Run() != nil {
				break
			}
			exec.Command("zfs", "destroy", "-r", "-f", ds).Run()
			time.Sleep(300 * time.Millisecond)
		}
	}
}

// restart waits for the core to end, as it does when an addon's objects change, and starts it again
// with the same state, as the service does on the image.
func (l *adLab) restart() {
	l.t.Helper()
	b := l.b
	done := make(chan struct{})
	go func() { b.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		l.t.Fatalf("the core didn't end to load the addon's objects:\n%s", b.Log())
	}
	b.cmd = nil
	b.Start()
}

// adPackage packs the bound-ICMP test addon as this publisher and version, signed with key.
func (l *adLab) pack(name, publisher, version string, key *sign.SecretKey) string {
	return l.packAddon(name, "boundicmp", publisher, version, key)
}

// packAddon packs one of the addons the runner built beside the daemon.
func (l *adLab) packAddon(name, addon, publisher, version string, key *sign.SecretKey) string {
	l.t.Helper()
	return l.packAddonPadded(name, addon, publisher, version, key, 0)
}

// packAddonPadded is packAddon with a file of pad random bytes in the package (the package's hash, and
// its extraction, then take as long as a package of that size does).
func (l *adLab) packAddonPadded(name, addon, publisher, version string, key *sign.SecretKey, pad int) string {
	l.t.Helper()
	bin := os.Getenv("FLINTWALL_BIN")
	mb, err := os.ReadFile(filepath.Join(bin, "manifest-"+addon+".json"))
	if err != nil {
		l.t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(mb, &m); err != nil {
		l.t.Fatal(err)
	}
	m["publisher"], m["version"] = publisher, version
	mb, _ = json.Marshal(m)
	man, err := manifest.Parse(mb)
	if err != nil {
		l.t.Fatalf("manifest: %v", err)
	}
	exe, err := os.ReadFile(filepath.Join(bin, addon))
	if err != nil {
		l.t.Fatal(err)
	}
	files := map[string]pkg.File{"manifest.json": {Data: mb, Mode: 0o644}, "bin/x86_64/"+addon: {Data: exe, Mode: 0o755}}
	if pad > 0 {
		blob := make([]byte, pad)
		rand.Read(blob)
		files["data/pad.bin"] = pkg.File{Data: blob, Mode: 0o644}
	}
	data, err := pkg.Pack(man, files, key)
	if err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.upload, name), data, 0o644); err != nil {
		l.t.Fatal(err)
	}
	return name
}

func newADKey(t testing.TB) *sign.SecretKey {
	k, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return &k
}

// install runs the install action twice, as the operator does: the first call shows the approval
// hash, the second approves it. extra goes in both. It returns the second call's answer.
func (l *adLab) install(file string, extra obj) (int, obj) {
	l.t.Helper()
	args := obj{"file": file}
	for k, v := range extra {
		args[k] = v
	}
	code, out := l.b.runAction("/rest/system/addon/action/install", args)
	if code != 200 {
		return code, out
	}
	h, _ := out["approval-hash"].(string)
	if h == "" {
		l.t.Fatalf("the preview has no approval hash: %v", out)
	}
	args["approve"] = h
	return l.b.runAction("/rest/system/addon/action/install", args)
}

func (l *adLab) trust(pubs ...string) {
	l.t.Helper()
	x := l.b.Begin()
	x.Set("/system/addon/settings", "", obj{"trusted-keys": pubs})
	x.Commit()
}

func (l *adLab) dataDir() string {
	out, err := exec.Command("zfs", "get", "-H", "-o", "value", "mountpoint", l.dsData+"/boundicmp").CombinedOutput()
	if err != nil {
		l.t.Fatalf("the addon's data dataset: %v %s", err, out)
	}
	// The dataset is mounted in the core's mount namespace, which ip netns exec made private: it is read
	// through that process's root.
	return fmt.Sprintf("/proc/%d/root%s", l.b.cmd.Process.Pid, strings.TrimSpace(string(out)))
}

func (l *adLab) status() obj { return l.b.Status("/system/addon", "boundicmp") }

// pidOf is the pid of the addon's process, by its uid and name, read from /proc.
func addonPid(uid int) int {
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		var pid int
		if _, err := fmt.Sscanf(e.Name(), "%d", &pid); err != nil {
			continue
		}
		var st syscall.Stat_t
		if syscall.Stat("/proc/"+e.Name(), &st) == nil && int(st.Uid) == uid {
			if b, _ := os.ReadFile("/proc/" + e.Name() + "/comm"); strings.Contains(string(b), "boundicmp") {
				return pid
			}
		}
	}
	return 0
}

// TestAddonLiveReinstall is the live addon reinstall (and the supervisor's
// upgrade): an addon that is running is upgraded in place and its data stays, and a revert returns to
// the first version. Then it is removed with its data kept, and a package of the same name comes back
// three ways: from another publisher, refused until the operator agrees to destroy the kept data;
// from the same publisher under another key, refused until the operator agrees it is a rotation; and
// from the same key, which needs neither, as the control. Each refusal leaves the data as it was.
func TestAddonLiveReinstall(t *testing.T) {
	l := newADLab(t)
	k1, other, rotated := newADKey(t), newADKey(t), newADKey(t)
	l.trust("lab:"+k1.Public().String(), "lab:"+rotated.Public().String(), "other:"+other.Public().String())

	// 1.0.0 installs, with the objects it brings, so the core restarts to load them.
	code, out := l.install(l.pack("a100.fwa", "lab", "1.0.0", k1), nil)
	if code != 200 || out["installed"] != true {
		t.Fatalf("install: %d %v\n%s", code, out, l.b.Log())
	}
	l.restart()
	x := l.b.Begin()
	x.Add("/system/addon", obj{"name": "boundicmp", "disabled": false})
	x.Commit()
	eventually(t, 60*time.Second, "the addon runs", func() bool { return fmt.Sprint(l.status()["state"]) == "running" })
	uid := num(l.status()["uid"])
	pid1 := addonPid(uid)
	if pid1 == 0 {
		t.Fatalf("no process of uid %d named boundicmp", uid)
	}
	// The path goes through the core's process, which restarts: it is made again each time.
	markerPath := func() string { return filepath.Join(l.dataDir(), "kept.txt") }
	marker := markerPath()
	if err := os.WriteFile(marker, []byte("v1 data"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chown(marker, uid, uid)
	kept := func(when string) {
		t.Helper()
		if b, err := os.ReadFile(markerPath()); err != nil || string(b) != "v1 data" {
			t.Errorf("%s: the addon's data isn't as it was: %q %v", when, b, err)
		}
	}

	// The upgrade of a running addon: a new process, the new version, the data.
	code, out = l.b.runAction("/rest/system/addon/action/upgrade", obj{"file": l.pack("a110.fwa", "lab", "1.1.0", k1)})
	if code != 200 {
		t.Fatalf("upgrade: %d %v\n%s", code, out, l.b.Log())
	}
	eventually(t, 60*time.Second, "the new version runs", func() bool {
		st := l.status()
		return fmt.Sprint(st["version"]) == "1.1.0" && fmt.Sprint(st["state"]) == "running"
	})
	if st := l.status(); fmt.Sprint(st["previous-version"]) != "1.0.0" {
		t.Errorf("previous-version after the upgrade: %v", st["previous-version"])
	}
	eventually(t, 30*time.Second, "the upgrade replaces the old process", func() bool {
		pid2 := addonPid(uid)
		return pid2 != 0 && pid2 != pid1
	})
	kept("after the upgrade")
	if code, out := l.b.runAction("/rest/system/addon/boundicmp/action/revert", obj{}); code != 200 {
		t.Fatalf("revert: %d %v", code, out)
	}
	eventually(t, 60*time.Second, "the first version runs again", func() bool {
		st := l.status()
		return fmt.Sprint(st["version"]) == "1.0.0" && fmt.Sprint(st["state"]) == "running"
	})

	// The revert changed the addon's objects, so the core ends to load them: it is waited for here, not met
	// part-way through the steps below (an action is a job now, and takes longer than it did, so the core's
	// second was no longer enough to get through them).
	l.restart()

	// Removed with its data kept.
	x = l.b.Begin()
	x.Del("/system/addon", "boundicmp")
	x.Commit()
	if code, out := l.b.runAction("/rest/system/addon/action/uninstall", obj{"name": "boundicmp"}); code != 200 {
		t.Fatalf("uninstall: %d %v\n%s", code, out, l.b.Log())
	}
	kept("after the uninstall")

	// Another publisher's package of the same name: refused until the data is agreed to be destroyed.
	code, out = l.install(l.pack("o100.fwa", "other", "1.0.0", other), nil)
	if code == 200 {
		t.Errorf("another publisher's package took over the kept data: %v", out)
	} else {
		t.Logf("another publisher: refused: %v", out["detail"])
	}
	kept("after another publisher's refused install")
	// Same publisher, another key: refused until the rotation is accepted.
	code, out = l.install(l.pack("r100.fwa", "lab", "1.0.0", rotated), nil)
	if code == 200 {
		t.Errorf("a package under another key took over the kept data without a word: %v", out)
	} else {
		t.Logf("another key: refused: %v", out["detail"])
	}
	kept("after the other key's refused install")
	// The rotation accepted: installs, and the data stays.
	if code, out = l.install(l.pack("r100.fwa", "lab", "1.0.0", rotated), obj{"accept-key-change": true}); code != 200 || out["installed"] != true {
		t.Fatalf("accepting the key change: %d %v", code, out)
	}
	kept("after the accepted key change")
	// The other publisher's, with the data destroyed on purpose: installs, and the data is gone.
	l.restart()
	if code, out := l.b.runAction("/rest/system/addon/action/uninstall", obj{"name": "boundicmp"}); code != 200 {
		t.Fatalf("uninstall again: %d %v", code, out)
	}
	guid := func() string { return strings.TrimSpace(run(t, "zfs", "get", "-H", "-o", "value", "guid", l.dsData+"/boundicmp")) }
	g0 := guid()
	if code, out = l.install(l.pack("o100.fwa", "other", "1.0.0", other), obj{"replace-data": true}); code != 200 || out["installed"] != true {
		t.Fatalf("replace-data: %d %v", code, out)
	}
	t.Logf("the data dataset's guid %s before and %s after; the install said %v", g0, guid(), out)
	if g1 := guid(); g1 == g0 {
		t.Errorf("replace-data left the data dataset as it was (guid %s)", g0)
	}
	if _, err := os.Stat(markerPath()); err == nil {
		out, _ := exec.Command("sh", "-c", "zfs list -r -o name,creation,mountpoint "+l.dsData+"; ls -la "+l.dataDir()).CombinedOutput()
		t.Errorf("control: replace-data kept the other publisher's data: %s", out)
	}
}
