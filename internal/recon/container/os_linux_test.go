//go:build linux

package container

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/container/component"
	"flintwall.org/flintwall/internal/testenv"
)

type anyKey struct{}

func (anyKey) VerifyIndex(_, _ []byte) (string, error) { return "LAB", nil }

// labBundle is a bundle in the build's format, its members' hashes right unless bad names one.
func labBundle(t *testing.T, bad string) string {
	files := map[string]string{"bin/crun": "runtime", "bin/flintwall-ctr": "manager", "share/seccomp.json": "{}"}
	ix := component.Index{Name: "containers", Version: "1.2.0", Arch: "x86_64", MinCore: "1.0.0", MaxCore: "1.9.99"}
	names := []string{"bin/crun", "bin/flintwall-ctr", "share/seccomp.json"}
	for _, p := range names {
		h := sha256.Sum256([]byte(files[p]))
		ix.Entries = append(ix.Entries, component.Entry{Path: p, Size: int64(len(files[p])), Mode: 0o755, Hash: hex.EncodeToString(h[:])})
	}
	if bad != "" {
		files[bad] = strings.Repeat("x", len(files[bad]))
	}
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	add := func(n string, c []byte) {
		w.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(c))})
		w.Write(c)
	}
	add("INDEX", ix.Encode())
	add("INDEX.minisig", []byte("sig"))
	for _, p := range names {
		add(p, []byte(files[p]))
	}
	w.Close()
	f := filepath.Join(t.TempDir(), "b.fwc")
	if err := os.WriteFile(f, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// fakeZFS makes a dataset a directory, and refuses to unmount one this process still holds open,
// as the kernel does ("pool or dataset is busy").
type fakeZFS struct {
	mounts map[string]string
	calls  []string
}

func (z *fakeZFS) run(args ...string) (string, error) {
	z.calls = append(z.calls, strings.Join(args, " "))
	ds := args[len(args)-1]
	switch args[0] {
	case "list":
		if _, ok := z.mounts[ds]; ok {
			return ds, nil
		}
		return "", errors.New("does not exist")
	case "create":
		for _, a := range args {
			if m, ok := strings.CutPrefix(a, "mountpoint="); ok {
				z.mounts[ds] = m
				return "", os.MkdirAll(m, 0o755)
			}
		}
	case "set", "destroy":
		if slices.Contains(args, "mountpoint=legacy") || args[0] == "destroy" {
			if dir := z.mounts[ds]; dir != "" && holds(dir) {
				return "", errors.New("cannot unmount '" + dir + "': pool or dataset is busy")
			}
		}
		if args[0] == "destroy" {
			delete(z.mounts, ds)
		}
	}
	return "", nil
}

// holds says whether this process has a file descriptor open in dir.
func holds(dir string) bool {
	ents, _ := os.ReadDir("/proc/self/fd")
	for _, e := range ents {
		if l, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); err == nil && (l == dir || strings.HasPrefix(l, dir+"/")) {
			return true
		}
	}
	return false
}

// Found on the lab: install held the staging directory open through os.Root while it unmounted
// the dataset, so every install failed, and the failure couldn't destroy the dataset either. A
// good bundle installs, with its record kept; a bad one leaves no dataset.
func TestInstallLetsGoOfTheDatasetBeforeUnmounting(t *testing.T) {
	state := t.TempDir()
	z := &fakeZFS{mounts: map[string]string{}}
	l := &LinuxOS{State: state, ComponentDS: "zroot/data/container/component", ZFS: z.run}
	ix, err := l.Install(labBundle(t, ""), anyKey{}, "1.3.0")
	if err != nil {
		t.Fatalf("install: %v (zfs %q)", err, z.calls)
	}
	if ix.Version != "1.2.0" {
		t.Errorf("%+v", ix)
	}
	if _, err := os.Stat(filepath.Join(state, "component", "1.2.0.json")); err != nil {
		t.Errorf("no record: %v", err)
	}
	// A member that isn't what the index says: refused, and the dataset destroyed.
	z2 := &fakeZFS{mounts: map[string]string{}}
	l2 := &LinuxOS{State: t.TempDir(), ComponentDS: "zroot/data/container/component", ZFS: z2.run}
	_, err = l2.Install(labBundle(t, "bin/crun"), anyKey{}, "1.3.0")
	if err == nil || strings.Contains(err.Error(), "left") {
		t.Fatalf("a bad member: %v", err)
	}
	if len(z2.mounts) != 0 {
		t.Errorf("a refused bundle's dataset is left: %v", z2.mounts)
	}
}

// Found in the lab (test/net container tests): uninstall with purge-data destroyed the datasets and
// left the manager's record of each image, so after a reinstall a pull of that digest said it was
// stored and fetched nothing, and its container stayed image-missing. Without purge-data the
// records stay (the images do), which is the control.
func TestPurgeDataTakesTheImageRecordsToo(t *testing.T) {
	for _, purge := range []bool{false, true} {
		state := t.TempDir()
		for _, d := range []string{"images", "image/abc"} {
			os.MkdirAll(filepath.Join(state, d), 0o700)
		}
		os.WriteFile(filepath.Join(state, "images", "abc.json"), []byte("{}"), 0o600)
		z := &fakeZFS{mounts: map[string]string{}}
		l := &LinuxOS{State: state, ComponentDS: "zroot/data/container/component", Pool: "zroot/data/container", ZFS: z.run}
		if err := l.Uninstall(purge, ""); err != nil {
			t.Fatalf("uninstall(purge=%v): %v", purge, err)
		}
		_, err := os.Stat(filepath.Join(state, "images", "abc.json"))
		if purge && err == nil {
			t.Error("purge-data left an image record")
		}
		if !purge && err != nil {
			t.Errorf("without purge-data the record went: %v", err)
		}
	}
}

// StartManager waits for the manager to listen: a socket that comes a little later is waited for,
// and one that never comes is an error, not a silent start.
func TestWaitListening(t *testing.T) {
	p := filepath.Join(t.TempDir(), "m.sock")
	go func() {
		time.Sleep(200 * time.Millisecond)
		if l, err := net.Listen("unix", p); err == nil {
			defer l.Close()
			time.Sleep(2 * time.Second)
		}
	}()
	if err := waitListening(p, 2*time.Second); err != nil {
		t.Fatalf("a late listener: %v", err)
	}
	if err := waitListening(filepath.Join(t.TempDir(), "none.sock"), 300*time.Millisecond); err == nil {
		t.Error("no listener, and no error")
	}
}

// Found on the lab: a manager that exited at start stayed a zombie of the core, and a zombie keeps
// its comm, so it read as running. A zombie isn't live; a sleeping one is, which is the control.
func TestZombieManagerIsntRunning(t *testing.T) {
	proc := t.TempDir()
	put := func(pid, comm, stat string) {
		d := filepath.Join(proc, pid)
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "comm"), []byte(comm+"\n"), 0o644)
		os.WriteFile(filepath.Join(d, "stat"), []byte(stat), 0o644)
	}
	put("10", "flintwall-ctr", "10 (flintwall-ctr) S 1 10 10 0 -1")
	put("11", "flintwall-ctr", "11 (flintwall-ctr) Z 1 11 11 0 -1")
	put("12", "sleep", "12 (sleep) S 1 12 12 0 -1")
	if !liveManager(proc, 10) {
		t.Error("control: a sleeping manager isn't running")
	}
	if liveManager(proc, 11) {
		t.Error("a zombie manager is running")
	}
	if liveManager(proc, 12) || liveManager(proc, 13) {
		t.Error("another process, or none, is the manager")
	}
}

// Found on the lab: a mount namespace made after the component was mounted (ip netns exec) kept a
// private copy, so the dataset stayed busy after the core unmounted it. Shared, the copy is a slave
// and goes with the unmount. The control: the same without makeShared keeps the copy. Root only.
func TestUnmountReachesLaterNamespaces(t *testing.T) {
	testenv.NeedRoot(t, "to mount")
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("no unshare")
	}
	for _, shared := range []bool{true, false} {
		dir := t.TempDir()
		if shared {
			if err := makeShared(dir); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { unix.Unmount(dir, unix.MNT_DETACH) })
		}
		if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "size=1m"); err != nil {
			t.Skip("can't mount here:", err)
		}
		child := exec.Command(unshare, "-m", "--propagation", "slave", "sleep", "5")
		if err := child.Start(); err != nil {
			unix.Unmount(dir, 0)
			t.Skip("unshare can't run:", err)
		}
		time.Sleep(300 * time.Millisecond)
		err := unix.Unmount(dir, 0)
		b, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(child.Process.Pid), "mountinfo"))
		child.Process.Kill()
		child.Wait()
		if err != nil {
			t.Fatal(err)
		}
		held := false
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) > 4 && f[4] == dir && strings.Contains(line, " - tmpfs ") {
				held = true
			}
		}
		if shared && held {
			t.Error("a later namespace still holds the shared mount after the unmount")
		}
		if !shared && !held {
			t.Error("control: a private mount's copy went too, so the test can't tell")
		}
	}
}

// Found on the lab: a manager no pid file named kept running and held the component's mount, so
// every update failed. Every flintwall-ctr in the manager's cgroup that isn't a shim is a manager
// to stop. The controls: shims, a zombie and another program are not.
func TestManagerPidsFindsStrays(t *testing.T) {
	proc := t.TempDir()
	put := func(pid, comm, state, cmdline string) {
		d := filepath.Join(proc, pid)
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "comm"), []byte(comm+"\n"), 0o644)
		os.WriteFile(filepath.Join(d, "stat"), []byte(pid+" ("+comm+") "+state+" 1 1 1 0 -1"), 0o644)
		os.WriteFile(filepath.Join(d, "cmdline"), []byte(cmdline), 0o644)
	}
	put("10", "flintwall-ctr", "S", "/c/bin/flintwall-ctr\x00-pool\x00p\x00")
	put("11", "flintwall-ctr", "S", "/c/bin/flintwall-ctr\x00shim\x00{}\x00")
	put("12", "flintwall-ctr", "Z", "")
	put("13", "crun", "S", "/c/bin/crun\x00run\x00")
	put("14", "flintwall-ctr", "S", "/c/bin/flintwall-ctr\x00-pool\x00p\x00")
	procs := filepath.Join(proc, "cgroup.procs")
	os.WriteFile(procs, []byte("10\n11\n12\n13\n14\n"), 0o644)
	if got := managerPids(proc, procs); !slices.Equal(got, []int{10, 14}) {
		t.Errorf("managers %v, want [10 14]", got)
	}
}

// purge-data destroys what the manager made below the pool it is told, not l.Pool, which after a core
// restart is only the default, and never the pool dataset itself. Control: with
// no pool given it is l.Pool's three.
func TestUninstallDestroysTheGivenPoolsOwnDatasets(t *testing.T) {
	for _, tc := range []struct{ pool, want string }{{"tank/ct", "tank/ct"}, {"", "zroot/data/container"}} {
		z := &fakeZFS{mounts: map[string]string{}}
		l := &LinuxOS{State: t.TempDir(), ComponentDS: "zroot/data/container/component", Pool: "zroot/data/container", ZFS: z.run}
		if err := l.Uninstall(true, tc.pool); err != nil {
			t.Fatal(err)
		}
		var destroyed []string
		for _, c := range z.calls {
			if strings.HasPrefix(c, "destroy -r ") && !strings.Contains(c, "component") {
				destroyed = append(destroyed, strings.TrimPrefix(c, "destroy -r "))
			}
		}
		want := []string{tc.want + "/ct", tc.want + "/image", tc.want + "/fetch"}
		if !slices.Equal(destroyed, want) {
			t.Errorf("pool %q destroyed %q, want %q (calls %v)", tc.pool, destroyed, want, z.calls)
		}
	}
}

// A stored pool-dataset that names the box's own state is refused by the purge itself, before
// anything is destroyed, whatever the commit check did when it was stored. The control is
// the same call on a dataset of another pool.
func TestPurgeRefusesTheBoxsOwnDatasets(t *testing.T) {
	for _, pool := range []string{"zroot/data", "zroot/ROOT", "zroot/data/container/ct", "zroot/data/state", "zroot/data/config-fw-1", "zroot/data/container/../state", "tank"} {
		z := &fakeZFS{mounts: map[string]string{}}
		l := &LinuxOS{State: t.TempDir(), ComponentDS: "zroot/data/container/component", Pool: "zroot/data/container", ZFS: z.run}
		if err := l.Uninstall(true, pool); err == nil {
			t.Errorf("%s: the purge ran", pool)
		}
		if len(z.calls) != 0 {
			t.Errorf("%s: zfs was run: %v", pool, z.calls)
		}
	}
	z := &fakeZFS{mounts: map[string]string{}}
	l := &LinuxOS{State: t.TempDir(), ComponentDS: "zroot/data/container/component", Pool: "zroot/data/container", ZFS: z.run}
	if err := l.Uninstall(true, "tank/data/ct"); err != nil || len(z.calls) == 0 {
		t.Errorf("control: another pool's dataset refused: %v %v", err, z.calls)
	}
}

// The manager is the process the pid file names that runs the mounted component's binary, is in the
// manager's cgroup and started when the file says: a container's process that is named
// flintwall-ctr and has taken a freed pid is not it, and neither is a pid that was reused. Controls:
// the real one passes, and so does one from a pid file written before start times were kept.
func TestManagerIsKnownByMoreThanItsName(t *testing.T) {
	proc := t.TempDir()
	mount := filepath.Join(t.TempDir(), "component")
	put := func(pid, cgroup, exe, start string) {
		d := filepath.Join(proc, pid)
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "comm"), []byte("flintwall-ctr"+"\n"), 0o644)
		os.WriteFile(filepath.Join(d, "stat"), []byte(pid+" (flintwall-ctr) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 "+start+" 0 0"), 0o644)
		os.WriteFile(filepath.Join(d, "cgroup"), []byte("0::"+cgroup+"\n"), 0o644)
		os.WriteFile(filepath.Join(d, "cmdline"), []byte("flintwall-ctr\x00-pool\x00zroot/data/other\x00"), 0o644)
		if exe != "" {
			os.Symlink(exe, filepath.Join(d, "exe"))
		}
	}
	bin := filepath.Join(mount, "bin", "flintwall-ctr")
	put("100", "/flintwall.container/manager", bin, "5000")
	put("101", "/flintwall.container/ctr-web", bin, "5000")
	put("102", "/flintwall.container/manager", "/usr/bin/other", "5000")
	put("103", "/flintwall.container/manager", bin, "5999")
	run := t.TempDir()
	l := &LinuxOS{Proc: proc, Run: run, Mountpoint: mount, CgroupParent: "flintwall.container"}
	for _, tc := range []struct {
		name, file string
		want       bool
	}{
		{"the manager", "100 5000", true},
		{"the manager, a pid file from before start times", "100", true},
		{"in a container's cgroup", "101 5000", false},
		{"another binary", "102 5000", false},
		{"a pid reused after the manager went", "103 5000", false},
	} {
		os.WriteFile(filepath.Join(run, "manager.pid"), []byte(tc.file+"\n"), 0o600)
		if got := l.ManagerRunning(); got != tc.want {
			t.Errorf("%s: running=%v, want %v", tc.name, got, tc.want)
		}
		if got := l.ManagerPool() != ""; got != tc.want {
			t.Errorf("%s: pool read=%v, want %v", tc.name, got, tc.want)
		}
	}
}

// A container's proc file is read through a limit, and one over it is left out whole. The control: a
// file just under the limit is read in full, and a missing one is "".
func TestProcReadsAreCapped(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, n int) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(strings.Repeat("a", n)), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if got := readCapped(write("small", 1000)); len(got) != 1000 {
		t.Errorf("a small file read as %d bytes", len(got))
	}
	if got := readCapped(write("edge", maxProcRead)); len(got) != maxProcRead {
		t.Errorf("a file at the limit read as %d bytes", len(got))
	}
	if got := readCapped(write("big", maxProcRead+1)); got != "" {
		t.Errorf("a file over the limit read as %d bytes", len(got))
	}
	if got := readCapped(filepath.Join(dir, "none")); got != "" {
		t.Errorf("a missing file: %q", got)
	}
}
