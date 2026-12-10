//go:build linux

package container

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/container/component"
	ct "flintwall.org/flintwall/internal/schema/container"
)

// LinuxOS is OS on a box.
type LinuxOS struct {
	// Proc is the process filesystem, "" for /proc; tests give a fake.
	Proc string
	// State holds each installed version's index, as install wrote it: <State>/component/<version>.json.
	State string
	// ComponentDS is the datasets' parent: zroot/data/container/component.
	ComponentDS string
	// Mountpoint is where the chosen version is mounted.
	Mountpoint string
	// Run is flintwall-ctr's runtime directory, with its pid file.
	Run string
	// Nft is the nft binary, for reading whether a chain is loaded.
	Nft string
	// Pool is pool-dataset, passed to the manager.
	Pool string
	// NSDir, when set, is where the manager keeps the containers' namespaces (netns and userns below it).
	NSDir string
	// CgroupParent is the containers' parent cgroup under /sys/fs/cgroup, flintwall-containers when empty.
	// A second core on one machine, as in a lab, is given a parent of its own.
	CgroupParent string
	// UsernsFile is the sysctl file for user.max_user_namespaces: /proc/sys/user/max_user_namespaces
	// when empty. A second core on one machine, as in a lab, is given a file of its own.
	UsernsFile string
	// ZFS runs zfs, but in tests.
	ZFS func(args ...string) (string, error)
}

const cgroupRoot = "/sys/fs/cgroup/flintwall-containers"

// cgroupRoot is the containers' parent cgroup: flintwall-containers when CgroupParent is empty.
func (l *LinuxOS) cgroupRoot() string {
	if l.CgroupParent != "" {
		return filepath.Join("/sys/fs/cgroup", l.CgroupParent)
	}
	return cgroupRoot
}

func (l *LinuxOS) zfs(args ...string) (string, error) {
	if l.ZFS != nil {
		return l.ZFS(args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "zfs", args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("zfs %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Installed reads the indexes install kept.
func (l *LinuxOS) Installed() []component.Index {
	files, _ := filepath.Glob(filepath.Join(l.State, "component", "*.json"))
	var out []component.Index
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var ix component.Index
		if json.Unmarshal(b, &ix) == nil && ix.Version != "" {
			out = append(out, ix)
		}
	}
	return out
}

// Mounted reads which version's dataset is mounted at the mountpoint.
func (l *LinuxOS) Mounted() string {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) > 9 && f[4] == l.Mountpoint {
			for i, x := range f {
				// Only a version's dataset: the shared bind under it (makeShared) is no version.
				if x == "-" && i+2 < len(f) && strings.HasPrefix(f[i+2], l.ComponentDS+"/") {
					return strings.TrimPrefix(f[i+2], l.ComponentDS+"/")
				}
			}
		}
	}
	return ""
}

// Mount mounts a version read-only at the mountpoint, after any other.
func (l *LinuxOS) Mount(version string) error {
	if l.Mounted() != "" {
		if err := l.Unmount(); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(l.Mountpoint, 0o755); err != nil {
		return err
	}
	if err := makeShared(l.Mountpoint); err != nil {
		return err
	}
	return unix.Mount(l.ComponentDS+"/"+version, l.Mountpoint, "zfs", unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV, "")
}

// makeShared makes a directory a shared mount of its own, a bind onto itself, for something to be
// mounted on: a mount namespace made later (ip netns exec, a daemon's private namespace) then holds
// slave copies, and an unmount here, whose propagation follows the parent's, takes them away too.
// On the lab a process started by ip netns exec kept a private copy of the component's mount, and
// uninstall failed with "dataset is busy" long after the core had unmounted it.
func makeShared(dir string) error {
	if !isMountpoint(dir) {
		if err := unix.Mount(dir, dir, "", unix.MS_BIND, ""); err != nil {
			return err
		}
	}
	return unix.Mount("", dir, "", unix.MS_SHARED, "")
}

// isMountpoint says whether dir is a mount's root in this namespace, from mountinfo.
func isMountpoint(dir string) bool {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) > 4 && f[4] == dir {
			return true
		}
	}
	return false
}

// Unmount takes it away.
func (l *LinuxOS) Unmount() error {
	if err := unix.Unmount(l.Mountpoint, 0); err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

func (l *LinuxOS) pidFile() string { return filepath.Join(l.Run, "manager.pid") }

// ManagerRunning reads the pid file and asks whether that process is the manager.
func (l *LinuxOS) ManagerRunning() bool {
	_, ok := l.pidFileManager()
	return ok
}

// pidFileManager is the pid the file names, when that process is the manager this core started: alive,
// named flintwall-ctr, running the mounted component's binary, in the manager's cgroup, and (when the
// file says when it started) the process that started then. A process of a container is a host
// process whose name it chooses, and takes a freed pid.
func (l *LinuxOS) pidFileManager() (int, bool) {
	b, err := os.ReadFile(l.pidFile())
	if err != nil {
		return 0, false
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0, false
	}
	pid, err := strconv.Atoi(f[0])
	if err != nil || pid <= 0 {
		return 0, false
	}
	id := managerID{cgroup: strings.TrimPrefix(filepath.Join(l.cgroupRoot(), "manager"), "/sys/fs/cgroup"), exe: filepath.Join(l.Mountpoint, "bin", "flintwall-ctr")}
	if len(f) > 1 {
		id.start = f[1]
	}
	proc := l.Proc
	if proc == "" {
		proc = "/proc"
	}
	if !liveManager(proc, pid) || !id.matches(proc, pid) {
		return 0, false
	}
	return pid, true
}

// managerID is what makes a process the manager and not a process with its name. An empty field is
// not checked.
type managerID struct {
	cgroup string // the cgroup v2 path, such as /flintwall.container/manager
	exe    string // the binary's path
	start  string // the start time field of /proc/<pid>/stat
}

func (id managerID) matches(proc string, pid int) bool {
	dir := filepath.Join(proc, strconv.Itoa(pid))
	if id.cgroup != "" {
		b, err := os.ReadFile(filepath.Join(dir, "cgroup"))
		if err != nil {
			return false
		}
		ok := false
		for _, line := range strings.Split(string(b), "\n") {
			if p, found := strings.CutPrefix(line, "0::"); found && p == id.cgroup {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if id.exe != "" {
		got, err := os.Readlink(filepath.Join(dir, "exe"))
		if err != nil || strings.TrimSuffix(got, " (deleted)") != id.exe {
			return false
		}
	}
	return id.start == "" || procStartTime(proc, pid) == id.start
}

// procStartTime is the process's start time in clock ticks since boot (field 22 of stat), "" if unread.
func procStartTime(proc string, pid int) string {
	b, err := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "stat"))
	if err != nil {
		return ""
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return ""
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 {
		return ""
	}
	return f[19] // fields after the name begin at field 3, so field 22 is the 20th
}

// liveManager says whether pid is flintwall-ctr and alive: a zombie keeps its comm, and on the lab
// a manager that had exited at start still read as running until something reaped it.
func liveManager(proc string, pid int) bool {
	dir := filepath.Join(proc, strconv.Itoa(pid))
	comm, err := os.ReadFile(filepath.Join(dir, "comm"))
	if err != nil || strings.TrimSpace(string(comm)) != "flintwall-ctr" {
		return false
	}
	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return false
	}
	// The state follows the command's closing parenthesis.
	s := string(stat)
	i := strings.LastIndexByte(s, ')')
	if i < 0 || i+2 >= len(s) {
		return false
	}
	return s[i+2] != 'Z' && s[i+2] != 'X'
}

// StartManager starts flintwall-ctr from the mounted component in its own cgroup, beside the
// containers', with its own memory.max.
func (l *LinuxOS) StartManager(version, pool string) error {
	if pool != "" {
		// The manager's datasets are where pool-dataset says; the component's stay where install put them.
		l.Pool = pool
	}
	if _, err := l.zfs("list", "-H", "-o", "name", l.Pool); err != nil {
		if _, err := l.zfs("create", "-p", "-o", "canmount=off", l.Pool); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(l.Run, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(l.cgroupRoot(), "manager"), 0o755); err != nil {
		return err
	}
	// A manager no pid file names is ended first: two would fight over the containers, and the
	// stray one, unreachable, keeps the component busy.
	if stray := managerPids("/proc", filepath.Join(l.cgroupRoot(), "manager", "cgroup.procs")); len(stray) > 0 {
		if err := l.StopManager(); err != nil {
			return err
		}
	}
	cmd := exec.Command(filepath.Join(l.Mountpoint, "bin", "flintwall-ctr"), "-pool", l.Pool, "-component", l.Mountpoint, "-run", l.Run, "-state", l.State, "-socket", filepath.Join(l.Run, "manager.sock"), "-cgroup", l.cgroupParent(), "-ns-dir", l.NSDir)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, UseCgroupFD: false}
	// Its own output goes to a log on the runtime tmpfs, whose end a failed start shows: on the lab
	// it went nowhere, and a manager that refused to start said nothing.
	logPath := filepath.Join(l.Run, "manager.log")
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	// A stale socket from a manager that's gone would answer "connection refused" to the wait.
	os.Remove(filepath.Join(l.Run, "manager.sock"))
	if err := cmd.Start(); err != nil {
		logf.Close()
		return err
	}
	logf.Close()
	pid := cmd.Process.Pid
	// Reaped when it exits, so an exited manager never lingers as a zombie that reads as running.
	go cmd.Wait()
	if err := os.WriteFile(filepath.Join(l.cgroupRoot(), "manager", "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o644); err != nil {
		cmd.Process.Kill()
		return err
	}
	if err := os.WriteFile(l.pidFile(), []byte(strconv.Itoa(pid)+" "+procStartTime("/proc", pid)+"\n"), 0o600); err != nil {
		return err
	}
	// Until it listens, the pass's next op to it fails (on the lab: "the container manager isn't
	// answering", and nothing started until the next periodic pass).
	if err := waitListening(filepath.Join(l.Run, "manager.sock"), 10*time.Second); err != nil {
		return fmt.Errorf("%w; its log ends: %s", err, logTail(logPath, 400))
	}
	return nil
}

// logTail is the end of a log, for an error.
func logTail(path string, n int) string {
	b, _ := os.ReadFile(path)
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return strings.TrimSpace(string(b))
}

// waitListening waits for a unix socket to take a connection.
func waitListening(path string, d time.Duration) error {
	deadline := time.Now().Add(d)
	for {
		c, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			c.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("flintwall-ctr isn't listening on %s after %s: %w", path, d, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// StopManager ends it, and any other manager in its cgroup: on the lab a manager no pid file
// named (left by a start that a core restart cut short) kept the component's mount busy, and every
// update failed. Its containers were stopped first (Plan), and the shims aren't managers.
func (l *LinuxOS) StopManager() error {
	pids := managerPids("/proc", filepath.Join(l.cgroupRoot(), "manager", "cgroup.procs"))
	if pid, ok := l.pidFileManager(); ok && !slices.Contains(pids, pid) {
		pids = append(pids, pid)
	}
	alive := func() bool {
		for _, p := range pids {
			if liveManager("/proc", p) {
				return true
			}
		}
		return false
	}
	for _, p := range pids {
		unix.Kill(p, unix.SIGTERM)
	}
	for i := 0; i < 50 && alive(); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	for _, p := range pids {
		if liveManager("/proc", p) {
			unix.Kill(p, unix.SIGKILL)
		}
	}
	if err := os.Remove(l.pidFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// managerPids are the flintwall-ctr managers in the manager's cgroup: every live flintwall-ctr
// there that isn't a shim.
func managerPids(proc, cgroupProcs string) []int {
	b, _ := os.ReadFile(cgroupProcs)
	var out []int
	for _, f := range strings.Fields(string(b)) {
		pid, err := strconv.Atoi(f)
		if err != nil || !liveManager(proc, pid) {
			continue
		}
		cmd, _ := os.ReadFile(filepath.Join(proc, f, "cmdline"))
		if args := strings.Split(string(cmd), "\x00"); len(args) > 1 && args[1] == "shim" {
			continue
		}
		out = append(out, pid)
	}
	return out
}

// ReadProc reads one of a process's /proc files.
func (l *LinuxOS) ReadProc(pid int, file string) string {
	proc := l.Proc
	if proc == "" {
		proc = "/proc"
	}
	return readCapped(filepath.Join(proc, strconv.Itoa(pid), file))
}

// maxProcRead is the most one of a container's proc or cgroup files is read at: a container with NET_ADMIN makes
// its own network files as long as its memory lets it. A file over it is left out, not cut short, so
// no half of an address list is shown as the whole.
const maxProcRead = 4 << 20

func readCapped(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxProcRead+1))
	if err != nil || len(b) > maxProcRead {
		return ""
	}
	return string(b)
}

// ReadCgroup reads a file of the parent cgroup, or of a container's under it.
func (l *LinuxOS) ReadCgroup(f string) string {
	return strings.TrimSpace(readCapped(filepath.Join(l.cgroupRoot(), f)))
}

// WriteCgroup writes one, making the cgroup and turning on the controllers its children need.
func (l *LinuxOS) WriteCgroup(f, v string) error {
	if err := os.MkdirAll(filepath.Dir(filepath.Join(l.cgroupRoot(), f)), 0o755); err != nil {
		return err
	}
	ctl := filepath.Join(l.cgroupRoot(), "cgroup.subtree_control")
	if cur, _ := os.ReadFile(ctl); !strings.Contains(string(cur), "memory") {
		if err := os.WriteFile("/sys/fs/cgroup/cgroup.subtree_control", []byte("+cpu +memory +pids +io"), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(ctl, []byte("+cpu +memory +pids +io"), 0o644); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(l.cgroupRoot(), f), []byte(v), 0o644)
}

// RemoveCgroup removes the empty cgroups once nothing's in them.
func (l *LinuxOS) RemoveCgroup() error {
	os.Remove(filepath.Join(l.cgroupRoot(), "manager"))
	if err := os.Remove(l.cgroupRoot()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

const usernsFile = "/proc/sys/user/max_user_namespaces"

// UsernsMax reads the sysctl.
// cgroupParent is the name oci and the shims use: with a leading slash.
func (l *LinuxOS) cgroupParent() string {
	if l.CgroupParent != "" {
		return "/" + strings.TrimPrefix(l.CgroupParent, "/")
	}
	return "/flintwall-containers"
}

func (l *LinuxOS) usernsFile() string {
	if l.UsernsFile != "" {
		return l.UsernsFile
	}
	return usernsFile
}

func (l *LinuxOS) UsernsMax() int {
	b, _ := os.ReadFile(l.usernsFile())
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// SetUsernsMax writes it.
func (l *LinuxOS) SetUsernsMax(n int) error {
	return os.WriteFile(l.usernsFile(), []byte(strconv.Itoa(n)), 0o644)
}

// ChainLoaded asks nft whether the host end's chain is in the table.
func (l *LinuxOS) ChainLoaded(dev string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, l.Nft, "list", "chain", "inet", "flintwall", "ctsrc_"+dev).Run() == nil
}

// MemTotal is the box's RAM.
func (l *LinuxOS) MemTotal() int64 {
	var si unix.Sysinfo_t
	if unix.Sysinfo(&si) != nil {
		return 0
	}
	return int64(si.Totalram) * int64(si.Unit)
}

// LoadNeighbour loads the netdev table as one transaction.
func (l *LinuxOS) LoadNeighbour(text string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, l.Nft, "-f", "-")
	cmd.Stdin = strings.NewReader(text)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Prefixes6 reads a bridge's global IPv6 prefixes.
func (l *LinuxOS) Prefixes6(bridge string) []netip.Prefix {
	ifc, err := net.InterfaceByName(bridge)
	if err != nil {
		return nil
	}
	addrs, _ := ifc.Addrs()
	var out []netip.Prefix
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() {
			out = append(out, p)
		}
	}
	return out
}

// BridgeState is a bridge's MTU and addresses as the kernel has them.
func (l *LinuxOS) BridgeState(bridge string) (int, []netip.Prefix, bool) {
	ifc, err := net.InterfaceByName(bridge)
	if err != nil {
		return 0, nil, false
	}
	addrs, _ := ifc.Addrs()
	var out []netip.Prefix
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p)
		}
	}
	return ifc.MTU, out, true
}

// ForeignTables are the nft tables on the box that Flintwall doesn't own: the ones whose names don't begin
// with flintwall. A runtime that made its own tables for containers would show here.
func (l *LinuxOS) ForeignTables() ([]string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, l.Nft, "list", "tables").Output()
	if err != nil {
		return nil, false
	}
	return foreignTables(string(out)), true
}

// CPUs is the box's.
func (l *LinuxOS) CPUs() int { return runtime.NumCPU() }

// Install verifies a bundle and only then makes its version's dataset and writes its files, which
// are checked again as they're written. A failure destroys the dataset, so a half-installed version
// never exists. The dataset is read-only once it's written.
func (l *LinuxOS) Install(file string, v component.Verifier, core string) (component.Index, error) {
	f, err := os.Open(file)
	if err != nil {
		return component.Index{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return component.Index{}, err
	}
	ix, err := component.Verify(f, st.Size(), v, core)
	if err != nil {
		return ix, err
	}
	ds := l.ComponentDS + "/" + ix.Version
	if _, err := l.zfs("list", "-H", ds); err == nil {
		return ix, fmt.Errorf("component %s is installed already", ix.Version)
	}
	dir := filepath.Join(l.State, "component-staging", ix.Version)
	if _, err := l.zfs("create", "-p", "-o", "mountpoint="+dir, "-o", "exec=on", "-o", "setuid=off", "-o", "devices=off", ds); err != nil {
		return ix, err
	}
	fail := func(err error) (component.Index, error) {
		if _, derr := l.zfs("destroy", "-r", ds); derr != nil {
			return ix, fmt.Errorf("%w; and its dataset is left: %v", err, derr)
		}
		return ix, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fail(err)
	}
	// The root is closed before the dataset is unmounted: held open, it kept the mount busy, so on
	// the lab every install failed at the next step and the failure couldn't destroy the dataset.
	_, err = component.Extract(f, st.Size(), v, core, root)
	root.Close()
	if err != nil {
		return fail(err)
	}
	if _, err := l.zfs("set", "readonly=on", "canmount=noauto", "mountpoint=legacy", ds); err != nil {
		return fail(err)
	}
	if err := os.MkdirAll(filepath.Join(l.State, "component"), 0o700); err != nil {
		return fail(err)
	}
	b, _ := json.Marshal(ix)
	if err := os.WriteFile(filepath.Join(l.State, "component", ix.Version+".json"), b, 0o600); err != nil {
		return fail(err)
	}
	return ix, nil
}

// RemoveVersion destroys one version's dataset and record, refusing the mounted one.
func (l *LinuxOS) RemoveVersion(version string) error {
	if l.Mounted() == version {
		return fmt.Errorf("component %s is mounted", version)
	}
	if _, err := l.zfs("destroy", "-r", l.ComponentDS+"/"+version); err != nil && !strings.Contains(err.Error(), "does not exist") {
		return err
	}
	os.RemoveAll(filepath.Join(l.State, "component-staging", version))
	return os.Remove(filepath.Join(l.State, "component", version+".json"))
}

// Preferred reads the version update or rollback chose.
func (l *LinuxOS) Preferred() string {
	b, _ := os.ReadFile(filepath.Join(l.State, "component-preferred"))
	return strings.TrimSpace(string(b))
}

// SetPreferred keeps it, written whole or not at all.
func (l *LinuxOS) SetPreferred(version string) error {
	f := filepath.Join(l.State, "component-preferred")
	if err := os.WriteFile(f+".new", []byte(version+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(f+".new", f)
}

// Uninstall destroys every component version, and with purgeData images, roots and mounts too.
// Base files are untouched (T-CT-1).
func (l *LinuxOS) Uninstall(purgeData bool, pool string) error {
	if pool == "" {
		pool = l.Pool
	}
	if purgeData {
		// Never aimed at the box's own state, whatever the stored config says.
		if why := ct.PoolProblem(pool); why != "" {
			return fmt.Errorf("pool-dataset %s %s: nothing destroyed", pool, why)
		}
	}
	if l.ManagerRunning() {
		return errors.New("refused while flintwall-ctr runs")
	}
	if err := l.Unmount(); err != nil {
		return err
	}
	if _, err := l.zfs("destroy", "-r", l.ComponentDS); err != nil && !strings.Contains(err.Error(), "does not exist") {
		return err
	}
	os.RemoveAll(filepath.Join(l.State, "component"))
	os.RemoveAll(filepath.Join(l.State, "component-staging"))
	os.Remove(filepath.Join(l.State, "component-preferred"))
	if purgeData {
		for _, ds := range ct.PurgeSet(pool) {
			if _, err := l.zfs("destroy", "-r", ds); err != nil && !strings.Contains(err.Error(), "does not exist") {
				return err
			}
		}
		// On the box's own pool the dataset is the box's container area, made by the manager: it goes too, when
		// nothing else is in it (a plain destroy, which refuses one with children). On another pool it is
		// the operator's, and stays.
		if strings.HasPrefix(pool, "zroot/") {
			if _, err := l.zfs("destroy", pool); err != nil && !strings.Contains(err.Error(), "does not exist") && !strings.Contains(err.Error(), "has children") {
				return err
			}
		}
		// The manager's record of each image goes with its dataset. A record left behind says an image
		// is in the store when it is not, and a pull of that digest would then report success and fetch
		// nothing, leaving its container image-missing for good.
		os.RemoveAll(filepath.Join(l.State, "images"))
		os.RemoveAll(filepath.Join(l.State, "image"))
	}
	return nil
}

// ManagerPool reads the -pool the running manager was started with, from its command line.
func (l *LinuxOS) ManagerPool() string {
	pid, ok := l.pidFileManager()
	if !ok {
		return ""
	}
	args := strings.Split(strings.TrimRight(l.ReadProc(pid, "cmdline"), "\x00"), "\x00")
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-pool" {
			return args[i+1]
		}
	}
	return ""
}

// QuotaOf reads a dataset's quota in bytes, 0 for none. False when the dataset isn't there.
func (l *LinuxOS) QuotaOf(ds string) (int64, bool) {
	out, err := l.zfs("get", "-Hp", "-o", "value", "quota", ds)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	return v, err == nil
}

// SetQuota sets a dataset's quota, none for 0.
func (l *LinuxOS) SetQuota(ds string, q int64) error {
	v := "none"
	if q > 0 {
		v = strconv.FormatInt(q, 10)
	}
	_, err := l.zfs("set", "quota="+v, ds)
	return err
}

// PoolUsable says whether the dataset can be made: its parent is there, so its pool is.
func (l *LinuxOS) PoolUsable(ds string) error {
	if _, err := l.zfs("list", "-H", "-o", "name", ds); err == nil {
		return nil
	}
	i := strings.LastIndexByte(ds, '/')
	if i < 0 {
		return fmt.Errorf("%s is not below a pool", ds)
	}
	if _, err := l.zfs("list", "-H", "-o", "name", ds[:i]); err != nil {
		return fmt.Errorf("%s is not there, so %s can't be made", ds[:i], ds)
	}
	return nil
}

// PoolInUse says whether a dataset holds images or containers.
func (l *LinuxOS) PoolInUse(ds string) bool {
	out, err := l.zfs("list", "-H", "-o", "name", "-d", "1", "-r", ds)
	if err != nil {
		return false
	}
	for _, n := range strings.Fields(out) {
		if n != ds && n != l.ComponentDS {
			return true
		}
	}
	return false
}

// VolumeDir is where the container host mounts a volume: host.Paths.VolDir under the state directory
// the manager is started with (-state), which a restore needs to make a missing volume (A-2720). It is
// worked out here, not by calling the host package, which is the component's and not in the base image
// (A-680); a test holds the two the same.
func (l *LinuxOS) VolumeDir(container, mount string) string {
	return filepath.Join(l.State, "vol", container, mount)
}
