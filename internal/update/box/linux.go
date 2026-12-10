//go:build linux

package box

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/espmount"
	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/efi"
	"flintwall.org/flintwall/internal/update/payload"
	"flintwall.org/flintwall/internal/update/preflight"
	"flintwall.org/flintwall/internal/update/trial"
)

// LinuxSystem is the box.
type LinuxSystem struct {
	P    Paths
	Run  bootenv.Runner
	Core Core
}

func (s *LinuxSystem) run(name string, args ...string) (string, error) {
	return s.Run(context.Background(), name, args...)
}

// poolDisks reads the whole disks behind the pool from zpool list -vHP.
func poolDisks(out string) []string {
	var disks []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || !strings.HasPrefix(f[0], "/dev/") {
			continue
		}
		disk := strings.TrimRight(f[0], "0123456789")
		if strings.Contains(f[0], "nvme") || strings.Contains(f[0], "mmcblk") {
			disk = strings.TrimSuffix(disk, "p")
		}
		dup := false
		for _, d := range disks {
			dup = dup || d == disk
		}
		if !dup {
			disks = append(disks, disk)
		}
	}
	return disks
}

func partDevice(disk string, n int) string {
	last := disk[len(disk)-1]
	if last >= '0' && last <= '9' {
		return disk + "p" + strconv.Itoa(n)
	}
	return disk + strconv.Itoa(n)
}

// ESPs implements System: partition 1 of every disk in the pool.
func (s *LinuxSystem) ESPs() ([]ESPDev, error) {
	out, err := s.run("zpool", "list", "-vHP", bootenv.Pool)
	if err != nil {
		return nil, err
	}
	var esps []ESPDev
	states := diskStates(out)
	for _, d := range poolDisks(out) {
		dev := partDevice(d, 1)
		sg, _ := s.run("sgdisk", "-i", "1", d)
		esps = append(esps, ESPDev{Disk: d, Device: dev, Part: 1, PartUUID: PartUUIDFromSgdisk(sg), Offline: states[d]})
	}
	return esps, nil
}

// MountESP implements System. Nothing on an ESP is run from here. It holds the lock every mount of
// an ESP on the box takes (espmount, A-1702) until the unmount, so the core's read-only check of
// the ESPs can't make this read-write mount fail with "Resource busy". The callers mount one ESP at
// a time.
func (s *LinuxSystem) MountESP(dev string) (string, func() error, error) {
	return s.mountESP(dev, false)
}

// mountESP mounts an ESP, read only when ro is set: preflight reads the free space and the menu and
// writes nothing, so a verify run by a reader mounts nothing read-write.
func (s *LinuxSystem) mountESP(dev string, ro bool) (string, func() error, error) {
	own := "noexec,nosuid,nodev"
	if ro {
		own += ",ro"
	}
	dir := filepath.Join(s.P.Run, "esp-"+filepath.Base(dev))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", nil, err
	}
	unlock, err := espmount.Lock(espmount.LockPath, "fw-update", espmount.Wait)
	if err != nil {
		return "", nil, err
	}
	if err := bootenv.MountAt(context.Background(), s.Run, dir, "-t", "vfat", "-o", espmount.Options(own), dev); err != nil {
		unlock()
		return "", nil, err
	}
	return dir, func() error {
		defer unlock()
		if !ro {
			_, _ = s.run("sync")
		}
		_, err := s.run("umount", dir)
		return err
	}, nil
}

// Extract implements System.
func (s *LinuxSystem) Extract(r io.Reader, beDir, releaseDir string, limit int64) error {
	t := &payload.DirTarget{Root: beDir, ReleaseTo: releaseDir}
	if err := t.CheckEmpty(); err != nil {
		return err
	}
	_, err := payload.Extract(r, t, limit)
	if err == nil {
		_, _ = s.run("sync")
	}
	return err
}

// Migrate implements System: the new boot environment, read-only, with its config clone at
// /config, and the new image's flintwalld reading the config as its migrations leave it. Its
// daemons' checks come from its own `flintwalld preflight`, where the image has it.
func (s *LinuxSystem) Migrate(be, configDS string) ([]preflight.DaemonCheck, error) {
	root := filepath.Join(s.P.Run, "migrate")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	if err := bootenv.MountAt(context.Background(), s.Run, root, "-t", "zfs", "-o", "zfsutil,ro", bootenv.Dataset(be)); err != nil {
		return nil, err
	}
	defer s.umountLogged(root)
	cfg := filepath.Join(root, "config")
	if err := bootenv.MountAt(context.Background(), s.Run, cfg, "-t", "zfs", "-o", "zfsutil", configDS); err != nil {
		return nil, err
	}
	defer s.umountLogged(cfg)
	out, err := runWithDeadline(s.Run, migrateTimeout, "chroot", root, "/usr/sbin/flintwalld", "migrate", "--root=/config")
	if err != nil {
		return nil, fmt.Errorf("%s", strings.TrimSpace(out))
	}
	// The daemons' checks write their files to a scratch tmpfs over the new root's /run, and see the
	// running kernel's /proc and /dev; nothing else of the new root is writable (A-2069).
	unmount, err := s.preflightMounts(root)
	if err != nil {
		return []preflight.DaemonCheck{{Name: "checks", NotRun: "their scratch directory could not be made: " + err.Error()}}, nil
	}
	defer unmount()
	out, err = runWithDeadline(s.Run, migrateTimeout, "chroot", root, "/usr/sbin/flintwalld", "preflight", "--root=/config", "--scratch="+preflightScratch)
	checks := parseDaemonChecks(out, err)
	return checks, nil
}

// preflightScratch is where the new image's preflight writes, inside its root: a tmpfs of at most
// 64 MiB, gone when the checks end.
const preflightScratch = "/run/flintwall-preflight"

// preflightMounts mounts, below root, a tmpfs at /run and the kernel's /proc and /dev, and returns
// what unmounts them, in the reverse order.
func (s *LinuxSystem) preflightMounts(root string) (func(), error) {
	var done []string
	unmount := func() {
		for i := len(done) - 1; i >= 0; i-- {
			s.umountLogged(done[i])
		}
	}
	for _, m := range [][]string{
		{"/run", "-t", "tmpfs", "-o", "size=64m,mode=0755,nosuid,nodev", "tmpfs"},
		{"/proc", "-t", "proc", "-o", "nosuid,nodev,noexec", "proc"},
		{"/dev", "-t", "devtmpfs", "-o", "nosuid,noexec", "devtmpfs"},
	} {
		dir := filepath.Join(root, m[0])
		if _, err := s.run("mount", append(m[1:], dir)...); err != nil {
			unmount()
			return nil, fmt.Errorf("%s: %w", m[0], err)
		}
		done = append(done, dir)
	}
	return unmount, nil
}

// umountLogged unmounts and says so on stderr when it fails, so a stuck mount is not silent.
func (s *LinuxSystem) umountLogged(dir string) {
	if _, err := s.run("umount", dir); err != nil {
		fmt.Fprintf(os.Stderr, "fw-update: unmounting %s failed: %v\n", dir, err)
	}
}

// ReleaseMounts implements System.
func (s *LinuxSystem) ReleaseMounts(verify bool) error {
	dirs := []string{filepath.Join(s.P.Run, "migrate"), filepath.Join(s.P.Run, "be")}
	if verify {
		dirs = append(dirs, filepath.Join(s.P.Run, "verify"))
	}
	b, err := os.ReadFile(s.P.Mounts)
	if err != nil {
		return err
	}
	var errs []error
	esp, other := SplitESPMounts(ReleaseTargets(string(b), s.P.Run, dirs), s.P.Run)
	for _, m := range other {
		if _, err := s.run("umount", m); err != nil {
			errs = append(errs, fmt.Errorf("unmounting %s: %w", m, err))
		}
	}
	errs = append(errs, releaseESPMounts(esp, func() (func(), error) {
		return espmount.Lock(espmount.LockPath, "fw-update release", 0)
	}, func(m string) error { _, err := s.run("umount", m); return err }))
	return errors.Join(errs...)
}

// Reboot implements System.
func (s *LinuxSystem) Reboot() error {
	_, err := s.run("/sbin/reboot")
	return err
}

// BaseChains implements System.
func (s *LinuxSystem) BaseChains(ctx context.Context) []string {
	out, err := s.Run(ctx, "nft", "list", "chains")
	if err != nil {
		return nil
	}
	return trial.ParseBaseChains(out)
}

// BoardID implements System, with the same bytes as fw-platform and the boot (A-78).
func (s *LinuxSystem) BoardID() string {
	h := sha256.New()
	for _, f := range []string{"board_vendor", "board_name", "board_serial", "product_uuid"} {
		data, _ := os.ReadFile(filepath.Join(s.P.DMI, f))
		h.Write(data)
		h.Write([]byte("|\n"))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func uname() string {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Machine[:])
}

// Arch is the running kernel's machine.
func Arch() string { return uname() }

// Facts implements System.
func (s *LinuxSystem) Facts(ctx context.Context) (preflight.Facts, error) {
	var f preflight.Facts
	f.Arch = uname()
	img, err := s.P.Image()
	if err != nil {
		return f, err
	}
	f.RunningVersion = img.Version
	f.RunningSchema, _ = strconv.Atoi(img.Schema)
	if out, err := s.run("zpool", "list", "-H", "-o", "health", bootenv.Pool); err == nil {
		f.PoolState = strings.TrimSpace(out)
	}
	if out, err := s.run("zpool", "status", bootenv.Pool); err == nil {
		f.Scrubbing = strings.Contains(out, "scrub in progress")
		f.Resilvering = strings.Contains(out, "resilver in progress")
	}
	if out, err := s.run("zfs", "get", "-Hp", "-o", "value", "available", bootenv.Pool); err == nil {
		f.PoolFree, _ = strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	}
	if out, err := s.run("zpool", "get", "-H", "-o", "value", "compatibility", bootenv.Pool); err == nil {
		f.PoolCompat = strings.TrimSpace(out)
	}
	if out, err := s.run("zfs", "get", "-H", "-o", "value", "encryption", bootenv.Root); err == nil {
		f.EncryptedRoot = strings.TrimSpace(out) != "off" && strings.TrimSpace(out) != "-"
	}
	esps, err := s.ESPs()
	if err != nil {
		return f, err
	}
	for _, e := range esps {
		pe := preflight.ESP{Device: e.Device, Offline: e.Offline}
		if e.Offline != "" {
			f.ESPs = append(f.ESPs, pe)
			continue
		}
		dir, unmount, err := s.mountESP(e.Device, true)
		if err == nil {
			if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(efi.MenuFile))); err == nil {
				pe.Whole = true
			}
			if b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(efi.MenuFile))); err == nil {
				if line, err := efi.Cmdline(b); err == nil && strings.HasPrefix(efi.GetArg(line, "zbm.timeout"), "-") {
					f.BootMenuWaits = true
				}
			}
			pe.Free, _ = efi.Free(dir)
			if st, err := os.Stat(filepath.Join(dir, filepath.FromSlash(efi.TrialFile))); err == nil {
				pe.TrialNow = st.Size()
			}
			_ = unmount()
		}
		f.ESPs = append(f.ESPs, pe)
	}
	var si unix.Sysinfo_t
	if unix.Sysinfo(&si) == nil {
		f.RAM = int64(si.Totalram) * int64(si.Unit)
	}
	var tx unix.Timex
	if st, err := unix.Adjtimex(&tx); err == nil {
		f.ClockSynced = st != unix.TIME_ERROR && tx.Status&unix.STA_UNSYNC == 0
	}
	if cs, err := s.Core.Status(ctx); err == nil {
		f.SafeMode, f.ConfirmPending = cs.Safe != nil, cs.Confirm != nil
		if cs.InFlight != nil {
			f.Busy = fmt.Sprintf("commit %d is being applied", *cs.InFlight)
		}
	}
	f.Watchdog = s.P.ProvedWatchdog(s.BoardID())
	if st, err := readSelftest(s.P); err == nil {
		f.BootNextFails = st.BootNext == "ignored"
		f.WatchdogUnflagged = st.Unflagged
	}
	return f, nil
}

// LinuxWatchdog holds the trial's timers.
type LinuxWatchdog struct {
	P     Paths
	Board string
	files []*os.File
}

// Open implements Watchdog: the boot's own library chooses and loads the driver, the proved one or
// every one this hardware has, with the trial's length, and this opens each timer straight after,
// as loading can stop a running one (A-62, A-80).
func (w *LinuxWatchdog) Open(seconds int) (string, error) {
	script := `. /usr/libexec/flintwall/common; WATCHDOG_SECONDS=$1; wd_choose; echo "$WD_PROVED"`
	out, err := exec.Command("/bin/sh", "-c", script, "wd", strconv.Itoa(seconds)).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("loading a watchdog driver: %v: %s", err, strings.TrimSpace(string(out)))
	}
	ents, _ := os.ReadDir(w.P.SysWDT)
	var got []string
	for _, e := range ents {
		f, err := os.OpenFile("/dev/"+e.Name(), os.O_WRONLY, 0)
		if err != nil {
			continue
		}
		id, _ := os.ReadFile(filepath.Join(w.P.SysWDT, e.Name(), "identity"))
		t, _ := unix.IoctlGetInt(int(f.Fd()), unix.WDIOC_GETTIMEOUT)
		_ = unix.IoctlWatchdogKeepalive(int(f.Fd()))
		w.files = append(w.files, f)
		got = append(got, fmt.Sprintf("%s %s, %d s", e.Name(), strings.TrimSpace(string(id)), t))
	}
	if len(got) == 0 {
		return "", errors.New("no timer could be opened: a hang now needs a power cycle")
	}
	desc := strings.Join(got, "; ")
	if p := strings.TrimSpace(string(out)); p != "" {
		desc += ", the proved " + p
	}
	return desc, nil
}

// Feed implements Watchdog.
func (w *LinuxWatchdog) Feed() error {
	var errs []error
	for _, f := range w.files {
		errs = append(errs, unix.IoctlWatchdogKeepalive(int(f.Fd())))
	}
	return errors.Join(errs...)
}

// Handover implements Watchdog: each timer closed with the magic character, which stops it, then
// the boot's own feeder restarted, which now finds no trial and feeds as on any boot.
func (w *LinuxWatchdog) Handover() error {
	for _, f := range w.files {
		_, _ = f.Write([]byte("V"))
		_ = f.Close()
	}
	w.files = nil
	out, err := exec.Command("rc-service", "fw-watchdog", "restart").CombinedOutput()
	if err != nil {
		return fmt.Errorf("starting the normal feeder: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// LinuxProbe reads the box for the trial.
type LinuxProbe struct {
	P    Paths
	Run  bootenv.Runner
	Core Core
}

// Seal implements Probe.
func (p *LinuxProbe) Seal() (string, error) {
	conf, _ := os.ReadFile("/config/bootstrap/boot.conf")
	for _, l := range strings.Split(string(conf), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "MODULE_LOCK="); ok && v != "yes" {
			return "left open, module-lock=" + v, nil
		}
	}
	if err := os.WriteFile(filepath.Join(p.P.ProcSys, "kernel", "modules_disabled"), []byte("1"), 0); err != nil {
		return "", err
	}
	mods, _ := os.ReadFile("/proc/modules")
	return fmt.Sprintf("sealed, %d modules loaded", strings.Count(string(mods), "\n")), nil
}

// Readings implements Probe.
func (p *LinuxProbe) Readings(ctx context.Context, b trial.Before) trial.Readings {
	r := trial.Readings{Mounted: p.P.Mounted(), Interfaces: map[string]bool{}, Answers: map[string]bool{}, Items: map[string]string{}}
	r.Pool, r.PoolHealth = readPool(ctx, p.Run)
	if cs, err := p.Core.Status(ctx); err != nil {
		r.Core = trial.Core{Err: err.Error()}
	} else {
		r.Core = trial.Core{Answered: true, Running: cs.Running, Head: cs.Head, InFlight: cs.InFlight != nil}
		for _, a := range cs.Alarms {
			r.Core.Alarms = append(r.Core.Alarms, a.Kind)
		}
	}
	_, err := p.Run(ctx, "nft", "list", "table", "inet", "flintwall")
	r.FirewallTable = err == nil
	if out, err := p.Run(ctx, "nft", "list", "chains"); err == nil {
		r.BaseChains = trial.ParseBaseChains(out)
	}
	if ids, exposed, err := ReadListeners(ctx, p.Core); err != nil {
		r.ListenersErr = err.Error()
	} else {
		r.ListenersRead, r.Listeners, r.ListenerIDs = true, exposed, ids
	}
	r.Forwarding4, r.Forwarding6 = p.P.Forwarding()
	for mac := range p.P.PhysicalMACs() {
		r.Interfaces[mac] = true
	}
	r.Listening = p.P.Listening()
	r.Present = presentAddrs()
	answers := func(a string) bool {
		target := a
		if ap, err := netip.ParseAddrPort(a); err == nil && ap.Addr().IsUnspecified() {
			// Listening on every address: a connect to loopback of the same family proves it answers.
			lo := netip.MustParseAddr("127.0.0.1")
			if ap.Addr().Is6() {
				lo = netip.IPv6Loopback()
			}
			target = netip.AddrPortFrom(lo, ap.Port()).String()
		}
		c, err := net.DialTimeout("tcp", target, 2*time.Second)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}
	for _, a := range b.Management {
		if r.Listening[a] && answers(a) {
			r.Answers[a] = true
		}
	}
	// An address the box has lost since: the port's other sockets of the same family are tried,
	// as the decision accepts management listening on the address it has now.
	for _, a := range b.Management {
		ap, err := netip.ParseAddrPort(a)
		if err != nil || ap.Addr().IsUnspecified() || r.Present == nil || r.Present[ap.Addr().String()] {
			continue
		}
		for k := range r.Listening {
			if kp, err := netip.ParseAddrPort(k); err == nil && kp.Port() == ap.Port() && kp.Addr().Is6() == ap.Addr().Is6() && !r.Answers[k] && answers(k) {
				r.Answers[k] = true
			}
		}
	}
	for _, it := range append(b.Up, healthItems(b.HealthChecks)...) {
		st, err := p.Core.RowStatus(ctx, it.Path, it.Row)
		if err != nil {
			continue
		}
		r.Items[it.String()] = asString(st[it.Field])
	}
	return r
}

func healthItems(names []string) []trial.Item {
	var out []trial.Item
	for _, n := range names {
		out = append(out, trial.Item{Kind: "route-check", Path: "/routing/check", Row: n, Field: "state", Want: "up"})
	}
	return out
}

// MountBE implements System.
func (s *LinuxSystem) MountBE(ds string) (string, func() error, error) {
	dir := filepath.Join(s.P.Run, "verify")
	if err := os.MkdirAll(s.P.Run, 0o700); err != nil {
		return "", nil, err
	}
	if err := bootenv.MountAt(context.Background(), s.Run, dir, "-t", "zfs", "-o", "zfsutil,ro", ds); err != nil {
		return "", nil, err
	}
	return dir, func() error { _, err := s.run("umount", dir); return err }, nil
}

// LinuxTimers is the self-test's hold on the board's timers (TimerHW). The boot's own library names
// the drivers and loads them; the timer is opened, set to a short timeout, fed once, and left open
// with no magic close and nobody feeding it, so that if it can reset this board it does.
type LinuxTimers struct {
	P    Paths
	file *os.File
}

func libOut(script string, args ...string) (string, error) {
	out, err := exec.Command("/bin/sh", append([]string{"-c", ". /usr/libexec/flintwall/common; " + script, "wd"}, args...)...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// Drivers implements TimerHW.
func (t *LinuxTimers) Drivers() []string {
	out, err := libOut(`for m in $(wd_matched) $WATCHDOG_PROBED; do echo "$m"; done`)
	if err != nil {
		return nil
	}
	var ds []string
	for _, l := range strings.Fields(out) {
		if !slices.Contains(ds, l) {
			ds = append(ds, l)
		}
	}
	return ds
}

// Arm implements TimerHW.
func (t *LinuxTimers) Arm(driver string, seconds int) error {
	// The boot's feeder, which would keep any timer fed, is stopped; it is started again by Disarm
	// and by the next boot.
	_, _ = exec.Command("rc-service", "fw-watchdog", "stop").CombinedOutput()
	// Only the driver under test keeps a timer: every other watchdog driver is unloaded first. A board
	// with two timers (the reference box has the chipset's and the Super I/O's) had the first timer
	// in sysfs opened whichever driver was named, so the Super I/O's was never armed (A-1952).
	if out, err := libOut(`for m in $WATCHDOG_ALL; do [ "$m" = "$1" ] || ! grep -q "^$m " /proc/modules || rmmod "$m" 2>/dev/null; done
		wd_load_one "$1" && wd_bound`, driver); err != nil {
		return fmt.Errorf("loading %s found no timer: %v %s", driver, err, out)
	}
	name, err := timerOf(t.P.SysWDT, driver)
	if err != nil {
		return err
	}
	f, err := os.OpenFile("/dev/"+name, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("%s: opening its timer %s: %w", driver, name, err)
	}
	if err := unix.IoctlSetPointerInt(int(f.Fd()), unix.WDIOC_SETTIMEOUT, seconds); err != nil {
		f.Close()
		return fmt.Errorf("%s: setting its timer %s to %d s: %w", driver, name, seconds, err)
	}
	_ = unix.IoctlWatchdogKeepalive(int(f.Fd()))
	t.file = f
	return nil
}

// Disarm implements TimerHW.
func (t *LinuxTimers) Disarm(driver string) error {
	if t.file != nil {
		_, _ = t.file.Write([]byte("V"))
		_ = t.file.Close()
		t.file = nil
	}
	_, _ = exec.Command("rmmod", driver).CombinedOutput()
	if out, err := exec.Command("rc-service", "fw-watchdog", "start").CombinedOutput(); err != nil {
		return fmt.Errorf("starting the normal feeder: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// presentAddrs is every address on the box's interfaces now. Nil when the list can't be read.
func presentAddrs() map[string]bool {
	// own-addrs: nil on a failed read, which the check reads as every address still here, so it widens nothing
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, a := range as {
		if ipn, ok := a.(*net.IPNet); ok {
			if ad, ok := netip.AddrFromSlice(ipn.IP); ok {
				out[ad.Unmap().String()] = true
			}
		}
	}
	return out
}
