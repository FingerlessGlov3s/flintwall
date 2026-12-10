package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/espmount"
)

const (
	poolName    = "zroot"
	zbmPath     = `\EFI\ZBM\ZFSBOOTMENU.EFI`
	fallback    = `EFI/BOOT/BOOTX64.EFI`
	altRoot     = "/mnt/target"
	beMount     = "/mnt/be"
	espMount    = "/mnt/esp"
	payloadDir  = "/usr/share/flintwall/payload"
	shadowTmpl  = "/usr/share/flintwall/shadow.template"
	platformCfg = "/etc/flintwall/platform.conf"
	logPath     = "/run/flintwall/install.log"
)

// Installer holds what an install needs from outside the answer file, so that tests can point
// it at something else.
type Installer struct {
	Log      *Log
	Platform Platform
	RootTar  string
	ZBMEFI   string
	Version  string
	Answer   Answer
}

// Preflight changes nothing. Everything that can be known before a disk is touched is checked
// here, so that a mistake leaves the machine as it was.
func (in *Installer) Preflight() error {
	if _, err := os.Stat("/sys/firmware/efi"); err != nil {
		return errors.New("this machine didn't boot through UEFI, which Flintwall needs")
	}
	for _, f := range []string{in.RootTar, in.ZBMEFI} {
		if _, err := os.Stat(f); err != nil {
			return fmt.Errorf("the installer is damaged: %w", err)
		}
	}
	if in.Answer.Action != "beside" {
		// From here on Disks are kernel names, which stay right for this boot.
		disks := settledDisks("/sys/block", 3*time.Second, 20*time.Second)
		resolved, err := ResolveDisks(in.Answer.Disks, disks, in.Platform.MinDiskGiB<<30, in.Answer.ChosenAtConsole)
		if err != nil {
			return err
		}
		in.Answer.Disks = resolved
		for _, dev := range resolved {
			for _, d := range disks {
				if d.Dev != dev {
					continue
				}
				in.Log.Say("install target: %s", d.Describe())
				if d.Bytes < in.Platform.WarnDiskGiB<<30 {
					in.Log.Say("warning: %s is %d GiB, below the recommended %d", dev, d.Bytes>>30, in.Platform.WarnDiskGiB)
				}
			}
			if err := waitForDevice(dev); err != nil {
				return fmt.Errorf("disk %s: %w", dev, err)
			}
		}
	}
	if in.Answer.Action == "beside" {
		if err := in.checkBeside(); err != nil {
			return err
		}
	}
	// The tools an install needs, tried now rather than found missing halfway through.
	if _, err := in.Log.Output("zpool", "list", "-H"); err != nil {
		return fmt.Errorf("ZFS isn't working here: %w", err)
	}
	for _, tool := range []string{"sgdisk", "mkfs.vfat", "efibootmgr", "tar", "ssh-keygen", "zfs"} {
		if _, err := exec.LookPath(tool); err != nil {
			return fmt.Errorf("the installer is damaged: %w", err)
		}
	}
	if _, err := in.Log.Output("efibootmgr"); err != nil {
		return fmt.Errorf("the firmware's boot entries can't be read: %w", err)
	}
	return in.checkPayload()
}

// checkBeside resolves the two partitions to kernel names, as ResolveDisks does for an install, and
// refuses one holding anything but what an install beside may replace.
func (in *Installer) checkBeside() error {
	a := &in.Answer
	disks := settledDisks("/sys/block", 3*time.Second, 20*time.Second)
	exists := func(part string) bool {
		_, err := os.Stat("/sys/class/block/" + filepath.Base(part))
		return err == nil
	}
	for _, p := range []*string{&a.BesidePool, &a.BesideESP} {
		dev, err := ResolvePartition(*p, disks, in.Platform.MinDiskGiB<<30, exists)
		if err != nil {
			return err
		}
		if dev != *p {
			in.Log.Say("beside: %s is %s", *p, dev)
		}
		*p = dev
	}
	if a.BesidePool == a.BesideESP {
		return fmt.Errorf("beside-pool and beside-esp are both %s", a.BesidePool)
	}
	for _, p := range []string{a.BesidePool, a.BesideESP} {
		if err := waitForDevice(p); err != nil {
			return err
		}
	}
	vols, err := in.Log.Output("blkid", a.BesidePool, a.BesideESP)
	if err != nil {
		return fmt.Errorf("reading %s and %s: %w", a.BesidePool, a.BesideESP, err)
	}
	found := map[string]string{}
	for _, v := range parseBlkid(vols) {
		found[v.Dev] = v.Type
	}
	// BusyBox's blkid doesn't report ZFS, so a pool here shows as nothing, which may be replaced anyway.
	// Nothing is not empty: the probe knows a short list of formats and none of the volume managers
	// or encrypted volumes, so a partition it says nothing about is replaced only when its start and
	// end are zeroes.
	switch found[a.BesidePool] {
	case "swap", "zfs_member":
	case "":
		empty, err := partitionIsEmpty(a.BesidePool)
		if err != nil {
			return fmt.Errorf("%s can't be read to see whether it is empty: %w", a.BesidePool, err)
		}
		if !empty {
			return besideNotEmpty(a.BesidePool)
		}
	default:
		return fmt.Errorf("%s holds %s, and only empty space or swap can be replaced", a.BesidePool, found[a.BesidePool])
	}
	if found[a.BesideESP] != "vfat" {
		return fmt.Errorf("%s isn't a FAT filesystem", a.BesideESP)
	}
	return nil
}

// besideNotEmpty is the refusal of a beside-pool partition that holds something the probe can't name (A-2373):
// it says how the partition can be cleared.
func besideNotEmpty(part string) error {
	return fmt.Errorf("%s holds something this installer can't name (it isn't empty, swap or a ZFS pool), so it isn't replaced. "+
		"A partition that is no longer needed can be cleared with the wipe action on a disk partition (/system/disk wipe, from a running Flintwall system, or fw-platform partition-wipe), "+
		"or by zeroing its first and last megabyte; then install again", part)
}

// checkPayload checks the hashes the build recorded, so a corrupted installer stops here and
// not halfway through writing a disk.
func (in *Installer) checkPayload() error {
	want, err := os.ReadFile(filepath.Join(filepath.Dir(in.RootTar), "SHA256SUMS"))
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSpace(string(want)), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return errors.New("the installer's hash list is empty")
	}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) != 2 {
			return fmt.Errorf("bad line in the installer's hash list: %q", line)
		}
		got, err := fileSHA256(filepath.Join(filepath.Dir(in.RootTar), f[1]))
		if err != nil {
			return err
		}
		if got != f[0] {
			return fmt.Errorf("%s doesn't match its hash: the installer is damaged", f[1])
		}
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Install does the wipe. By now the answer is validated and Preflight has passed.
func (in *Installer) Install() (err error) {
	l, a := in.Log, &in.Answer
	be := "fw-" + in.Version
	beDS := poolName + "/ROOT/" + be
	start := time.Now()
	defer func() {
		if err != nil {
			l.Say("cleaning up after a failure")
			_ = l.Run("zfs", "unmount", "-a")
			_ = l.Run("umount", beMount)
			_ = l.Run("zpool", "export", poolName)
		}
	}()

	ram, err := memTotalBytes()
	if err != nil {
		return err
	}
	consoles := ConsoleArgs(a.Serial, a.Display, a.Primary)
	osLine := OSCmdline(consoles, in.Platform.ArcMaxBytes(ram))
	zbmLine := ZBMCmdline(MenuConsoleArgs(a.Serial, a.Display, a.Primary), a.BootMenuTimeout, in.Platform.Heartbeats)

	// An imported pool would keep its disks busy, and nothing here imports one.
	if out, _ := l.Output("zpool", "list", "-H", "-o", "name"); strings.TrimSpace(out) != "" {
		return fmt.Errorf("a pool is already imported: %s", strings.TrimSpace(out))
	}

	var poolParts, espParts []string
	if a.Action == "beside" {
		poolParts, espParts = []string{a.BesidePool}, []string{a.BesideESP}
		_ = l.Run("zpool", "labelclear", "-f", a.BesidePool)
	} else {
		l.Step("partitioning %s", strings.Join(a.Disks, " and "))
		for _, d := range a.Disks {
			// A pool label left near the end of a disk is found by a later import, however the
			// partition table has changed. Clear the partition too, if the old layout had one.
			_ = l.Run("zpool", "labelclear", "-f", PartDevice(d, 2))
			for _, c := range PartitionCommands(d, in.Platform.ESPMiB) {
				if err := l.Run(c[0], c[1:]...); err != nil {
					return err
				}
			}
			for _, p := range []string{PartDevice(d, 1), PartDevice(d, 2)} {
				if err := waitForDevice(p); err != nil {
					return err
				}
			}
			_ = l.Run("zpool", "labelclear", "-f", PartDevice(d, 2))
			poolParts = append(poolParts, PartDevice(d, 2))
			espParts = append(espParts, PartDevice(d, 1))
			if err := makeESP(l, PartDevice(d, 1)); err != nil {
				return err
			}
		}
	}

	l.Step("creating the pool")
	args := []string{
		"create", "-f", "-R", altRoot, "-m", "none", "-o", "cachefile=none",
		"-o", "ashift=12", "-o", "autotrim=on", "-o", "compatibility=openzfs-2.3-linux",
		"-O", "compression=lz4", "-O", "atime=off", "-O", "xattr=sa", "-O", "acltype=posixacl", "-O", "dnodesize=auto",
		poolName,
	}
	if len(poolParts) == 2 {
		args = append(args, "mirror")
	}
	args = append(args, poolParts...)
	if err := l.Run("zpool", args...); err != nil {
		return err
	}

	// Every stage imports this pool by its GUID, so another zroot on another disk can't get in the way.
	guid, err := l.Output("zpool", "get", "-H", "-o", "value", "guid", poolName)
	if err != nil {
		return err
	}
	osLine = SetArg(osLine, "flintwall.pool", strings.TrimSpace(guid))
	zbmLine = SetArg(zbmLine, "flintwall.pool", strings.TrimSpace(guid))

	l.Step("creating datasets")
	poolSize, err := l.Output("zpool", "list", "-Hp", "-o", "size", poolName)
	if err != nil {
		return err
	}
	var poolBytes int64
	if _, err := fmt.Sscan(strings.TrimSpace(poolSize), &poolBytes); err != nil {
		return fmt.Errorf("pool size %q: %w", poolSize, err)
	}
	datasets := runtimeDatasets(be, poolBytes, in.Platform)
	for _, d := range datasets {
		if err := l.Run("zfs", append([]string{"create"}, d...)...); err != nil {
			return err
		}
	}
	for _, kv := range []string{
		"org.zfsbootmenu:commandline=" + osLine,
		// ZFSBootMenu guesses this from os-release, and guesses a form Alpine's init can't read.
		"org.zfsbootmenu:rootprefix=root=ZFS=",
	} {
		if err := l.Run("zfs", "set", kv, poolName+"/ROOT"); err != nil {
			return err
		}
	}

	l.Step("installing the boot environment %s", be)
	if err := l.Run("zfs", "create", "-o", "canmount=noauto", "-o", "mountpoint=/", beDS); err != nil {
		return err
	}
	if err := os.MkdirAll(beMount, 0o755); err != nil {
		return err
	}
	if err := l.Run("mount", "-t", "zfs", "-o", "zfsutil", beDS, beMount); err != nil {
		return err
	}
	if err := l.Run("tar", "-xpf", in.RootTar, "-C", beMount); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(beMount, "sbin/init")); err != nil {
		return fmt.Errorf("the boot environment has no init: %w", err)
	}
	// The image's config schema, so a later keep-auth to this version knows what it reads.
	if sv := manifestSchema(filepath.Join(beMount, "usr/share/flintwall/manifest")); sv != "" {
		if err := l.Run("zfs", "set", "org.flintwall:schema="+sv, beDS); err != nil {
			return err
		}
	}
	if err := l.Run("umount", beMount); err != nil {
		return err
	}
	if err := l.Run("zfs", "set", "readonly=on", beDS); err != nil {
		return err
	}
	if err := l.Run("zpool", "set", "bootfs="+beDS, poolName); err != nil {
		return err
	}

	l.Step("writing this box's own settings")
	if err := l.Run("zfs", "mount", poolName+"/data/config-"+be); err != nil {
		return err
	}
	if err := in.writeSettings(); err != nil {
		return err
	}

	l.Step("writing EFI partitions")
	trialLine := ""
	if a.Action == "beside" {
		// A hang can't strand a box with no console: the first boot here is on the watchdog's timer.
		trialLine = zbmLine + " watchdog.stop_on_reboot=0 zbm.prefer=" + beDS + "!"
		if err := l.Run("zfs", "set", "org.flintwall:trial=pending", beDS); err != nil {
			return err
		}
	}
	for _, esp := range espParts {
		if err := in.writeESP(esp, zbmLine, trialLine); err != nil {
			return err
		}
	}

	l.Step("setting boot entries")
	if a.Action == "beside" {
		if err := in.setBesideEntries(); err != nil {
			return err
		}
	} else if err := in.setBootEntries(); err != nil {
		return err
	}

	fingerprint, err := l.Output("ssh-keygen", "-l", "-f", filepath.Join(altRoot, "var/lib/flintwall/ssh/ssh_host_ed25519_key.pub"))
	if err != nil {
		return err
	}

	// The record of this install lives on the log dataset. It holds no password hash or key,
	// because those are never logged.
	l.Step("checking what was written")
	if err := in.verify(beDS, zbmLine, osLine, espParts); err != nil {
		return fmt.Errorf("verifying the install: %w", err)
	}
	l.Say("installed in %d s", int(time.Since(start).Seconds()))
	if data, err := os.ReadFile(logPath); err == nil {
		_ = os.WriteFile(filepath.Join(altRoot, "var/log/flintwall-install.log"), data, 0o600)
	}
	if err := l.Run("sync"); err != nil {
		return err
	}
	if err := l.Run("zfs", "unmount", "-a"); err != nil {
		return err
	}
	if err := l.Run("zpool", "export", poolName); err != nil {
		return err
	}
	in.summary(strings.TrimSpace(fingerprint))
	return nil
}

func (in *Installer) writeSettings() error {
	a := &in.Answer
	config := filepath.Join(altRoot, "config")
	state := filepath.Join(altRoot, "var/lib/flintwall")
	for _, dir := range []string{filepath.Join(config, "bootstrap"), filepath.Join(config, "auth"), filepath.Join(state, "ssh")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(config, "bootstrap/net.conf"), []byte(a.NetConf()), 0o644); err != nil {
		return err
	}
	bootConf := "PRELOAD_MODULES=in-use\nMODULE_LOCK=yes\n"
	if err := os.WriteFile(filepath.Join(config, "bootstrap/boot.conf"), []byte(bootConf), 0o644); err != nil {
		return err
	}
	keys := strings.Join(a.SSHKeys, "\n")
	if keys != "" {
		keys += "\n"
	}
	if err := os.WriteFile(filepath.Join(config, "auth/authorized_keys"), []byte(keys), 0o600); err != nil {
		return err
	}
	tmpl, err := os.ReadFile(shadowTmpl)
	if err != nil {
		return err
	}
	// Root has no password (A-125): the installer's is the first user's, below (A-460).
	shadow, err := ShadowWithRoot(string(tmpl), "")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(config, "auth/admin-password"), []byte(a.PasswordHash+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(config, "auth/shadow"), []byte(shadow), 0o640); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(state, "hostname"), []byte(a.Hostname+"\n"), 0o644); err != nil {
		return err
	}
	return in.Log.Run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", filepath.Join(state, "ssh/ssh_host_ed25519_key"))
}

// ShadowWithRoot sets root's password field. An empty hash leaves root with no password that
// can ever match. A shadow with no root line means the build is broken, so it stops the install.
func ShadowWithRoot(tmpl, hash string) (string, error) {
	field := "*"
	if hash != "" {
		field = hash
	}
	lines := strings.Split(tmpl, "\n")
	found := false
	for i, line := range lines {
		f := strings.SplitN(line, ":", 3)
		if len(f) == 3 && f[0] == "root" {
			lines[i] = "root:" + field + ":" + f[2]
			found = true
		}
	}
	if !found {
		return "", errors.New("the image's shadow has no root line")
	}
	return strings.Join(lines, "\n"), nil
}

// writeESP writes the boot menu to an ESP. Beside another system, the fallback path is that system's
// and stays as it is, and trialLine makes a trial's own copy.
func (in *Installer) writeESP(dev, zbmLine, trialLine string) error {
	l := in.Log
	if err := os.MkdirAll(espMount, 0o755); err != nil {
		return err
	}
	if err := l.Run("mount", "-t", "vfat", "-o", espmount.Options(""), dev, espMount); err != nil {
		return err
	}
	defer l.Run("umount", espMount) //nolint:errcheck // a failure shows in verify
	for _, dir := range []string{"EFI/ZBM", "EFI/BOOT"} {
		if err := os.MkdirAll(filepath.Join(espMount, dir), 0o755); err != nil {
			return err
		}
	}
	outs := []string{"EFI/ZBM/ZFSBOOTMENU.EFI", fallback}
	if trialLine != "" {
		outs = outs[:1]
		if err := SetEFICmdline(in.ZBMEFI, filepath.Join(espMount, "EFI/ZBM/TRIAL.EFI"), trialLine); err != nil {
			return err
		}
	}
	for _, out := range outs {
		if err := SetEFICmdline(in.ZBMEFI, filepath.Join(espMount, out), zbmLine); err != nil {
			return err
		}
	}
	return l.Run("sync")
}

// setBootEntries makes one entry per disk, with disk 1 first, and takes network boot out of
// BootOrder. It leaves other systems' entries in NVRAM, because a firmware menu is an
// operator's business.
func (in *Installer) setBootEntries() error {
	l := in.Log
	out, err := l.Output("efibootmgr", "-v")
	if err != nil {
		return err
	}
	entries, _ := ParseBootEntries(out)
	for _, e := range entries {
		if strings.HasPrefix(e.Label, "Flintwall") {
			if err := l.Run("efibootmgr", "-q", "-B", "-b", e.Num); err != nil {
				return err
			}
		}
	}
	var ours []string
	for i, d := range in.Answer.Disks {
		label := "Flintwall"
		if len(in.Answer.Disks) > 1 {
			label = fmt.Sprintf("Flintwall disk %d", i+1)
		}
		if err := l.Run("efibootmgr", "-q", "-c", "-d", d, "-p", "1", "-L", label, "-l", zbmPath); err != nil {
			return err
		}
		ours = append(ours, label)
	}
	return setBootOrder(l, ours)
}

// setBesideEntries makes entries outside BootOrder, which only BootNext can reach, so a failure of
// any kind goes back to the system that's there.
func (in *Installer) setBesideEntries() error {
	l, a := in.Log, &in.Answer
	disk := strings.TrimRight(a.BesideESP, "0123456789")
	if pNamed(disk) {
		disk = strings.TrimSuffix(disk, "p")
	}
	part := strings.TrimPrefix(a.BesideESP, strings.TrimRight(a.BesideESP, "0123456789"))
	for _, e := range []struct{ label, path string }{
		{"Flintwall beside", zbmPath},
		{"Flintwall beside trial", `\EFI\ZBM\TRIAL.EFI`},
	} {
		if err := l.Run("efibootmgr", "-q", "-C", "-d", disk, "-p", part, "-L", e.label, "-l", e.path); err != nil {
			return err
		}
	}
	// The boot's on_trial reads BootCurrent against this, as for an update's trial (M10, A-608): the
	// first boot through the trial entry is a trial, and one through the other isn't.
	out, err := l.Output("efibootmgr", "-v")
	if err != nil {
		return err
	}
	entries, _ := ParseBootEntries(out)
	for _, e := range entries {
		if e.Label == "Flintwall beside trial" {
			dir := filepath.Join(altRoot, "var/lib/flintwall/update")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(dir, "trial-entry"), []byte(e.Num+"\n"), 0o644)
		}
	}
	return errors.New("made the beside trial's boot entry, and efibootmgr doesn't list it")
}

// setBootOrder puts entries with the labels given first, then any other Flintwall entry, then the
// rest that isn't network boot.
func setBootOrder(l *Log, labels []string) error {
	out, err := l.Output("efibootmgr", "-v")
	if err != nil {
		return err
	}
	entries, order := ParseBootEntries(out)
	var ours []string
	for _, label := range labels {
		for _, e := range entries {
			if e.Label == label {
				ours = append(ours, e.Num)
			}
		}
	}
	var others []string
	for _, e := range entries {
		if strings.HasPrefix(e.Label, "Flintwall") && !contains(ours, e.Num) {
			others = append(others, e.Num)
		}
	}
	sort.Strings(others)
	plan := PlanBootOrder(append(ours, others...), entries, order)
	if len(plan) == 0 {
		return errors.New("no boot entries were made")
	}
	return l.Run("efibootmgr", "-q", "-o", strings.Join(plan, ","))
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// verify reads back what the rest of the install wrote. A later boot would find these anyway,
// but with no way to report them.
func (in *Installer) verify(beDS, zbmLine, osLine string, espParts []string) error {
	l := in.Log
	checks := []struct {
		name string
		args []string
		want string
	}{
		{"bootfs", []string{"zpool", "get", "-H", "-o", "value", "bootfs", poolName}, beDS},
		{"compatibility", []string{"zpool", "get", "-H", "-o", "value", "compatibility", poolName}, "openzfs-2.3-linux"},
		{"readonly", []string{"zfs", "get", "-H", "-o", "value", "readonly", beDS}, "on"},
		{"commandline", []string{"zfs", "get", "-H", "-o", "value", "org.zfsbootmenu:commandline", beDS}, osLine},
		{"rootprefix", []string{"zfs", "get", "-H", "-o", "value", "org.zfsbootmenu:rootprefix", beDS}, "root=ZFS="},
	}
	for _, c := range checks {
		got, err := l.Output(c.args[0], c.args[1:]...)
		if err != nil {
			return err
		}
		if strings.TrimSpace(got) != c.want {
			return fmt.Errorf("%s is %q, expected %q", c.name, strings.TrimSpace(got), c.want)
		}
	}
	files := []string{"EFI/ZBM/ZFSBOOTMENU.EFI", fallback}
	if in.Answer.Action == "beside" {
		files = files[:1]
	}
	for _, esp := range espParts {
		if err := l.Run("mount", "-t", "vfat", "-o", espmount.Options("ro"), esp, espMount); err != nil {
			return err
		}
		for _, f := range files {
			got, err := EFICmdline(filepath.Join(espMount, f))
			if err != nil {
				_ = l.Run("umount", espMount)
				return fmt.Errorf("%s on %s: %w", f, esp, err)
			}
			if got != zbmLine {
				_ = l.Run("umount", espMount)
				return fmt.Errorf("%s on %s has the command line %q, expected %q", f, esp, got, zbmLine)
			}
		}
		if err := l.Run("umount", espMount); err != nil {
			return err
		}
	}
	if in.Answer.Action == "beside" {
		return nil
	}
	out, err := l.Output("efibootmgr", "-v")
	if err != nil {
		return err
	}
	entries, order := ParseBootEntries(out)
	if len(order) == 0 {
		return errors.New("BootOrder is empty")
	}
	first := ""
	for _, e := range entries {
		if e.Num == order[0] {
			first = e.Label
		}
		if contains(order, e.Num) && IsNetworkBoot(e) {
			return fmt.Errorf("network boot entry %s %q is still in BootOrder", e.Num, e.Label)
		}
	}
	if !strings.HasPrefix(first, "Flintwall") {
		return fmt.Errorf("the first boot entry is %q", first)
	}
	return nil
}

func (in *Installer) summary(fingerprint string) {
	l, a := in.Log, &in.Answer
	l.Say("---------------------------------------------------------")
	where := strings.Join(a.Disks, " and ")
	if a.Action == "beside" {
		where = a.BesidePool + ", beside what's there"
	}
	l.Say("Flintwall %s is installed on %s", in.Version, where)
	if a.MgmtPort != "" {
		l.Say("Management port %s: IPv4 %s, IPv6 %s", a.MgmtPort, a.MgmtIPv4, a.MgmtIPv6)
	}
	l.Say("SSH host key: %s", fingerprint)
	// From M6 root has no login, and the first user, admin, has the install's password and keys (A-460).
	l.Say("Log in as %s with your password, on a console or over SSH, to the CLI", FirstUserName)
	if len(a.SSHKeys) != 0 {
		l.Say("Or over SSH as %s, with your key", FirstUserName)
	}
	l.Say("---------------------------------------------------------")
}

// runtimeDatasets are the arguments of each `zfs create` for the pool's datasets, in the order they
// are made. Every one that is mounted holds nothing that can be run, set up as a program, or be a
// device (A-453; the metrics and IP database datasets too).
func runtimeDatasets(be string, poolBytes int64, p Platform) [][]string {
	noRun := []string{"-o", "exec=off", "-o", "setuid=off", "-o", "devices=off"}
	with := func(first []string, ds string) []string { return append(append(append([]string{}, first...), noRun...), ds) }
	return [][]string{
		{"-o", "mountpoint=none", poolName + "/ROOT"},
		{"-o", "mountpoint=none", poolName + "/data"},
		with([]string{"-o", "canmount=noauto", "-o", "mountpoint=/config"}, poolName+"/data/config-"+be),
		with([]string{"-o", "mountpoint=/var/log", "-o", "compression=zstd", "-o", fmt.Sprintf("quota=%d", poolBytes/20), "-o", "sync=standard"}, poolName+"/data/log"),
		with([]string{"-o", "mountpoint=/var/lib/flintwall"}, poolName+"/data/state"),
		// The traffic history writes 24-byte buckets in place: small records, so a flush rewrites little (A-4351).
		with([]string{"-o", "mountpoint=/var/lib/flintwall/metrics", "-o", fmt.Sprintf("quota=%dM", p.MetricsMiB), "-o", "recordsize=16K"}, poolName+"/data/metrics"),
		// Downloaded content: a database that is read, never run.
		with([]string{"-o", "mountpoint=/var/lib/flintwall/ip-database", "-o", "com.sun:auto-snapshot=false"}, poolName+"/data/ip-database"),
		// Where an update's file is staged: never RAM, and nothing in it runs (M10's audit, "Where the file goes").
		with([]string{"-o", "mountpoint=/var/lib/flintwall/staging", "-o", "quota=1G", "-o", "com.sun:auto-snapshot=false"}, poolName+"/data/update"),
		// Where saved packet captures go: traffic contents, so a quota, no snapshots, and nothing in it runs.
		// It is never in a backup, an export or a sync (A-1571). fw-mounts gives it to the capture user.
		with([]string{"-o", "mountpoint=/var/lib/flintwall/capture", "-o", "quota=1G", "-o", "com.sun:auto-snapshot=false"}, poolName+"/data/capture"),
		{"-o", "mountpoint=none", "-o", "canmount=off", "-o", fmt.Sprintf("refreservation=%dM", p.ReservedMiB), poolName + "/reserved"},
	}
}

// manifestSchema is the schema= line of an image's manifest, or empty when it has none or is not a number.
func manifestSchema(file string) string {
	text, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(text), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && k == "schema" {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
				return strconv.Itoa(n)
			}
		}
	}
	return ""
}
