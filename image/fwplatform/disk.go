package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/espmount"
)

// pNamed says a disk's partitions are named with a p before the number (nvme0n1p2, mmcblk0p2).
func pNamed(dev string) bool {
	return strings.Contains(dev, "nvme") || strings.Contains(dev, "mmcblk")
}

// PartDevice names a partition of a whole disk. nvme0n1 has a p before the number, sda doesn't.
func PartDevice(disk string, n int) string {
	if c := disk[len(disk)-1]; c >= '0' && c <= '9' {
		return fmt.Sprintf("%sp%d", disk, n)
	}
	return fmt.Sprintf("%s%d", disk, n)
}

func diskSizeBytes(disk string) (int64, error) {
	data, err := os.ReadFile("/sys/block/" + filepath.Base(disk) + "/size")
	if err != nil {
		return 0, fmt.Errorf("%s isn't a disk on this machine: %w", disk, err)
	}
	sectors, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	return sectors * 512, err
}

func diskRemovable(disk string) bool {
	data, err := os.ReadFile("/sys/block/" + filepath.Base(disk) + "/removable")
	return err == nil && strings.TrimSpace(string(data)) == "1"
}

// DiskInfo is one whole disk as the kernel reports it.
type DiskInfo struct {
	Dev       string // /dev/sda
	Serial    string // empty if it reports none we can use
	Model     string
	Bytes     int64
	Removable bool
	ReadOnly  bool
}

// readDiskSerial reads what the kernel holds, and asks no tool. NVMe and virtio have a plain file,
// and SCSI and ATA have VPD page 0x80, which is four bytes of header and then the serial.
func readDiskSerial(block string) string {
	for _, f := range []string{"serial", "device/serial"} {
		if data, err := os.ReadFile(filepath.Join(block, f)); err == nil {
			return cleanSerial(data)
		}
	}
	data, err := os.ReadFile(filepath.Join(block, "device/vpd_pg80"))
	if err != nil || len(data) < 4 || data[1] != 0x80 {
		return ""
	}
	n := int(data[2])<<8 | int(data[3])
	if n > len(data)-4 {
		n = len(data) - 4
	}
	return cleanSerial(data[4 : 4+n])
}

// cleanSerial trims the padding drives add. A serial with anything but printable characters in it
// isn't one a person could write down, or that could be told from noise, so it counts as none. An
// inner space is the same: disks= is split on spaces.
func cleanSerial(data []byte) string {
	s := strings.Trim(string(data), " \t\r\n\x00")
	for _, c := range s {
		if c <= ' ' || c > '~' {
			return ""
		}
	}
	return s
}

// readDisks lists every whole disk under sysBlock, which is /sys/block outside a test.
func readDisks(sysBlock string) []DiskInfo {
	paths, _ := filepath.Glob(filepath.Join(sysBlock, "*"))
	sort.Strings(paths)
	var out []DiskInfo
	for _, p := range paths {
		dev := "/dev/" + filepath.Base(p)
		if !diskRe.MatchString(dev) {
			continue
		}
		d := DiskInfo{Dev: dev, Serial: readDiskSerial(p)}
		if data, err := os.ReadFile(filepath.Join(p, "size")); err == nil {
			sectors, _ := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
			d.Bytes = sectors * 512
		}
		if data, err := os.ReadFile(filepath.Join(p, "removable")); err == nil {
			d.Removable = strings.TrimSpace(string(data)) == "1"
		}
		if data, err := os.ReadFile(filepath.Join(p, "ro")); err == nil {
			d.ReadOnly = strings.TrimSpace(string(data)) == "1"
		}
		for _, f := range []string{"device/model", "device/vendor"} {
			if data, err := os.ReadFile(filepath.Join(p, f)); err == nil {
				if s := strings.TrimSpace(string(data)); s != "" {
					d.Model = s
					break
				}
			}
		}
		out = append(out, d)
	}
	return out
}

// settledDisks waits for the list to stop changing, up to a limit. The rule for a kernel name counts
// disks, and a disk still being probed would be missed.
func settledDisks(sysBlock string, quiet, limit time.Duration) []DiskInfo {
	start := time.Now()
	last := readDisks(sysBlock)
	changed := start
	for time.Since(changed) < quiet && time.Since(start) < limit {
		time.Sleep(250 * time.Millisecond)
		if now := readDisks(sysBlock); !slices.Equal(now, last) {
			last, changed = now, time.Now()
		}
	}
	return last
}

// Eligible says whether an install could go on this disk, and if not, why.
func (d DiskInfo) Eligible(minBytes int64) (bool, string) {
	switch {
	case d.Removable:
		return false, "removable, which is usually the installer itself"
	case d.ReadOnly:
		return false, "read-only"
	case d.Bytes < minBytes:
		return false, fmt.Sprintf("under the %d GiB Flintwall needs", minBytes>>30)
	}
	return true, ""
}

// Describe is one disk's line, wherever a person is shown disks: its serial, model and size.
func (d DiskInfo) Describe() string {
	serial, model := d.Serial, d.Model
	if serial == "" {
		serial = "(no serial)"
	}
	if model == "" {
		model = "(no model)"
	}
	return fmt.Sprintf("%-14s serial %-24s model %-20s %d GiB", d.Dev, serial, model, d.Bytes>>30)
}

// describeDisks is the list a refusal ends with, so the answer file can be put right from it alone.
func describeDisks(disks []DiskInfo, minBytes int64) string {
	if len(disks) == 0 {
		return "the kernel lists no disks"
	}
	lines := []string{"disks here:"}
	for _, d := range disks {
		line := "  " + d.Describe()
		if ok, why := d.Eligible(minBytes); !ok {
			line += " [" + why + "]"
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// ResolveDisks turns what an answer asks for into kernel names, or refuses. Nothing is chosen by
// guessing:
//
//   - serial:<s> must match exactly one disk. None is a mistake, and two means the serial doesn't tell
//     them apart, so neither is taken.
//   - A kernel name is only good when there's nothing else it could have meant: exactly one eligible
//     disk on the machine. Kernel names can change with probe order, between the answer file being
//     written and the machine booting.
//   - Someone at the wizard chose from this boot's list, so their kernel name can stand.
func ResolveDisks(wanted []string, disks []DiskInfo, minBytes int64, chosenAtConsole bool) ([]string, error) {
	var eligible []DiskInfo
	for _, d := range disks {
		if ok, _ := d.Eligible(minBytes); ok {
			eligible = append(eligible, d)
		}
	}
	refuse := func(format string, args ...any) ([]string, error) {
		return nil, fmt.Errorf("%s\n%s", fmt.Sprintf(format, args...), describeDisks(disks, minBytes))
	}
	var out []string
	for _, w := range wanted {
		var match []DiskInfo
		if s, ok := strings.CutPrefix(w, "serial:"); ok {
			for _, d := range disks {
				if d.Serial == s {
					match = append(match, d)
				}
			}
			switch len(match) {
			case 0:
				return refuse("no disk has the serial %q", s)
			case 1:
			default:
				return refuse("%d disks report the serial %q, so it can't tell them apart, and neither was chosen. Take one out, or use the wizard", len(match), s)
			}
		} else {
			for _, d := range disks {
				if d.Dev == w {
					match = append(match, d)
				}
			}
			if len(match) == 0 {
				return refuse("%s isn't on this machine", w)
			}
			if !chosenAtConsole && (len(eligible) != 1 || eligible[0].Dev != w) {
				if len(eligible) == 1 {
					return refuse("%s isn't the one disk an install could use here, which is %s", w, eligible[0].Dev)
				}
				return refuse("%s is a kernel name, and those can change with probe order. With %d disks an install could use, name each as serial:<serial>", w, len(eligible))
			}
		}
		d := match[0]
		if ok, why := d.Eligible(minBytes); !ok {
			return refuse("%s can't be installed on: %s", d.Dev, why)
		}
		if slices.Contains(out, d.Dev) {
			return refuse("%s is named twice, and a mirror needs two different disks", d.Dev)
		}
		out = append(out, d.Dev)
	}
	return out, nil
}

// diskOfPart splits a partition's kernel name into its disk's and the partition's number:
// /dev/sda2 is /dev/sda and 2, /dev/nvme0n1p2 is /dev/nvme0n1 and 2.
func diskOfPart(part string) (string, int, bool) {
	if !partRe.MatchString(part) {
		return "", 0, false
	}
	disk := strings.TrimRight(part, "0123456789")
	n, err := strconv.Atoi(part[len(disk):])
	if err != nil {
		return "", 0, false
	}
	if strings.HasPrefix(disk, "/dev/nvme") || strings.HasPrefix(disk, "/dev/mmcblk") {
		disk = strings.TrimSuffix(disk, "p")
	}
	return disk, n, true
}

// fixed are the disks a partition beside another system, or a disk to attach, could be on: not
// removable, and not read-only.
func fixedDisks(disks []DiskInfo) []DiskInfo {
	var out []DiskInfo
	for _, d := range disks {
		if !d.Removable && !d.ReadOnly {
			out = append(out, d)
		}
	}
	return out
}

// bySerial is the one disk reporting serial s, or a refusal saying why there isn't one.
func bySerial(s string, disks []DiskInfo) (DiskInfo, error) {
	var match []DiskInfo
	for _, d := range disks {
		if d.Serial == s {
			match = append(match, d)
		}
	}
	switch len(match) {
	case 0:
		return DiskInfo{}, fmt.Errorf("no disk has the serial %q", s)
	case 1:
		return match[0], nil
	}
	return DiskInfo{}, fmt.Errorf("%d disks report the serial %q, so it can't tell them apart, and neither was chosen", len(match), s)
}

// ResolvePartition turns beside-pool= or beside-esp= into a kernel name, or refuses (A-100). The
// same rule as ResolveDisks: serial:<serial>:<n> is partition n of the one disk with that serial, and
// the number always comes last, so a colon in a serial can't confuse it. A kernel name such as
// /dev/sda2 is taken only when its disk is the one fixed disk on the machine, as with two, the
// name can mean the other disk on another boot. partExists says whether the kernel has it.
func ResolvePartition(want string, disks []DiskInfo, minBytes int64, partExists func(string) bool) (string, error) {
	refuse := func(format string, args ...any) (string, error) {
		return "", fmt.Errorf("%s\n%s", fmt.Sprintf(format, args...), describeDisks(disks, minBytes))
	}
	var disk DiskInfo
	var n int
	if m := serialPartTok.FindStringSubmatch(want); m != nil {
		d, err := bySerial(m[1], disks)
		if err != nil {
			return refuse("%s: %v", want, err)
		}
		disk = d
		n, _ = strconv.Atoi(m[2])
	} else {
		name, num, ok := diskOfPart(want)
		if !ok {
			return refuse("%q is not serial:<serial>:<partition>, or a partition such as /dev/sda2", want)
		}
		fixed := fixedDisks(disks)
		found := false
		for _, d := range disks {
			if d.Dev == name {
				disk, found = d, true
			}
		}
		switch {
		case !found:
			return refuse("%s isn't on this machine", name)
		case len(fixed) != 1 || fixed[0].Dev != name:
			return refuse("%s is a kernel name, and those can change with probe order. With %d fixed disks here, name it as serial:<serial>:%d", want, len(fixed), num)
		}
		n = num
	}
	if disk.Removable || disk.ReadOnly {
		return refuse("%s is on %s, which is removable or read-only", want, disk.Dev)
	}
	part := PartDevice(disk.Dev, n)
	if !partExists(part) {
		return refuse("%s has no partition %d", disk.Dev, n)
	}
	return part, nil
}

// onBus says whether the kernel lists the whole disk now.
func onBus(disks []DiskInfo, dev string) bool {
	for _, d := range disks {
		if d.Dev == dev {
			return true
		}
	}
	return false
}

// presentMembers are the pool's disks the kernel lists now. A kernel name can only be mistaken for
// another disk among these: a member that has gone has no disk by its name.
func presentMembers(disks []DiskInfo, members []string) []string {
	var out []string
	for _, m := range members {
		if onBus(disks, m) {
			out = append(out, m)
		}
	}
	return out
}

// diskFinder finds a whole disk named serial:<serial> or by kernel name among the disks here.
func diskFinder(disks []DiskInfo) func(string) (DiskInfo, error) {
	return func(w string) (DiskInfo, error) {
		if s, ok := strings.CutPrefix(w, "serial:"); ok {
			if !serialTok.MatchString(w) {
				return DiskInfo{}, fmt.Errorf("%q is not serial:<serial>", w)
			}
			return bySerial(s, disks)
		}
		if !diskRe.MatchString(w) {
			return DiskInfo{}, fmt.Errorf("%q is not serial:<serial>, or a whole disk such as /dev/sda", w)
		}
		for _, d := range disks {
			if d.Dev == w {
				return d, nil
			}
		}
		return DiskInfo{}, fmt.Errorf("%s isn't on this machine", w)
	}
}

// resolveNewDisk is the half of attach and replace that names the disk to add: not in the pool, one an
// install could use, and by kernel name only when one disk outside the pool could be meant.
func resolveNewDisk(newDisk string, disks []DiskInfo, members []string, minBytes int64) (DiskInfo, error) {
	nw, err := diskFinder(disks)(newDisk)
	if err != nil {
		return DiskInfo{}, err
	}
	if slices.Contains(members, nw.Dev) {
		return DiskInfo{}, fmt.Errorf("%s is already in the pool", nw.Dev)
	}
	if ok, why := nw.Eligible(minBytes); !ok {
		return DiskInfo{}, fmt.Errorf("%s can't be attached: %s", nw.Dev, why)
	}
	if !strings.HasPrefix(newDisk, "serial:") {
		var free []DiskInfo
		for _, d := range disks {
			if ok, _ := d.Eligible(minBytes); ok && !slices.Contains(members, d.Dev) {
				free = append(free, d)
			}
		}
		if len(free) != 1 {
			return DiskInfo{}, fmt.Errorf("%s is a kernel name, and those can change with probe order. With %d disks outside the pool that could be attached, name it as serial:<serial>", newDisk, len(free))
		}
	}
	return nw, nil
}

// ResolveAttach turns disk-attach's two disks into kernel names, or refuses (A-100). Each is
// serial:<serial>, or a kernel name when exactly one disk could be meant: for the one in the pool,
// a pool with one disk present, and for the new one, one disk outside the pool that could hold it.
// members are the pool's disks, as kernel names.
func ResolveAttach(existing, newDisk string, disks []DiskInfo, members []string, minBytes int64) (string, string, error) {
	refuse := func(format string, args ...any) (string, string, error) {
		return "", "", fmt.Errorf("%s\n%s", fmt.Sprintf(format, args...), describeDisks(disks, minBytes))
	}
	ex, err := diskFinder(disks)(existing)
	if err != nil {
		return refuse("%v", err)
	}
	if !slices.Contains(members, ex.Dev) {
		return refuse("%s isn't in the pool", ex.Dev)
	}
	if !strings.HasPrefix(existing, "serial:") {
		if n := len(presentMembers(disks, members)); n != 1 {
			return refuse("%s is a kernel name, and with %d disks in the pool, name the one to mirror as serial:<serial>", existing, n)
		}
	}
	nw, err := resolveNewDisk(newDisk, disks, members, minBytes)
	if err != nil {
		return refuse("%v", err)
	}
	return ex.Dev, nw.Dev, nil
}

// Target is a pool member as detach and replace address it. A disk that is gone from the machine is
// still a member, and the only way to name it is as the pool lists it.
type Target struct {
	Disk    string // the whole disk's kernel name, or "" for a member known only by its number
	Vdev    string // what zpool is given for it: the pool partition, or the number
	Present bool   // the kernel lists the disk now
}

// Token is what the pool's member list calls it: the whole disk, or its number.
func (t Target) Token() string {
	if t.Disk != "" {
		return t.Disk
	}
	return t.Vdev
}

var guidTok = regexp.MustCompile(`^[0-9]{5,20}$`)

// ResolveMemberTarget turns a disk named by the caller into one of the pool's members (A-100):
//
//   - serial:<serial> names a disk the kernel lists.
//   - A kernel name names a disk the kernel lists only when it is the pool's one present disk. A
//     member that has gone from the machine can be named by its kernel name or by the number zpool
//     shows for it: nothing on the machine can be mistaken for it, and it is taken only when the pool
//     lists it (guids are the numbers it lists).
func ResolveMemberTarget(want string, disks []DiskInfo, members, guids []string) (Target, error) {
	if s, ok := strings.CutPrefix(want, "serial:"); ok {
		if !serialTok.MatchString(want) {
			return Target{}, fmt.Errorf("%q is not serial:<serial>", want)
		}
		d, err := bySerial(s, disks)
		if err != nil {
			return Target{}, fmt.Errorf("%w. A disk that has gone from the machine is named as the pool lists it, by its /dev name or the number zpool shows", err)
		}
		if !slices.Contains(members, d.Dev) {
			return Target{}, fmt.Errorf("%s isn't in the pool", d.Dev)
		}
		return Target{Disk: d.Dev, Vdev: PartDevice(d.Dev, 2), Present: true}, nil
	}
	if guidTok.MatchString(want) {
		if !slices.Contains(guids, want) {
			return Target{}, fmt.Errorf("no member of the pool is listed as %s", want)
		}
		return Target{Vdev: want}, nil
	}
	if !diskRe.MatchString(want) {
		return Target{}, fmt.Errorf("%q is not serial:<serial>, or a whole disk such as /dev/sda", want)
	}
	if !slices.Contains(members, want) {
		return Target{}, fmt.Errorf("%s isn't in the pool", want)
	}
	if !onBus(disks, want) {
		return Target{Disk: want, Vdev: PartDevice(want, 2)}, nil
	}
	if n := len(presentMembers(disks, members)); n != 1 {
		return Target{}, fmt.Errorf("%s is a kernel name, and with %d disks in the pool, name the disk as serial:<serial>", want, n)
	}
	return Target{Disk: want, Vdev: PartDevice(want, 2), Present: true}, nil
}

// ResolveMember is ResolveMemberTarget for a disk that is on the machine.
func ResolveMember(want string, disks []DiskInfo, members []string) (string, error) {
	t, err := ResolveMemberTarget(want, disks, members, nil)
	if err != nil {
		return "", err
	}
	return t.Disk, nil
}

// ResolveReplace turns disk-replace's two disks into the member to replace, which may be gone from the
// machine, and the disk to put in its place, or refuses (A-100).
func ResolveReplace(old, newDisk string, disks []DiskInfo, members, guids []string, minBytes int64) (Target, string, error) {
	refuse := func(err error) (Target, string, error) {
		return Target{}, "", fmt.Errorf("%v\n%s", err, describeDisks(disks, minBytes))
	}
	t, err := ResolveMemberTarget(old, disks, members, guids)
	if err != nil {
		return refuse(err)
	}
	nw, err := resolveNewDisk(newDisk, disks, members, minBytes)
	if err != nil {
		return refuse(err)
	}
	return t, nw.Dev, nil
}

// waitForDisk waits for a disk that the kernel is still probing.
func waitForDevice(path string) error {
	for i := 0; i < 40; i++ {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("%s did not appear", path)
}

// PartitionCommands is what makes a disk look like every other: the ESP, then the pool.
func PartitionCommands(disk string, espMiB int64) [][]string {
	return [][]string{
		{"sgdisk", "--zap-all", disk},
		{"sgdisk",
			"-n", fmt.Sprintf("1:1M:+%dM", espMiB), "-t", "1:EF00", "-c", "1:ESP",
			"-n", "2:0:0", "-t", "2:BF00", "-c", "2:zroot", disk},
	}
}

func makeESP(l *Log, dev string) error {
	return l.Run("mkfs.vfat", "-F", "32", "-n", "FLINTWALL", dev)
}

// attachDisk is what /system/disk attach will run: the same partitions as every disk, a copy of
// the ESP, zpool attach, and a boot entry. It uses only tools in the image.
func attachDisk(l *Log, p Platform, existing Target, newDisk string, force bool) error {
	return joinDisk(l, p, existing, newDisk, force, false)
}

// replaceDisk is attach with zpool replace: the old disk leaves the pool when the new one has been
// copied onto it (A-1505's disk-replace). The old disk may be gone from the machine.
func replaceDisk(l *Log, p Platform, old Target, newDisk string, force bool) error {
	return joinDisk(l, p, old, newDisk, force, true)
}

// detachDisk removes a disk from a mirror: one on the machine, or a member that has gone from it,
// named as the pool lists it. The last disk is refused (E-DISK-3), counted from the pool as zpool
// lists it, and not from what the caller believes.
func detachDisk(l *Log, t Target) error {
	members, err := poolMembers(l)
	if err != nil {
		return err
	}
	if err := CheckDetach(t.Token(), append(poolDisks(members), poolGUIDs(members)...)); err != nil {
		return err
	}
	// The partition's GUID before the detach, to know the boot entries that start from this disk.
	guid := ""
	if t.Present {
		sg, _ := l.Output("sgdisk", "-i", "1", t.Disk)
		guid = PartGUID(sg)
	}
	if err := l.Run("zpool", "detach", poolName, t.Vdev); err != nil {
		return err
	}
	l.Say("detached %s", t.Token())
	unlock, err := lockESPs("disk-detach")
	if err != nil {
		l.Say("the boot partitions' lock could not be taken, so the boot menu files of %s are left on it: %v", t.Token(), err)
		return nil
	}
	defer unlock()
	retireDisk(l, t, guid)
	return nil
}

// retireDisk is what is done for a disk that has left the pool, after it has left: its boot entries
// are removed, and our boot menu files are taken off its boot partition, so the firmware does not go
// on starting a menu that nothing updates again. A disk that has gone from the machine can
// be neither looked at nor cleaned, and that is said. Nothing here fails the action, which has
// happened: what could not be done is said.
func retireDisk(l *Log, t Target, guid string) {
	if !t.Present || t.Disk == "" {
		l.Say("%s is not on this machine, so its boot partition could not be looked at", t.Token())
		removeOrphanEntries(l)
		return
	}
	removeBootEntries(l, t.Disk, guid)
	if err := removeOurBootFiles(l, t.Disk); err != nil {
		l.Say("our boot menu files could not be removed from the boot partition of %s, which still starts a menu nothing updates now: %v", t.Disk, err)
	}
}

// removeOurBootFiles takes the files this system put on a disk's boot partition off it: the boot menu
// and its trial and previous copies, and the fallback path's file when it is ours (its command line
// is a boot menu's). Anything else on the partition is left. The caller holds the boot partitions'
// lock.
func removeOurBootFiles(l *Log, disk string) error {
	dir := "/run/flintwall/esp-retire"
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := l.Run("mount", "-t", "vfat", "-o", espmount.Options(""), PartDevice(disk, 1), dir); err != nil {
		return err
	}
	defer l.Run("umount", dir) //nolint:errcheck // best effort, and logged
	var errs []string
	for _, f := range ourBootFiles(dir) {
		if err := os.Remove(filepath.Join(dir, filepath.FromSlash(f))); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		l.Say("removed %s from the boot partition of %s", f, disk)
	}
	_ = l.Run("sync")
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// ourBootFiles lists, relative to a mounted boot partition, the files that are ours to remove.
func ourBootFiles(dir string) []string {
	var out []string
	for _, f := range []string{"EFI/ZBM/ZFSBOOTMENU.EFI", "EFI/ZBM/TRIAL.EFI", "EFI/ZBM/PREVIOUS.EFI"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(f))); err == nil {
			out = append(out, f)
		}
	}
	if line, err := EFICmdline(filepath.Join(dir, filepath.FromSlash(fallback))); err == nil && strings.Contains(line, "zbm.timeout=") {
		out = append(out, fallback)
	}
	return out
}

// removeBootEntries deletes the firmware's boot entries that start from the disk's boot partition, so
// the firmware does not keep trying a disk that is gone, and puts the boot order right. Nothing here
// fails the detach, which has happened: what could not be done is said.
func removeBootEntries(l *Log, disk, guid string) {
	if guid == "" {
		l.Say("the boot partition's GUID of %s could not be read, so its boot entry is left in the firmware's list (efibootmgr)", disk)
		return
	}
	out, err := l.Output("efibootmgr", "-v")
	if err != nil {
		l.Say("the firmware's boot entries could not be read, so the entry of %s is left (efibootmgr): %v", disk, err)
		return
	}
	entries, _ := ParseBootEntries(out)
	gone := EntriesOnPartition(entries, guid)
	if len(gone) == 0 {
		l.Say("%s had no boot entry", disk)
		return
	}
	for _, e := range gone {
		if err := l.Run("efibootmgr", "-q", "-B", "-b", e.Num); err != nil {
			l.Say("could not remove boot entry %s %q of %s: %v", e.Num, e.Label, disk, err)
			continue
		}
		l.Say("removed boot entry %s %q of %s", e.Num, e.Label, disk)
	}
	if err := setBootOrder(l, nil); err != nil {
		l.Say("the boot order could not be put right after the removal: %v", err)
	}
}

// removeOrphanEntries deletes the firmware's entries of ours that start from a boot partition no disk on the
// machine has: what a member that left a running machine leaves behind, which cannot be read for its partition's
// GUID once it has gone (DISK-GONE-ENTRY-1). It deletes nothing unless every disk's boot partition could be
// read, so an entry is never taken for an orphan by a guess. Nothing here fails the action, which has happened.
func removeOrphanEntries(l *Log) {
	present := map[string]bool{}
	for _, d := range readDisks("/sys/block") {
		if _, err := os.Stat(PartDevice(d.Dev, 1)); err != nil {
			continue // no boot partition on this disk
		}
		out, err := l.Output("sgdisk", "-i", "1", d.Dev)
		g := PartGUID(out)
		if err != nil || g == "" {
			l.Say("the boot partition of %s could not be read, so no boot entry is removed as one of a disk that has gone: if the firmware lists an entry for the removed disk, remove it with efibootmgr -B -b <number>", d.Dev)
			return
		}
		present[g] = true
	}
	out, err := l.Output("efibootmgr", "-v")
	if err != nil {
		l.Say("the firmware's boot entries could not be read, so the entry of the removed disk is left (efibootmgr): %v", err)
		return
	}
	entries, _ := ParseBootEntries(out)
	gone := OrphanEntries(entries, present)
	if len(gone) == 0 {
		l.Say("no boot entry of ours is left for a disk that has gone")
		return
	}
	for _, e := range gone {
		if err := l.Run("efibootmgr", "-q", "-B", "-b", e.Num); err != nil {
			l.Say("could not remove boot entry %s %q of a disk that has gone: %v", e.Num, e.Label, err)
			continue
		}
		l.Say("removed boot entry %s %q, of a disk that has gone", e.Num, e.Label)
	}
	if err := setBootOrder(l, nil); err != nil {
		l.Say("the boot order could not be put right after the removal: %v", err)
	}
}

// CheckDetach is E-DISK-3 and the check that the disk is in the pool: members are the pool's disks as
// kernel names, and the numbers zpool shows for members it has no path for.
func CheckDetach(disk string, members []string) error {
	if !slices.Contains(members, disk) {
		return fmt.Errorf("%s isn't in the pool", disk)
	}
	if len(members) < 2 {
		return fmt.Errorf("E-DISK-3: %s is the pool's only disk, and detaching it would remove the pool's last copy", disk)
	}
	return nil
}

// espSourceChoice picks the boot partition a new disk's is copied from: the reference one (the disk the
// firmware booted from, as sync-esp chooses it) among the disks that are here, and never the disk being
// replaced, which is the one most likely to be unreadable. Only a pool whose one present disk
// is the one being replaced copies from it, as there is nothing else.
func espSourceChoice(present []string, ref, exclude string) string {
	var cands []string
	for _, d := range present {
		if d != exclude {
			cands = append(cands, d)
		}
	}
	switch {
	case len(cands) == 0:
		return exclude
	case slices.Contains(cands, ref):
		return ref
	}
	return cands[0]
}

// poolHas says whether `zpool list -vHP`'s output lists a member by exactly this name.
func poolHas(listing, vdev string) bool {
	for _, line := range strings.Split(listing, "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == vdev {
			return true
		}
	}
	return false
}

// espSource is the disk whose boot partition a new disk's is copied from.
func espSource(l *Log, members string, existing Target, replace bool) string {
	if !replace {
		return existing.Disk
	}
	var present []string
	for _, d := range poolDisks(members) {
		if diskHere(d) {
			present = append(present, d)
		}
	}
	ref := ""
	if v, err := readESPView(l); err == nil {
		ref = v.ref
	}
	return espSourceChoice(present, ref, existing.Disk)
}

// errHoldsSomething is E-DISK-5: the new disk has something on it and force is not set.
func errHoldsSomething(disk, why string) error {
	return fmt.Errorf("E-DISK-5: %s holds something: %s. force=yes overwrites it", disk, why)
}

// checkNotSmaller is E-DISK-4: a new disk smaller than the pool's device can't join it.
func checkNotSmaller(newDisk, have string, want, haveBytes int64) error {
	if want < haveBytes {
		return fmt.Errorf("E-DISK-4: %s is smaller than %s: %d against %d bytes", newDisk, have, want, haveBytes)
	}
	return nil
}

func joinDisk(l *Log, p Platform, existing Target, newDisk string, force, replace bool) error {
	if !diskRe.MatchString(newDisk) {
		return fmt.Errorf("%q is not a whole disk", newDisk)
	}
	if existing.Disk != "" && !diskRe.MatchString(existing.Disk) {
		return fmt.Errorf("%q is not a whole disk", existing.Disk)
	}
	if existing.Disk == newDisk {
		return fmt.Errorf("%s is already in the pool", newDisk)
	}
	if !replace && !existing.Present {
		return fmt.Errorf("%s isn't on this machine, and a disk is attached to one that is", existing.Token())
	}
	members, err := poolMembers(l)
	if err != nil {
		return err
	}
	if poolHas(members, PartDevice(newDisk, 2)) {
		return fmt.Errorf("%s is already in the pool", newDisk)
	}
	if !poolHas(members, existing.Vdev) {
		return fmt.Errorf("%s isn't in the pool", existing.Token())
	}
	if !force {
		if why := newDiskHolds(l, newDisk); why != "" {
			return errHoldsSomething(newDisk, why)
		}
	}
	want, err := diskSizeBytes(newDisk)
	if err != nil {
		return err
	}
	if existing.Present {
		have, err := diskSizeBytes(existing.Disk)
		if err != nil {
			return err
		}
		if err := checkNotSmaller(newDisk, existing.Disk, want, have); err != nil {
			return err
		}
	}
	// A pool label left on it would be found by a later import, whatever the partition table says.
	_ = l.Run("zpool", "labelclear", "-f", PartDevice(newDisk, 2))
	for _, c := range PartitionCommands(newDisk, p.ESPMiB) {
		if err := l.Run(c[0], c[1:]...); err != nil {
			return err
		}
	}
	if err := waitForDevice(PartDevice(newDisk, 2)); err != nil {
		return err
	}
	_ = l.Run("zpool", "labelclear", "-f", PartDevice(newDisk, 2))
	if err := makeESP(l, PartDevice(newDisk, 1)); err != nil {
		return err
	}
	from, to := "/run/flintwall/esp-from", "/run/flintwall/esp-to"
	unlock, err := lockESPs("disk-attach")
	if err != nil {
		return err
	}
	defer unlock()
	src := espSource(l, members, existing, replace)
	// The old disk's boot partition GUID, for its boot entry, read while the disk is still readable.
	oldGUID := ""
	if replace && existing.Present {
		sg, _ := l.Output("sgdisk", "-i", "1", existing.Disk)
		oldGUID = PartGUID(sg)
	}
	for _, m := range []struct{ dir, dev string }{{from, PartDevice(src, 1)}, {to, PartDevice(newDisk, 1)}} {
		if err := os.MkdirAll(m.dir, 0o755); err != nil {
			return err
		}
		if err := l.Run("mount", "-t", "vfat", "-o", espmount.Options(""), m.dev, m.dir); err != nil {
			return err
		}
		defer l.Run("umount", m.dir) //nolint:errcheck // best effort, and logged
	}
	matches, err := filepath.Glob(from + "/*")
	if err != nil {
		return err
	}
	if err := l.Run("cp", append(append([]string{"-r"}, matches...), to+"/")...); err != nil {
		return err
	}
	if err := l.Run("sync"); err != nil {
		return err
	}
	if err := l.Run("diff", "-r", from, to); err != nil {
		return fmt.Errorf("the ESP copy doesn't match: %w", err)
	}
	verb, done := "attach", "attached"
	if replace {
		verb, done = "replace", "replaced by"
	}
	if err := l.Run("zpool", verb, poolName, existing.Vdev, PartDevice(newDisk, 2)); err != nil {
		return err
	}
	out, err := l.Output("efibootmgr", "-v")
	if err != nil {
		return err
	}
	entries, _ := ParseBootEntries(out)
	if err := l.Run("efibootmgr", "-q", "-c", "-d", newDisk, "-p", "1", "-L", NextEntryLabel(entries), "-l", zbmPath); err != nil {
		return err
	}
	if err := setBootOrder(l, nil); err != nil {
		return err
	}
	if replace {
		// The disk being replaced leaves the pool when the resilver ends, and until then it may be the only
		// complete copy and the only disk that starts the box: its boot entry and boot menu files stay, and
		// retire-pending takes them once the resilver has ended (A-3486).
		if existing.Present {
			if err := markRetire(l, existing.Disk, oldGUID); err != nil {
				l.Say("the old disk %s keeps its boot entry and boot menu files, and they could not be marked for removal after the resilver: %v", existing.Disk, err)
			}
		} else {
			retireDisk(l, existing, oldGUID)
		}
	}
	l.Say("%s %s: resilvering, see zpool status", done, newDisk)
	return nil
}
