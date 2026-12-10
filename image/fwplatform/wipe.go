package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// poolParts lists the partitions a pool's disks use, as `zpool list -vHP` names them.
func poolParts(out string) []string {
	var parts []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 && strings.HasPrefix(f[0], "/dev/") && !contains(parts, f[0]) {
			parts = append(parts, f[0])
		}
	}
	return parts
}

// mountedSources are the devices /proc/mounts and /proc/swaps list as in use, by the name they give and
// by the one it points to.
func mountedSources(mounts, swaps string) []string {
	var out []string
	add := func(dev string) {
		if !strings.HasPrefix(dev, "/dev/") {
			return
		}
		out = append(out, dev)
		if real, err := filepath.EvalSymlinks(dev); err == nil && real != dev {
			out = append(out, real)
		}
	}
	for _, l := range strings.Split(mounts, "\n") {
		if f := strings.Fields(l); len(f) > 0 {
			add(f[0])
		}
	}
	for i, l := range strings.Split(swaps, "\n") {
		if f := strings.Fields(l); i > 0 && len(f) > 0 { // the first line is the header
			add(f[0])
		}
	}
	return out
}

// CheckWipeTarget refuses a partition that is not the operator's to clear: a partition of the pool, the
// boot partition or the pool's partition on any disk the pool uses (the running system's own), and any
// partition that is mounted or in use as swap. members are the pool's whole disks, parts its partitions.
//
// boot are the partitions the firmware's boot entries of ours start from, wherever they are: after an install
// beside another system the boot partition is not partition 1 of a pool disk.
func CheckWipeTarget(part string, members, parts, boot, inUse []string) error {
	if contains(boot, part) {
		return fmt.Errorf("%s is the boot partition a boot entry of ours starts from, so it isn't wiped", part)
	}
	if contains(parts, part) {
		return fmt.Errorf("%s is a member of the pool, so it isn't wiped", part)
	}
	if disk, n, ok := diskOfPart(part); ok && contains(members, disk) && (n == 1 || n == 2) {
		return fmt.Errorf("%s is one of the running system's own partitions (the boot partition or the pool's), so it isn't wiped", part)
	}
	if contains(inUse, part) {
		return fmt.Errorf("%s is mounted or in use as swap, so it isn't wiped", part)
	}
	return nil
}

// wipeEnds zeroes the first and the last probeSpan bytes of a device size bytes long, and writes nothing
// else: a partition shorter than both is zeroed whole.
func wipeEnds(f io.WriterAt, size int64) error {
	if size <= 0 {
		return errors.New("the partition has no size")
	}
	n := min(size, probeSpan)
	zero := make([]byte, n)
	if _, err := f.WriteAt(zero, 0); err != nil {
		return fmt.Errorf("writing the start: %w", err)
	}
	if size > n {
		if _, err := f.WriteAt(zero, size-n); err != nil {
			return fmt.Errorf("writing the end: %w", err)
		}
	}
	return nil
}

// wipePartition runs the checks, then zeroes the ends of the partition, flushes them, and reads them back.
func wipePartition(l *Log, part string, members, parts []string) error {
	mounts, _ := os.ReadFile("/proc/mounts")
	swaps, _ := os.ReadFile("/proc/swaps")
	out, err := l.Output("efibootmgr", "-v")
	if err != nil {
		return fmt.Errorf("the firmware's boot entries can't be read, so the boot partition can't be told from this one: %w", err)
	}
	if err := CheckWipeTarget(part, members, parts, ourBootPartitions(out, "/dev/disk/by-partuuid"), mountedSources(string(mounts), string(swaps))); err != nil {
		return err
	}
	// O_EXCL on a block device is refused by the kernel while a filesystem, swap or a pool holds it.
	f, err := os.OpenFile(part, os.O_RDWR|syscall.O_EXCL, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	l.Step("zeroing the first and last megabyte of %s (%d bytes)", part, size)
	if err := wipeEnds(f, size); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if span, err := nonZeroSpan(f, size); err != nil || span != "" {
		return fmt.Errorf("%s still holds data at %s after the wipe (%v)", part, span, err)
	}
	l.Say("%s is cleared", part)
	return nil
}

// ourBootPartitions are the partitions (as the kernel names them) that efibootmgr -v shows a boot entry of ours
// starting from, found by the GPT GUID under byPartUUID. A GUID with no partition on this machine is left out.
func ourBootPartitions(efibootmgrOut, byPartUUID string) []string {
	entries, _ := ParseBootEntries(efibootmgrOut)
	var out []string
	for _, e := range entries {
		if !strings.HasPrefix(e.Label, "Flintwall") {
			continue
		}
		m := entryGPTRe.FindStringSubmatch(e.Path)
		if m == nil {
			continue
		}
		real, err := filepath.EvalSymlinks(filepath.Join(byPartUUID, strings.ToLower(m[1])))
		if err == nil && !contains(out, real) {
			out = append(out, real)
		}
	}
	return out
}
