package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// probeSpan is how much of the start and of the end of a disk or partition is looked at for anything
// but zeroes: a partition table, a filesystem's or a volume manager's header, and a pool's labels
// (which a pool keeps at both ends) are all inside it.
const probeSpan = 1 << 20

// nonZeroSpan says where f, size bytes long, holds anything but zeroes in its first or last probeSpan
// bytes: "the start", "the end", or "" for neither. A short file is read whole.
func nonZeroSpan(f io.ReaderAt, size int64) (string, error) {
	check := func(off, n int64) (bool, error) {
		buf := make([]byte, n)
		got, err := f.ReadAt(buf, off)
		if err != nil && err != io.EOF {
			return false, err
		}
		for _, b := range buf[:got] {
			if b != 0 {
				return true, nil
			}
		}
		return false, nil
	}
	n := min(size, probeSpan)
	if n <= 0 {
		return "", nil
	}
	if dirty, err := check(0, n); err != nil {
		return "", err
	} else if dirty {
		return "the start", nil
	}
	if size > n {
		if dirty, err := check(size-n, n); err != nil {
			return "", err
		} else if dirty {
			return "the end", nil
		}
	}
	return "", nil
}

// deviceNonZero opens a device or file and looks at its start and end.
func deviceNonZero(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return "", err
	}
	return nonZeroSpan(f, size)
}

var sgdiskRowRe = regexp.MustCompile(`^\s+(\d+)\s+\d+\s+\d+\s+\S+\s+\S+\s+\S+\s*(.*)$`)

// partitionsOf lists the partitions `sgdisk -p` shows, as "partition N (name)". The table's rows follow
// its header line.
func partitionsOf(sgdiskOut string) []string {
	var out []string
	inTable := false
	for _, line := range strings.Split(sgdiskOut, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "Number") {
			inTable = true
			continue
		}
		if !inTable {
			continue
		}
		if m := sgdiskRowRe.FindStringSubmatch(line); m != nil {
			if name := strings.TrimSpace(m[2]); name != "" {
				out = append(out, fmt.Sprintf("partition %s (%s)", m[1], name))
			} else {
				out = append(out, "partition "+m[1])
			}
		}
	}
	return out
}

// holdsSomething puts together what was found on a disk: the whole disk's and its partitions' probe
// output, a partition table's rows, a ZFS label, and a start or end that isn't zeroes. Empty is a
// disk with none of it. The probe in the image is BusyBox's, which knows a short list of filesystems
// and none of the volume managers or encrypted volumes, so a disk it says nothing about is not taken
// for empty: that is decided by the zeroes.
func holdsSomething(blkidOut string, table []string, zfs []string, span string) string {
	var found []string
	for _, v := range parseBlkid(blkidOut) {
		found = append(found, fmt.Sprintf("%s is %s", v.Dev, v.Type))
	}
	found = append(found, table...)
	for _, z := range zfs {
		found = append(found, z+" holds a ZFS pool")
	}
	if len(found) == 0 && span != "" {
		found = append(found, fmt.Sprintf("something that isn't zeroes at %s of the disk, of a kind this installer can't name", span))
	}
	return strings.Join(found, ", ")
}

// diskPartitions lists the kernel's partition nodes of a whole disk, sorted.
func diskPartitions(disk string) []string {
	base := filepath.Base(disk)
	dirs, _ := filepath.Glob(filepath.Join("/sys/block", base, base+"*"))
	var out []string
	for _, d := range dirs {
		out = append(out, "/dev/"+filepath.Base(d))
	}
	sort.Strings(out)
	return out
}

// newDiskHolds says what a disk to attach or replace with carries, or "" for nothing: asked of the
// whole disk and every partition on it, not of partitions 1 and 2 only.
func newDiskHolds(l *Log, disk string) string {
	parts := diskPartitions(disk)
	// blkid exits non-zero when it finds nothing, which is the answer we want.
	blk, _ := l.Output("blkid", append([]string{disk}, parts...)...)
	var table []string
	if sg, err := l.Output("sgdisk", "-p", disk); err == nil {
		table = partitionsOf(sg)
	}
	var zfs []string
	for _, part := range parts {
		pools, _ := l.Output("zpool", "import", "-d", part)
		if strings.Contains(pools, "pool:") {
			zfs = append(zfs, part)
		}
	}
	span, err := deviceNonZero(disk)
	if err != nil {
		// A disk that can't be read can't be shown to be empty.
		return fmt.Sprintf("a disk that can't be read (%v)", err)
	}
	return holdsSomething(blk, table, zfs, span)
}

// partitionIsEmpty says whether a partition's start and end are zeroes: the test a partition the
// blkid probe names nothing on has to pass before an install beside replaces it.
func partitionIsEmpty(part string) (bool, error) {
	span, err := deviceNonZero(part)
	return err == nil && span == "", err
}
