package main

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

// A member that leaves a running machine stays in the pool under the path zpool last had for it, and the
// kernel gives a new disk the lowest free name, so the replacement can come up with the dead member's name
// and the pool's list and the kernel's list both hold a /dev/sdb that are different disks. The
// listing fw-platform decides by is therefore corrected before anything is decided from it: a member that
// is not online and whose partition does not carry that member's own label is not on the disk of that name,
// and is listed by its number, as zpool lists a member it could not open. Everything after it, which takes
// the dead member by number, and the new disk by its name, then sees two different things.

// memberState is the state column of a leaf line of `zpool list -vH`.
func memberState(f []string) string {
	if len(f) > 9 {
		return f[9]
	}
	return ""
}

// labelResult is what is known of the label on a member's partition. Only a positive answer makes a disk
// "another disk": a read that fails is not one. A member whose own disk is dying fails its reads, and
// taking that for a new disk would drop its disk from the pool's disks, which are what keeps the disk from being
// wiped or named as the new one.
type labelResult int

const (
	// labelUnread: the partition is there and its label could not be read, or read as nothing. The same
	// answer a dying disk gives, so it is not taken as a blank one.
	labelUnread labelResult = iota
	// labelAbsent: there is no partition on the disk of that name: a blank disk, or one laid out otherwise.
	labelAbsent
	// labelGUID: the label was read, and names the vdev number it comes with.
	labelGUID
)

// markReusedNames rewrites the member lines of the by-path listing whose path is another disk's now.
// byGUID is the same listing with numbers for names: its lines are in the same order. here says whether
// the kernel lists a whole disk now. label gives the vdev number in the label on a partition, or says why it
// has none. A member that is online is never reclassified: a label read that fails must not make a healthy disk
// look gone. Nor is a member whose disk the kernel does not list: no other disk has its name, so the name is
// still only that member's, and the core and the operator name it by it (A-3151). Nor is a member whose label
// could not be read (labelUnread): it stays listed by its path, as zpool lists it, which keeps its disk among the
// pool's. unread lists those paths, so the caller says so.
func markReusedNames(byPath, byGUID string, here func(disk string) bool, label func(path string) (guid string, res labelResult)) (listing string, unread []string) {
	pl, gl := strings.Split(byPath, "\n"), strings.Split(byGUID, "\n")
	if len(pl) != len(gl) {
		return byPath, nil
	}
	for i, line := range pl {
		f := strings.Fields(line)
		if len(f) == 0 || !strings.HasPrefix(f[0], "/dev/") || memberState(f) == "ONLINE" || !here(partDisk(f[0])) {
			continue
		}
		g := strings.Fields(gl[i])
		if len(g) == 0 || !guidTok.MatchString(g[0]) {
			continue
		}
		got, res := label(f[0])
		switch {
		case res == labelUnread:
			unread = append(unread, f[0])
			continue
		case res == labelGUID && got == g[0]:
			continue // the member's own disk, which has gone bad
		}
		pl[i] = strings.Replace(line, f[0], g[0], 1)
	}
	return strings.Join(pl, "\n"), unread
}

var labelGUIDLine = regexp.MustCompile(`(?m)^\s*guid:\s*([0-9]+)\s*$`)

// zdb -l says which of the two it met, for each of a partition's four labels (captured on a lab VM, zdb from
// ZFS 2.4): "failed to unpack label N" is a read that worked and found no label there, as on a blank partition
// or one that was laid out before and never held a pool; "failed to read label N" is a read that failed, an I/O
// error or a device too short to hold the label. A device that errors on every read says "failed to read" four
// times; one whose first megabyte reads and whose rest errors says "unpack" for labels 0 and 1 and "read" for 2
// and 3. Only all four "unpack" lines, and no number, is a positive "there is no label"; one "read" line is an
// unreadable disk (A-3296).
var (
	labelUnpackLine = regexp.MustCompile(`(?m)^failed to unpack label ([0-3])$`)
	labelReadLine   = regexp.MustCompile(`(?m)^failed to read label [0-3]$`)
)

// parseLabelOutput is the answer zdb -l gives, read. A number is the member's. Without one: a failed read of any
// label is labelUnread, four unpacked-as-nothing labels are labelAbsent, and anything else (silence, a message
// not known) is labelUnread, so a change in zdb's words fails closed.
func parseLabelOutput(out string) (string, labelResult) {
	if m := labelGUIDLine.FindStringSubmatch(out); m != nil {
		return m[1], labelGUID
	}
	if labelReadLine.MatchString(out) {
		return "", labelUnread
	}
	seen := map[string]bool{}
	for _, m := range labelUnpackLine.FindAllStringSubmatch(out, -1) {
		seen[m[1]] = true
	}
	if len(seen) == 4 {
		return "", labelAbsent
	}
	return "", labelUnread
}

// readLabelGUID is the number of the vdev a partition's label says it is, by zdb. A partition that is not there
// is labelAbsent, a positive answer; so is one whose four labels zdb reads and finds empty. Anything zdb cannot
// answer, and any label whose read fails, is labelUnread.
func readLabelGUID(path string) (string, labelResult) {
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", labelAbsent
		}
		return "", labelUnread
	}
	out, err := exec.Command("zdb", "-l", path).CombinedOutput()
	if err != nil && len(out) == 0 {
		return "", labelUnread
	}
	return parseLabelOutput(string(out))
}

// poolMembers is `zpool list -vHP` for the pool, with a reused name told from the member it was.
// If zdb or the second listing is not there, it is the listing as zpool gave it, and that is said: the
// correction is then not made, and the reused name is the old fault.
func poolMembers(l *Log) (string, error) {
	byPath, err := l.Output("zpool", "list", "-vHP", poolName)
	if err != nil {
		return byPath, err
	}
	if _, err := exec.LookPath("zdb"); err != nil {
		l.Say("zdb is not on this machine, so a pool member's own disk cannot be told from a new disk on its name: the pool's listing is used as it is")
		return byPath, nil
	}
	byGUID, err := l.Output("zpool", "list", "-vHg", poolName)
	if err != nil {
		l.Say("the pool could not be listed by number (%v), so a pool member's own disk cannot be told from a new disk on its name: the pool's listing is used as it is", err)
		return byPath, nil
	}
	listing, unread := markReusedNames(byPath, byGUID, diskHere, readLabelGUID)
	for _, p := range unread {
		l.Say("the label of the pool member on %s could not be read (the disk gave a read error, or zdb said something unexpected), so it cannot be told whether the disk now on that name is the member's: it is kept as the pool lists it, which keeps the disk out of a wipe and out of the pool's new disks", p)
	}
	return listing, nil
}
