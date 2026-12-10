package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/espmount"
)

// ESPState is one disk's boot partition as esp-status reports it.
type ESPState struct {
	Disk   string   `json:"disk"`
	InStep bool     `json:"in-step"`
	Entry  bool     `json:"entry"`
	Detail string   `json:"detail,omitempty"`
	Differ []string `json:"differ,omitempty"`
	// Gone is a pool member the machine no longer lists: there is no boot partition to look at.
	Gone bool `json:"gone,omitempty"`
}

var guidRe = regexp.MustCompile(`(?i)Partition unique GUID: *([0-9a-f-]{36})`)

// PartGUID reads the partition GUID out of `sgdisk -i`.
func PartGUID(sgdiskOut string) string {
	if m := guidRe.FindStringSubmatch(sgdiskOut); m != nil {
		return strings.ToLower(m[1])
	}
	return ""
}

// EntriesOnPartition are the boot entries whose device path names the partition by its GUID. An
// empty GUID matches nothing: an entry is never taken for a disk by a guess.
func EntriesOnPartition(entries []BootEntry, guid string) []BootEntry {
	if guid == "" {
		return nil
	}
	var out []BootEntry
	for _, e := range entries {
		if strings.Contains(strings.ToLower(e.Path), strings.ToLower(guid)) {
			out = append(out, e)
		}
	}
	return out
}

var entryGPTRe = regexp.MustCompile(`(?i)HD\([0-9]+,GPT,([0-9a-f-]{36})`)

// OrphanEntries are the entries of ours (labelled Flintwall, as every entry the installer and the disk actions
// make is) that start from a GPT partition whose GUID is in none of present. An entry that is not ours, or that names
// no GPT partition, is never one: an entry is not taken for an orphan by a guess.
func OrphanEntries(entries []BootEntry, present map[string]bool) []BootEntry {
	var out []BootEntry
	for _, e := range entries {
		if !strings.HasPrefix(e.Label, "Flintwall") {
			continue
		}
		m := entryGPTRe.FindStringSubmatch(e.Path)
		if m == nil {
			continue
		}
		if !present[strings.ToLower(m[1])] {
			out = append(out, e)
		}
	}
	return out
}

var bootCurrentRe = regexp.MustCompile(`(?m)^BootCurrent: *([0-9A-Fa-f]{4})`)

// BootCurrent is the entry number the firmware booted from, or "".
func BootCurrent(efibootmgrOut string) string {
	if m := bootCurrentRe.FindStringSubmatch(efibootmgrOut); m != nil {
		return strings.ToUpper(m[1])
	}
	return ""
}

// Reference chooses the disk whose ESP the others are made to match: the one the firmware booted
// from if it is in the pool, else the first. guids maps a disk to its ESP's partition GUID.
func Reference(disks []string, guids map[string]string, entries []BootEntry, current string) string {
	if len(disks) == 0 {
		return ""
	}
	for _, e := range entries {
		if e.Num != current {
			continue
		}
		for _, d := range disks {
			if g := guids[d]; g != "" && strings.Contains(strings.ToLower(e.Path), g) {
				return d
			}
		}
	}
	return disks[0]
}

// TreeDiff compares two ESP trees given as path to digest, and names every path that is missing,
// extra or different, sorted.
func TreeDiff(ref, other map[string]string) []string {
	var out []string
	for p, h := range ref {
		if oh, ok := other[p]; !ok {
			out = append(out, "missing "+p)
		} else if oh != h {
			out = append(out, "differs "+p)
		}
	}
	for p := range other {
		if _, ok := ref[p]; !ok {
			out = append(out, "extra "+p)
		}
	}
	sort.Strings(out)
	return out
}

// hashTree digests every file under dir, by path relative to it.
func hashTree(dir string) (map[string]string, error) {
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		rel, _ := filepath.Rel(dir, p)
		out[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		return nil
	})
	return out, err
}

// lockESPs takes the lock every mount of an ESP on the box takes first (A-1702), held by a command from
// its first mount to its last unmount: Linux refuses a read-write mount of a partition another
// command holds read-only, and the core's check holds them read-only every few minutes.
func lockESPs(who string) (func(), error) {
	unlock, err := espmount.Lock(espmount.LockPath, "fw-platform "+who, espmount.Wait)
	if err != nil {
		return nil, err
	}
	// Holding the lock, nobody else has an ESP mounted: what is mounted under our directories was left
	// by a command that was killed between its mount and its umount (the core ended on purpose or by a
	// signal while it checked the boot partitions), and it would make every later read-write mount
	// refuse with "resource busy" until the next boot.
	for _, mp := range staleESPMounts(readMounts()) {
		if out, err := exec.Command("umount", mp).CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "fw-platform: a boot partition mount left at %s can't be unmounted: %v: %s\n", mp, err, strings.TrimSpace(string(out)))
		} else {
			fmt.Fprintf(os.Stderr, "fw-platform: unmounted a boot partition left mounted at %s by a command that was stopped\n", mp)
			_ = os.Remove(mp)
		}
	}
	return unlock, nil
}

func readMounts() string {
	b, _ := os.ReadFile("/proc/mounts")
	return string(b)
}

// staleESPDirs are the fixed mount points of this tool: esp-rewrite, and the three a disk action mounts,
// esp-from, esp-to and esp-retire, which a killed attach or detach leaves behind.
var staleESPDirs = map[string]bool{
	"/run/flintwall/esp-rewrite": true, "/run/flintwall/esp-from": true,
	"/run/flintwall/esp-to": true, "/run/flintwall/esp-retire": true,
}

// staleESPMounts are the mount points in /proc/mounts text that are one of this tool's own: esp-chk-<disk>
// and staleESPDirs.
func staleESPMounts(mounts string) []string {
	var out []string
	for _, l := range strings.Split(mounts, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		mp := f[1]
		if strings.HasPrefix(mp, "/run/flintwall/esp-chk-") || staleESPDirs[mp] {
			out = append(out, mp)
		}
	}
	return out
}

// mountESPAt mounts a disk's ESP and returns where, and the function that unmounts it. The caller
// holds lockESPs.
func mountESPAt(l *Log, disk string, rw bool) (string, func(), error) {
	dir := filepath.Join("/run/flintwall", "esp-chk-"+filepath.Base(disk))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", nil, err
	}
	opt := "ro"
	if rw {
		opt = "rw"
	}
	if err := l.Run("mount", "-t", "vfat", "-o", espmount.Options(opt+",nodev,nosuid,noexec"), PartDevice(disk, 1), dir); err != nil {
		return "", nil, err
	}
	return dir, func() { l.Run("umount", dir); os.Remove(dir) }, nil //nolint:errcheck // best effort
}

type espView struct {
	disks   []string // the pool's disks that are on this machine
	gone    []string // the pool's disks that are not, named as the pool lists them
	guids   map[string]string
	entries []BootEntry
	ref     string
}

func readESPView(l *Log) (*espView, error) {
	members, err := poolMembers(l)
	if err != nil {
		return nil, err
	}
	v := &espView{guids: map[string]string{}}
	for _, d := range poolDisks(members) {
		if diskHere(d) {
			v.disks = append(v.disks, d)
		} else {
			v.gone = append(v.gone, d)
		}
	}
	if len(v.disks) == 0 {
		return nil, errors.New("the pool has no disks I can read")
	}
	for _, d := range v.disks {
		out, _ := l.Output("sgdisk", "-i", "1", d)
		v.guids[d] = PartGUID(out)
	}
	out, err := l.Output("efibootmgr", "-v")
	if err != nil {
		return nil, fmt.Errorf("the firmware's boot entries can't be read: %w", err)
	}
	var cur string
	v.entries, _ = ParseBootEntries(out)
	cur = BootCurrent(out)
	v.ref = Reference(v.disks, v.guids, v.entries, cur)
	return v, nil
}

// espStatus mounts every ESP read-only and compares it with the reference, and checks each has a
// boot entry. It prints a JSON list.
func espStatus(l *Log) error {
	v, err := readESPView(l)
	if err != nil {
		return err
	}
	unlock, err := lockESPs("esp-status")
	if err != nil {
		return err
	}
	defer unlock()
	refDir, un, err := mountESPAt(l, v.ref, false)
	if err != nil {
		return err
	}
	defer un()
	refTree, err := hashTree(refDir)
	if err != nil {
		return err
	}
	var out []ESPState
	for _, d := range v.disks {
		st := ESPState{Disk: d, Entry: len(EntriesOnPartition(v.entries, v.guids[d])) > 0}
		if d == v.ref {
			st.InStep = true
		} else if dir, un2, err := mountESPAt(l, d, false); err != nil {
			st.Detail = "the partition can't be mounted: " + err.Error()
		} else {
			t, err := hashTree(dir)
			un2()
			if err != nil {
				st.Detail = "the partition can't be read: " + err.Error()
			} else if diff := TreeDiff(refTree, t); len(diff) > 0 {
				st.Differ = diff
				st.Detail = fmt.Sprintf("%d files differ from the running boot partition", len(diff))
			} else {
				st.InStep = true
			}
		}
		out = append(out, st)
	}
	for _, d := range v.gone {
		out = append(out, ESPState{Disk: d, Gone: true, Detail: "the disk isn't on this machine"})
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	return nil
}

// syncESP makes every other disk's ESP match the reference: files copied over, then the ones the
// reference does not have removed, so a power cut part way leaves a boot partition that still has a
// bootloader. Each is checked after.
func syncESP(l *Log) error {
	v, err := readESPView(l)
	if err != nil {
		return err
	}
	unlock, err := lockESPs("sync-esp")
	if err != nil {
		return err
	}
	defer unlock()
	refDir, un, err := mountESPAt(l, v.ref, false)
	if err != nil {
		return err
	}
	defer un()
	refTree, err := hashTree(refDir)
	if err != nil {
		return err
	}
	var failed []string
	for _, d := range v.disks {
		if d == v.ref {
			continue
		}
		dir, un2, err := mountESPAt(l, d, true)
		if err != nil {
			failed = append(failed, d+": "+err.Error())
			continue
		}
		err = copyTree(refDir, dir, refTree)
		if err == nil {
			err = l.Run("sync")
		}
		var t map[string]string
		if err == nil {
			t, err = hashTree(dir)
		}
		un2()
		if err == nil {
			if diff := TreeDiff(refTree, t); len(diff) > 0 {
				err = fmt.Errorf("still different after the copy: %s", strings.Join(diff, ", "))
			}
		}
		if err != nil {
			failed = append(failed, d+": "+err.Error())
			continue
		}
		l.Say("%s: boot partition matches %s", d, v.ref)
	}
	for _, d := range v.gone {
		l.Say("%s isn't on this machine, so its boot partition is left as it is", d)
	}
	failedDisk := func(d string) bool {
		for _, f := range failed {
			if strings.HasPrefix(f, d+": ") {
				return true
			}
		}
		return false
	}
	// A disk whose firmware boot entry is gone gets one made again, once its boot partition holds
	// the bootloader (the check above proved it matches the reference, which is looked at here).
	if !hasLoader(refTree) {
		if len(v.disks) > 0 {
			failed = append(failed, "the running boot partition has no bootloader, so no boot entry is made")
		}
	} else {
		made := false
		for _, d := range v.disks {
			if failedDisk(d) || len(EntriesOnPartition(v.entries, v.guids[d])) > 0 {
				continue
			}
			label := NextEntryLabel(v.entries)
			if err := l.Run("efibootmgr", "-q", "-c", "-d", d, "-p", "1", "-L", label, "-l", zbmPath); err != nil {
				failed = append(failed, d+": boot entry: "+err.Error())
				continue
			}
			l.Say("%s: boot entry %q made again", d, label)
			v.entries = append(v.entries, BootEntry{Label: label, Path: v.guids[d]})
			made = true
		}
		if made {
			if err := setBootOrder(l, nil); err != nil {
				failed = append(failed, "boot order: "+err.Error())
			}
		}
	}
	if len(failed) > 0 {
		return errors.New(strings.Join(failed, "; "))
	}
	return nil
}

// hasLoader says whether an ESP tree holds the bootloader the boot entries point at.
func hasLoader(tree map[string]string) bool {
	want := strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(zbmPath, `\`), `\`, "/"))
	for p := range tree {
		if strings.ToLower(p) == want {
			return true
		}
	}
	return false
}

// NextEntryLabel is the label for a boot entry made again: "Flintwall disk n", n one above the
// number of Flintwall entries there are, and not one already in use.
func NextEntryLabel(entries []BootEntry) string {
	used := map[string]bool{}
	n := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Label, "Flintwall") {
			used[e.Label] = true
			n++
		}
	}
	for i := n + 1; ; i++ {
		l := fmt.Sprintf("Flintwall disk %d", i)
		if !used[l] {
			return l
		}
	}
}

// copyTree makes dst hold what src holds: new and changed files copied, then extras removed.
func copyTree(src, dst string, want map[string]string) error {
	have, err := hashTree(dst)
	if err != nil {
		return err
	}
	var paths []string
	for p := range want {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if have[p] == want[p] {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, filepath.FromSlash(p)))
		if err != nil {
			return err
		}
		to := filepath.Join(dst, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
			return err
		}
		if err := writeFileAtomic(to, b, 0o644); err != nil {
			return err
		}
	}
	for p := range have {
		if _, ok := want[p]; !ok {
			if err := os.Remove(filepath.Join(dst, filepath.FromSlash(p))); err != nil {
				return err
			}
		}
	}
	return nil
}
