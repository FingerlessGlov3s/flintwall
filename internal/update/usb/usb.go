// Package usb finds release files on a USB stick for an offline box (update flow, step 4). The mount is
// root's, never the core's: each removable volume with a FAT or ISO 9660 filesystem is mounted read
// only with nosuid, nodev and noexec under a directory of its own, its top level read, and unmounted
// again. A file is copied out through a descriptor opened without following a link, to a name the
// caller chose, so nothing on the stick decides where anything is written (A-1521).
package usb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/espmount"
)

// Error is a refusal with its code.
type Error struct{ Msg string }

func (e *Error) Error() string { return "E-UPDATE-USB: " + e.Msg }

func fail(f string, a ...any) error { return &Error{fmt.Sprintf(f, a...)} }

// Filesystems that are read, in the order tried.
var Filesystems = []string{"vfat", "iso9660"}

// MountOptions are the options every mount has.
const MountOptions = "ro,nosuid,nodev,noexec"

// File is a release file or index on a volume.
type File struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// Volume is one removable block device with a readable filesystem.
type Volume struct {
	Dev   string `json:"dev"`
	FS    string `json:"fs,omitempty"`
	Files []File `json:"files"`
	Error string `json:"error,omitempty"`
}

var (
	devRe  = regexp.MustCompile(`^[a-z][a-z0-9]{1,30}$`)
	partRe = regexp.MustCompile(`^(.+?)p?[0-9]+$`)
	// Names that can be taken off a volume: a release file, or the index and its signature.
	nameRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,200}\.fwi|index\.json|index\.json\.minisig)$`)
)

// ValidName says whether name may be listed or copied.
func ValidName(name string) bool { return nameRe.MatchString(name) }

// ValidDev says whether dev can be a block device's name.
func ValidDev(dev string) bool { return devRe.MatchString(dev) }

// Scanner reads the volumes. Every field has a default for the box; tests replace them.
type Scanner struct {
	Sys  string // /sys/class/block
	Dev  string // /dev
	Base string // where volumes are mounted: /run/flintwall/usb
	// Mount mounts dev (a path) as fs on dir, read only. Unmount undoes it.
	Mount   func(ctx context.Context, fs, dev, dir string) error
	Unmount func(ctx context.Context, dir string) error
}

// Box is the Scanner for the box.
func Box() *Scanner {
	s := &Scanner{Sys: "/sys/class/block", Dev: "/dev", Base: "/run/flintwall/usb"}
	s.Mount = func(ctx context.Context, fs, dev, dir string) error {
		opts := MountOptions
		if fs == "vfat" {
			// The kernel warns on a FAT mount with its default iocharset, utf8 (A-1701).
			opts = espmount.Options(opts)
		}
		out, err := exec.CommandContext(ctx, "mount", "-t", fs, "-o", opts, dev, dir).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s", strings.TrimSpace(string(out)))
		}
		return nil
	}
	s.Unmount = func(ctx context.Context, dir string) error {
		out, err := exec.CommandContext(ctx, "umount", dir).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s", strings.TrimSpace(string(out)))
		}
		return nil
	}
	return s
}

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Candidates are the removable devices worth mounting: a partition of a removable disk, or a
// removable disk with no partitions.
func (s *Scanner) Candidates() ([]string, error) {
	ents, err := os.ReadDir(s.Sys)
	if err != nil {
		return nil, fail("the block devices can't be listed: %v", err)
	}
	var out []string
	for _, e := range ents {
		name := e.Name()
		if !devRe.MatchString(name) || strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "zd") {
			continue
		}
		disk := name
		if _, err := os.Stat(filepath.Join(s.Sys, name, "partition")); err == nil {
			m := partRe.FindStringSubmatch(name)
			if m == nil {
				continue
			}
			disk = m[1]
		} else if parts, _ := filepath.Glob(filepath.Join(s.Sys, name, name+"*", "partition")); len(parts) > 0 {
			continue // a disk with partitions: its partitions are listed instead
		}
		if readTrim(filepath.Join(s.Sys, disk, "removable")) != "1" {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

// withVolume mounts dev, runs f on the mount point, and unmounts.
func (s *Scanner) withVolume(ctx context.Context, dev string, f func(fs, dir string) error) error {
	if err := os.MkdirAll(s.Base, 0o700); err != nil {
		return fail("%v", err)
	}
	dir := filepath.Join(s.Base, dev)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fail("%v", err)
	}
	defer os.Remove(dir)
	errs := map[string]error{}
	for _, fs := range Filesystems {
		if err := s.Mount(ctx, fs, filepath.Join(s.Dev, dev), dir); err != nil {
			errs[fs] = err
			continue
		}
		ferr := f(fs, dir)
		if uerr := s.Unmount(ctx, dir); uerr != nil && ferr == nil {
			ferr = fail("%s was mounted and can't be unmounted: %v", dev, uerr)
		}
		return ferr
	}
	return fail("%s", noFilesystem(dev, errs))
}

// noFilesystem says why a volume could not be read. "No such device" from the mount of a disc is the
// kernel saying it has no ISO 9660 driver: the box seals its kernel after boot and loads only the core
// drivers, FAT among them, so a disc is read only when preload-modules=all loaded the driver at boot.
// Saying only that is the cause the operator can act on (UPD-USB-1, A-1746).
func noFilesystem(dev string, errs map[string]error) string {
	msg := fmt.Sprintf("%s has no filesystem this box reads (FAT: %v; ISO 9660: %v)", dev, errs["vfat"], errs["iso9660"])
	if e := errs["iso9660"]; e != nil && strings.Contains(e.Error(), "No such device") {
		msg += ". A FAT stick is read; a disc (ISO 9660) is read only when its driver was loaded at boot, which needs preload-modules=all in /system/settings and a restart"
	}
	return msg
}

func listDir(dir string) ([]File, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := []File{}
	for _, e := range ents {
		if !nameRe.MatchString(e.Name()) || !e.Type().IsRegular() {
			continue
		}
		fi, err := e.Info()
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		files = append(files, File{e.Name(), fi.Size()})
	}
	return files, nil
}

// List reads every candidate volume. A volume that can't be read is listed with why.
func (s *Scanner) List(ctx context.Context) ([]Volume, error) {
	cands, err := s.Candidates()
	if err != nil {
		return nil, err
	}
	if len(cands) == 0 {
		return nil, fail("no USB volume: nothing removable is attached")
	}
	var out []Volume
	for _, dev := range cands {
		v := Volume{Dev: dev, Files: []File{}}
		err := s.withVolume(ctx, dev, func(fs, dir string) error {
			v.FS = fs
			files, err := listDir(dir)
			v.Files = files
			return err
		})
		if err != nil {
			v.Error = err.Error()
		}
		out = append(out, v)
	}
	return out, nil
}

// Copy takes name off dev into dest, which must not exist, never more than max bytes. dev must be one
// of the candidates, so a device that is not removable cannot be mounted by naming it.
func (s *Scanner) Copy(ctx context.Context, dev, name, dest string, max int64) (int64, error) {
	if !devRe.MatchString(dev) {
		return 0, fail("%q isn't a device name", dev)
	}
	if !nameRe.MatchString(name) {
		return 0, fail("%q isn't a release file's name", name)
	}
	cands, err := s.Candidates()
	if err != nil {
		return 0, err
	}
	ok := false
	for _, c := range cands {
		ok = ok || c == dev
	}
	if !ok {
		return 0, fail("no USB volume %s: scan-usb lists them", dev)
	}
	var n int64
	err = s.withVolume(ctx, dev, func(_, dir string) error {
		src := filepath.Join(dir, name)
		fi, err := os.Lstat(src)
		if err != nil {
			return fail("%s isn't on %s", name, dev)
		}
		if !fi.Mode().IsRegular() {
			return fail("%s on %s isn't a regular file", name, dev)
		}
		if fi.Size() > max {
			return fail("%s is %d bytes, over the %d the staging area holds", name, fi.Size(), max)
		}
		beforeOpen(src)
		in, err := openNoFollow(src)
		if err != nil {
			return fail("%s: %v", name, err)
		}
		defer in.Close()
		// What was opened is what is checked: the descriptor, not the name Lstat saw.
		if ifi, err := in.Stat(); err != nil || !ifi.Mode().IsRegular() || ifi.Size() > max {
			return fail("%s on %s isn't a regular file of a size the staging area holds", name, dev)
		}
		out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fail("%s is staged already: remove it first", filepath.Base(dest))
			}
			return fail("%v", err)
		}
		n, err = io.Copy(out, io.LimitReader(in, max+1))
		cerr := out.Close()
		if err == nil && n > max {
			err = fail("%s grew past %d bytes while it was read", name, max)
		}
		if err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(dest)
		}
		return err
	})
	return n, err
}

// beforeOpen is a seam for the tests: what a volume that answers differently between the check and the open
// does, which the open must not follow.
var beforeOpen = func(string) {}
