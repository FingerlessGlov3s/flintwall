package payload

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// DirTarget extracts into a directory that's empty to start with, such as a new boot environment
// mounted read-write. Release files go to ReleaseTo, which must exist.
type DirTarget struct {
	Root      string
	ReleaseTo string
	// Chown gives a path to its owner from the list, as a link itself. Nil is os.Lchown. A test that unpacks
	// a release as an unprivileged user stands in for it; the updater leaves it nil.
	Chown func(path string, uid, gid int) error
}

func (d *DirTarget) full(p string) string { return filepath.Join(d.Root, filepath.FromSlash(p)) }

// CheckEmpty refuses a root that holds anything, so nothing already there can be mistaken for
// the release's.
func (d *DirTarget) CheckEmpty() error {
	ents, err := os.ReadDir(d.Root)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.Name() != "lost+found" {
			return fmt.Errorf("%s isn't empty: it holds %s", d.Root, e.Name())
		}
	}
	return nil
}

// Mkdir implements Target.
func (d *DirTarget) Mkdir(p string, e Entry) error { return os.Mkdir(d.full(p), 0o700) }

// Create implements Target. The file is new: one already there is an error, never replaced.
func (d *DirTarget) Create(p string, e Entry) (io.WriteCloser, error) {
	return os.OpenFile(d.full(p), os.O_WRONLY|os.O_CREATE|os.O_EXCL|oNoFollow, 0o600)
}

// Symlink implements Target.
func (d *DirTarget) Symlink(p string, e Entry) error { return os.Symlink(e.Target, d.full(p)) }

// Hardlink implements Target.
func (d *DirTarget) Hardlink(p string, e Entry) error { return os.Link(d.full(e.Target), d.full(p)) }

// Mknod implements Target.
func (d *DirTarget) Mknod(p string, e Entry) error { return mknod(d.full(p), e) }

// Finish implements Target.
func (d *DirTarget) Finish(p string, e Entry) error { return finish(d.full(p), e, d.Chown) }

// Release implements Target.
func (d *DirTarget) Release(name string, e Entry) (io.WriteCloser, error) {
	if d.ReleaseTo == "" {
		return nil, errors.New("this extraction takes no release files")
	}
	return os.OpenFile(filepath.Join(d.ReleaseTo, name), os.O_WRONLY|os.O_CREATE|os.O_TRUNC|oNoFollow, 0o600)
}

// Problem is one difference Verify found.
type Problem struct {
	Path string
	What string
}

func (p Problem) String() string { return p.Path + ": " + p.What }

// Verify reads a tree back against its list: every entry there, with its type, mode, owner, size,
// target and capabilities, and nothing in the tree the list doesn't have. deep re-hashes every file
// (`/system/update verify deep=yes`). Directory times aren't compared, as making a directory's
// children moves its time.
func Verify(root string, list []Entry, deep bool) ([]Problem, error) {
	var out []Problem
	want := map[string]bool{}
	for _, e := range list {
		if strings.HasPrefix(e.Path, ReleaseDir) {
			continue
		}
		want[e.Path] = true
		for _, p := range checkOne(filepath.Join(root, filepath.FromSlash(e.Path)), e, deep) {
			out = append(out, Problem{e.Path, p})
		}
	}
	err := filepath.WalkDir(root, func(p string, de os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if !want[rel] {
			out = append(out, Problem{rel, "isn't in the release's file list"})
			if de.IsDir() {
				return filepath.SkipDir
			}
		}
		return nil
	})
	return out, err
}
