// Package store holds everything flintwalld keeps on disk: the commit log,
// candidates, the managed layer, the identity allocator, secrets and the audit log.
//
// Everything is plain JSON in plain files, so it can be read from a rescue shell
// with no tooling, which matters most when things are broken. Every write is an
// fsync plus an atomic rename: after a crash a file holds either the old contents
// or the new, never a mix.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

const tempPrefix = ".tmp-"

// WriteAtomic replaces a file so that a crash leaves either version. It syncs the
// new file before the rename, and the directory after: without the first, a power
// cut can leave the new name on empty data, and without the second, it can bring
// the old name back.
func WriteAtomic(path string, data []byte, perm fs.FileMode) error {
	return writeVia(path, data, perm, rename)
}

// WriteNew writes a file as WriteAtomic does, but only where there is none: the new file is
// hard-linked into place, which fails on a name that is taken. That is an error matching
// fs.ErrExist, and the file under the name is left as it was.
func WriteNew(path string, data []byte, perm fs.FileMode) error {
	err := writeVia(path, data, perm, os.Link)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s is there already, and is not replaced: %w", filepath.Base(path), fs.ErrExist)
	}
	return err
}

func writeVia(path string, data []byte, perm fs.FileMode, place func(from, to string) error) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, tempPrefix+"*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // a no-op once renamed, and the spare name once linked
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Chmod(name, perm); err != nil {
		return err
	}
	if err := place(name, path); err != nil {
		return err
	}
	return syncDir(dir)
}

func rename(from, to string) error {
	err := os.Rename(from, to)
	if runtime.GOOS != "windows" {
		return err
	}
	// Windows refuses to replace a file that's briefly open elsewhere, such as by
	// a virus scanner. Only development runs here, so a short retry is enough.
	for i := 0; err != nil && i < 40; i++ {
		time.Sleep(25 * time.Millisecond)
		err = os.Rename(from, to)
	}
	return err
}

// syncDir is a variable so a test can make the directory sync fail.
var syncDir = syncDirOS

func syncDirOS(dir string) error {
	if runtime.GOOS == "windows" {
		return nil // directories can't be synced there, and it's not a target
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Dir is a directory of small JSON state files, each replaced atomically.
type Dir struct{ path string }

// OpenDir creates the directory if needed, and removes temporary files left by a
// crash, which never held anything that was reported as written.
func OpenDir(path string) (*Dir, error) {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), tempPrefix) {
			if err := os.Remove(filepath.Join(path, e.Name())); err != nil {
				return nil, err
			}
		}
	}
	return &Dir{path: path}, nil
}

// Path returns the directory's location.
func (d *Dir) Path() string { return d.path }

// Save writes v as canonical JSON.
func (d *Dir) Save(name string, v any) error {
	data, err := schema.Encode(v)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return WriteAtomic(filepath.Join(d.path, name), data, 0o600)
}

// Load reads a file into v, and reports whether it existed. Unknown keys are an
// error here as everywhere: a state file the code doesn't fully understand can't
// be trusted to mean what it appears to.
func (d *Dir) Load(name string, v any) (bool, error) {
	data, err := os.ReadFile(filepath.Join(d.path, name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		// A newer format may add keys, which is why this refused them: say it is newer, not damaged.
		var head struct {
			Format int `json:"format"`
		}
		if json.Unmarshal(data, &head) == nil {
			if ferr := CheckFormat(filepath.Join(d.path, name), head.Format, maxFormat); ferr != nil {
				return false, ferr
			}
		}
		return false, fmt.Errorf("%s: %w", filepath.Join(d.path, name), err)
	}
	return true, nil
}

// Remove deletes a file, which is fine if it's already gone.
func (d *Dir) Remove(name string) error {
	err := os.Remove(filepath.Join(d.path, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncDir(d.path)
}

// List returns the names of files in the directory, sorted.
func (d *Dir) List() ([]string, error) {
	entries, err := os.ReadDir(d.path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && !strings.HasPrefix(e.Name(), tempPrefix) {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}
