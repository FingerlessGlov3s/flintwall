//go:build linux

package shell

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// makeOwnDir makes a directory with os.Mkdir, mode 0700, which never follows a link, and then
// checks what's there, whether made now or found: a real directory, this process's own, with none
// of the mode bits in deny.
func makeOwnDir(path string, deny fs.FileMode) error {
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return ownDir(path, deny)
}

func ownDir(path string, deny fs.FileMode) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("refused: %s is a link", path)
	case !fi.IsDir():
		return fmt.Errorf("refused: %s isn't a directory", path)
	case !ok:
		return fmt.Errorf("refused: %s has no owner to check", path)
	case int(st.Uid) != os.Geteuid():
		return fmt.Errorf("refused: %s belongs to uid %d, not this process's", path, st.Uid)
	case fi.Mode().Perm()&deny != 0:
		return fmt.Errorf("refused: %s is open to others, mode %o", path, fi.Mode().Perm())
	}
	return nil
}

// checkUserHome is CheckUserHome on Linux.
func checkUserHome(base, name string, uid int) (string, error) {
	if !homeNameRe.MatchString(name) {
		return "", fmt.Errorf("%q can't name a home", name)
	}
	// The base is root's own and nobody else can write it, so no other account can swap a home for a link.
	if err := ownDir(base, 0o022); err != nil {
		return "", err
	}
	home := filepath.Join(base, name)
	fi, err := os.Lstat(home)
	if err != nil {
		return "", err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		return "", fmt.Errorf("refused: %s is a link", home)
	case !fi.IsDir():
		return "", fmt.Errorf("refused: %s isn't a directory", home)
	case !ok:
		return "", fmt.Errorf("refused: %s has no owner to check", home)
	case int(st.Uid) != uid:
		return "", fmt.Errorf("refused: %s belongs to uid %d, not the user's %d", home, st.Uid, uid)
	case fi.Mode().Perm()&0o077 != 0:
		return "", fmt.Errorf("refused: %s is open to others, mode %o", home, fi.Mode().Perm())
	}
	return home, nil
}
