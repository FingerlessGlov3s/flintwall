//go:build linux

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

type fakeTTY struct {
	uid, gid int
	mode     fs.FileMode
	failOwn  bool
}

func (f *fakeTTY) Chown(uid, gid int) error {
	if f.failOwn {
		return errors.New("operation not permitted")
	}
	f.uid, f.gid = uid, gid
	return nil
}
func (f *fakeTTY) Chmod(m fs.FileMode) error { f.mode = m; return nil }

// The console login takes the terminal back from the last user before it asks anything,
// as login(1) does at logout, since startShell hands it over and then becomes the shell and can't.
// The control is the same call on a terminal that was already root's.
func TestResetTTYTakesTheTerminalBack(t *testing.T) {
	left := &fakeTTY{uid: 1001, gid: 1001, mode: 0o620}
	if err := resetTTY(left, 5); err != nil {
		t.Fatal(err)
	}
	if left.uid != 0 || left.gid != 5 || left.mode != 0o620 {
		t.Errorf("after reset: uid %d gid %d mode %o", left.uid, left.gid, left.mode)
	}
	mine := &fakeTTY{uid: 0, gid: 5, mode: 0o620}
	if err := resetTTY(mine, 5); err != nil || *mine != (fakeTTY{gid: 5, mode: 0o620}) {
		t.Errorf("control: %v %+v", err, *mine)
	}
	if err := resetTTY(&fakeTTY{failOwn: true}, 5); err == nil {
		t.Error("a failed chown wasn't reported")
	}
}

// The same on a real file: a mode left wide open is closed again.
func TestResetTTYMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tty")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Chmod(0o666); err != nil {
		t.Fatal(err)
	}
	// Chown to root fails without privilege; the mode is still set.
	_ = resetTTY(f, os.Getgid())
	st, _ := f.Stat()
	if st.Mode().Perm() != 0o620 {
		t.Errorf("mode %o", st.Mode().Perm())
	}
}
