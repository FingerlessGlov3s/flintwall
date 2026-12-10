package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"flintwall.org/flintwall/internal/login"
)

// Off Linux there's no /proc to name a process by its start time, so the password mark and the
// session record are kept in memory for the tests, by directory and pid, with the same rule as
// the real ones: a mark is refused where the session directory isn't a directory.
func TestMain(m *testing.M) {
	if runtime.GOOS != "linux" {
		var mu sync.Mutex
		marks := map[string]bool{}
		key := func(dir string, pid int) string { return fmt.Sprintf("%s|%d", dir, pid) }
		markPassword = func(dir string, pid int) error {
			if fi, err := os.Stat(filepath.Join(dir, login.SessionsDir)); err == nil && !fi.IsDir() {
				return errors.New("not a directory")
			}
			mu.Lock()
			defer mu.Unlock()
			marks[key(dir, pid)] = true
			return nil
		}
		takePasswordMark = func(dir string, pid int) (bool, error) {
			mu.Lock()
			defer mu.Unlock()
			ok := marks[key(dir, pid)]
			delete(marks, key(dir, pid))
			return ok, nil
		}
		writeSessionRecord = func(string, int, login.SessionRecord) error { return nil }
	}
	os.Exit(m.Run())
}
