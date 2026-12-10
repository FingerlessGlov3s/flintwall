package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// wizardLockDir is what the first console to answer takes: mkdir is atomic, so the other console
// is told rather than raced for the disk.
const wizardLockDir = "/run/flintwall/wizard.lock"

// procRoot is where a process's directory is looked for; a test points it elsewhere.
var procRoot = "/proc"

// takeWizardLock makes the lock and records who holds it. held is false when another process has it.
func takeWizardLock(dir string) (release func(), held bool, err error) {
	if err := os.Mkdir(dir, 0o755); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	_ = os.WriteFile(filepath.Join(dir, "pid"), []byte(strconv.Itoa(os.Getpid())), 0o644)
	return func() { _ = os.RemoveAll(dir) }, true, nil
}

// waitWizardLock returns when the lock is gone, or its holder is: a console whose wizard was killed
// leaves the lock behind, and the other console must not wait on it for ever. A lock
// whose holder can't be read is taken to be held.
func waitWizardLock(dir string, poll time.Duration) {
	for {
		time.Sleep(poll)
		if _, err := os.Stat(dir); err != nil {
			return
		}
		b, err := os.ReadFile(filepath.Join(dir, "pid"))
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || pid <= 0 {
			continue
		}
		if _, err := os.Stat(filepath.Join(procRoot, strconv.Itoa(pid))); err != nil {
			_ = os.RemoveAll(dir)
			return
		}
	}
}
