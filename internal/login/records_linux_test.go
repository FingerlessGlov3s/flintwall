//go:build linux

package login

import (
	"os"
	"path/filepath"
	"testing"
)

// /proc/PID/stat is read for the parent and start time, and the session record's directory is
// refused if it's a link someone left in its place (A-806). The test's own process and its
// parent are the control.
func TestSessionRecordOnLinux(t *testing.T) {
	ppid, start, err := procStat(os.Getpid())
	if err != nil || ppid != os.Getppid() || start == 0 {
		t.Fatalf("procStat of this process: %d %d %v", ppid, start, err)
	}
	dir := t.TempDir()
	if err := WriteSessionRecord(dir, os.Getppid(), SessionRecord{User: "alice", Method: MethodPublicKey}); err != nil {
		t.Fatal(err)
	}
	if r, ok := FindSessionRecord(dir, os.Getpid(), "alice"); !ok || r.PID != os.Getppid() {
		t.Fatalf("control: %+v %v", r, ok)
	}
	planted := t.TempDir()
	other := t.TempDir()
	if err := os.Symlink(other, filepath.Join(planted, SessionsDir)); err != nil {
		t.Fatal(err)
	}
	if err := WriteSessionRecord(planted, os.Getppid(), SessionRecord{User: "alice", Method: MethodPublicKey}); err == nil {
		t.Error("a session record was written through a link")
	}
	if err := os.Chmod(filepath.Join(dir, SessionsDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteSessionRecord(dir, os.Getppid(), SessionRecord{User: "alice", Method: MethodPublicKey}); err == nil {
		t.Error("a session record was written into a directory others can read")
	}
}
