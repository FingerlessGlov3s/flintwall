//go:build unix

package login

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The keys helper runs as AuthorizedKeysCommandUser, in the helpers' group, and reads lockouts
// from the state file. So the state file is readable by the group the cache's readable half
// has, or every key login would fail closed once a helper had written it (A-417). The secrets,
// the control, stay root's alone.
func TestStateReadableByHelpers(t *testing.T) {
	dir := t.TempDir()
	gid := os.Getgid()
	if gid == 0 {
		gid = 65534 // root may give any group, and a test as root shouldn't use root's
	}
	if err := Write(dir, Users{}, Secrets{}, gid); err != nil {
		t.Fatal(err)
	}
	if err := UpdateState(dir, func(s *State) error {
		s.LastLogin["alice"] = LastLogin{Time: time.Now(), Channel: ChannelSSH}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{StateFile: 0o640, UsersFile: 0o640, SecretsFile: 0o600} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", name, fi.Mode().Perm(), want)
		}
		if want == 0o640 && int(fi.Sys().(*syscall.Stat_t).Gid) != gid {
			t.Errorf("%s: group %d, want the helpers' %d", name, fi.Sys().(*syscall.Stat_t).Gid, gid)
		}
	}
}
