//go:build unix

package accounts

import (
	"os"
	"path/filepath"
)

// makeHome makes a user's home, for their CLI history, owned by them and closed to others. The
// directory holding the homes is root's, and others may pass through it, or no user could reach
// their own: sshd then refuses to chdir, and the CLI has no history (A-464).
func makeHome(dir string, uid, gid int, chown func(string, int, int) error) error {
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	if fi, err := os.Stat(parent); err == nil && fi.Mode().Perm()&0o011 != 0o011 {
		if err := os.Chmod(parent, fi.Mode().Perm()|0o011); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if chown == nil {
		chown = os.Chown
	}
	return chown(dir, uid, gid)
}
