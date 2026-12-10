package shell

import (
	"fmt"
	"path/filepath"
	"regexp"
)

// HomeBase is where root shells' homes are: /system/shell's and the rescue shell's. It's under
// /run, which is root's and gone at the next boot, so history doesn't outlive one (A-139), and
// never /tmp, where any account can make a name first and leave a .bash_profile in it for root's
// login shell to read (A-807).
const HomeBase = "/run/flintwall/shell"

var homeNameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)

// PrepareHome makes, or takes again, the home called name under base, for a root shell, and
// returns its path. base is made if it's missing. base and its parent must be real directories,
// this process's own, that nobody else can write, and the home must be one nobody else can even
// read. Anything else, such as a link or a directory someone else made, is refused, never used.
func PrepareHome(base, name string) (string, error) {
	if !homeNameRe.MatchString(name) {
		return "", fmt.Errorf("%q can't name a home", name)
	}
	if err := ownDir(filepath.Dir(base), 0o022); err != nil {
		return "", err
	}
	if err := makeOwnDir(base, 0o022); err != nil {
		return "", err
	}
	home := filepath.Join(base, name)
	if err := makeOwnDir(home, 0o077); err != nil {
		return "", err
	}
	return home, nil
}

// CheckUserHome checks that the home called name under base is the user's own, owned by uid, before a
// terminal runs with it as HOME (A-3510). base must be a real directory, this process's own, that nobody
// else can write, and the home a real directory (not a link) that uid owns and nobody else can even read.
// It returns the home's path, or says why the home can't be used. It makes nothing: the accounts
// reconcile makes users' homes.
func CheckUserHome(base, name string, uid int) (string, error) { return checkUserHome(base, name, uid) }
