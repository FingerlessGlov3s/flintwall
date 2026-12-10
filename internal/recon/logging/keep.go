package logging

import (
	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/safefs"
)

// maxKept is the most of a kept config the core reads back: far over any, which is a few KiB.
const maxKept = 4 << 20

// keep writes logd's config where logd keeps it, owned by whoever owns that directory, which is
// logd's user on a box, so logd can read it. That user can write in the directory, so the file is
// written whole by a fresh name, its owner set on the descriptor, and renamed over the kept one: a
// link planted at either name is never followed (A-1964).
func keep(path string, cfg logd.Config) error {
	b, err := cfg.Kept()
	if err != nil {
		return err
	}
	uid, gid, err := dirOwner(dirOf(path))
	if err != nil {
		return err
	}
	return safefs.WriteFile(path, b, 0o600, uid, gid)
}

// readKept reads the kept config: a regular file, not a link or a FIFO, of a bounded size.
func readKept(path string) (logd.Config, bool, error) {
	b, err := safefs.ReadFile(path, maxKept)
	return logd.ParseConfig(b, err)
}
