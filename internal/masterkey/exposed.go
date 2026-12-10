package masterkey

import (
	"os"
)

// Exposed lists the key files (the key, the sealed key and the recovery copy) that someone other than
// root can read or write: a mode with any group or other bit, or on Linux an owner other than root
// (A-1495). The key is still used, as the box must come up, so this is for an alarm and not a refusal.
func (k *Keeper) Exposed() []string {
	return exposedFiles(k.o.Dir, k.expectedUID())
}

func (k *Keeper) expectedUID() int { return rootUID() }

func exposedFiles(dir string, uid int) []string {
	var out []string
	for _, name := range []string{KeyFileName, SealedFileName, RecoveryFileName} {
		fi, err := os.Stat(dir + string(os.PathSeparator) + name)
		if err != nil {
			continue
		}
		if fileExposed(fi, uid) {
			out = append(out, name)
		}
	}
	return out
}
