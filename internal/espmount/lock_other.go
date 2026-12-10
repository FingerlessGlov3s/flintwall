//go:build !linux

package espmount

import "os"

// The box is Linux. Elsewhere, such as a developer's machine building the tools, there is no ESP to
// guard, and the lock is always free.
func tryLock(*os.File) (bool, error) { return true, nil }

func unlock(*os.File) {}
