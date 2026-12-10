//go:build !unix

package login

import (
	"fmt"
	"os"
	"sync"
)

// The helpers only run on Linux. Elsewhere, for unit tests, a process-wide mutex stands in
// for the file lock and ownership isn't changed.

var stateMu sync.Mutex

func chownGroup(*os.File, int) error { return nil }

func fileGroup(string) int { return -1 }

func syncDir(string) error { return nil }

func lockDir(string) (func(), error) {
	stateMu.Lock()
	return stateMu.Unlock, nil
}

func privateDir(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s isn't a directory", path)
	}
	return nil
}
