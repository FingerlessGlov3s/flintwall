//go:build !linux

package fw

import (
	"errors"
	"fmt"
	"os"
)

// mapDatabase reads the whole file into memory: in memory, though not locked there, off Linux.
func mapDatabase(path string) (mem []byte, lockErr, err error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if fi.Size() <= 0 || fi.Size() > maxDatabaseBytes {
		return nil, nil, fmt.Errorf("%d bytes isn't a database's size", fi.Size())
	}
	mem, err = os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return mem, errors.New("locking needs Linux"), nil
}

func unmapDatabase([]byte) {}

// checkDatabaseFile refuses what isn't a regular file.
func checkDatabaseFile(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s isn't a regular file", path)
	}
	return nil
}

// readDatabaseFile reads a whole database file, a regular file of the size a database has.
func readDatabaseFile(path string) ([]byte, error) {
	if err := checkDatabaseFile(path); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err == nil && (len(b) == 0 || len(b) > maxDatabaseBytes) {
		return nil, fmt.Errorf("%d bytes isn't a database's size", len(b))
	}
	return b, err
}
