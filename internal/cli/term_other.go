//go:build !linux

package cli

import (
	"errors"
	"os"
)

// The interactive CLI runs on the box, which is Linux. Elsewhere it runs as it does with no
// terminal, which is what the tests use.

func makeRaw(*os.File) (func(), error) { return nil, errors.New("no terminal support here") }

// IsTerminal reports whether a file is a terminal: never, here.
func IsTerminal(*os.File) bool { return false }

func winSize(*os.File) (int, int) { return 0, 0 }

func isSerial(*os.File) bool { return false }
