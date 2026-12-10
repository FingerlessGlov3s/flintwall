//go:build !linux

package shell

import "io/fs"

// Root shells run on Linux only.
func makeOwnDir(string, fs.FileMode) error { return ErrUnsupported }

func ownDir(string, fs.FileMode) error { return ErrUnsupported }

func checkUserHome(string, string, int) (string, error) { return "", ErrUnsupported }
