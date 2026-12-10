//go:build !unix

package proc

import "errors"

func alive(int) bool { return false }

func signal(int, string) error { return errors.New("proc: needs a Unix system") }
