//go:build !linux

package update

import (
	"context"
	"errors"
	"os/exec"
)

var errNotLinux = errors.New("the updater's user and its rules are Linux's")

// ExecAsUpdater is Linux's.
func ExecAsUpdater(context.Context, string, ...string) ([]byte, []byte, error) {
	return nil, nil, errNotLinux
}

// ExecNet is Linux's.
func ExecNet(context.Context, string, ...string) ([]byte, []byte, error) {
	return nil, nil, errNotLinux
}

// ExecNetStdin is Linux's.
func ExecNetStdin(context.Context, string, string, ...string) ([]byte, []byte, error) {
	return nil, nil, errNotLinux
}

// ErrUpdaterCgroup is a run refused because its control group could not be made (Linux's).
var ErrUpdaterCgroup = errors.New("the updater's run could not be given a control group of its own, so it was not run")

// SweepUpdaterRuns is Linux's: there is nothing to sweep elsewhere.
func SweepUpdaterRuns() (int, error) { return 0, nil }

// killWithChildren has nothing to do off Linux.
func killWithChildren(*exec.Cmd) {}
