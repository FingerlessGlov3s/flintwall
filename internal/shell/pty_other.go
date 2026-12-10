//go:build !linux

package shell

import (
	"os"
	"os/exec"
)

// Start has no pseudo-terminals to start a shell on, off Linux.
func Start(Options) (*Proc, error) { return nil, ErrUnsupported }

func resize(*os.File, int, int) error { return ErrUnsupported }

func hangup(*exec.Cmd) {}

func kill(*exec.Cmd) {}

// ownGroup has no process groups to use off Linux: the context kills the shell alone.
func ownGroup(*exec.Cmd) {}
