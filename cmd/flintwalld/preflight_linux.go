//go:build linux

package main

import (
	"context"
	"os/exec"
	"syscall"
	"time"
)

// runGroup runs cmd in a process group of its own, killed whole at ctx's end, and once more when
// it has ended, so nothing it started outlives it.
func runGroup(ctx context.Context, cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return err
	}
	pgid := cmd.Process.Pid
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			syscall.Kill(-pgid, syscall.SIGKILL)
		case <-done:
		}
	}()
	err := cmd.Wait()
	close(done)
	syscall.Kill(-pgid, syscall.SIGKILL)
	return err
}
