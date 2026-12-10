//go:build !linux

package main

import (
	"context"
	"os/exec"
	"time"
)

// runGroup is the Linux one without process groups, for a development machine.
func runGroup(ctx context.Context, cmd *exec.Cmd) error {
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			cmd.Process.Kill()
		case <-done:
		}
	}()
	err := cmd.Wait()
	close(done)
	return err
}
