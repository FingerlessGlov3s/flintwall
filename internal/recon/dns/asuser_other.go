//go:build !linux

package dns

import (
	"bytes"
	"context"
	"os/exec"
)

// execAs runs the program as the caller: the resolver runs on Linux only.
func execAs(string) func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	return func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, name, args...)
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		return cmd.CombinedOutput()
	}
}
