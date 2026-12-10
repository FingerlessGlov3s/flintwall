//go:build !linux

package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/netdev"
)

func runWatcher(context.Context, *commit.Engine, *netdev.Kernel, *slog.Logger, time.Duration) error {
	return errors.New("the state watcher needs Linux")
}
