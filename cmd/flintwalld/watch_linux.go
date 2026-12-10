//go:build linux

package main

import (
	"context"
	"log/slog"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/netdev"
	"flintwall.org/flintwall/internal/state"
)

func runWatcher(ctx context.Context, e *commit.Engine, k *netdev.Kernel, log *slog.Logger, interval time.Duration) error {
	return state.Run(ctx, e, k, log, state.Options{Interval: interval})
}
