package box

import (
	"context"
	"strings"

	"flintwall.org/flintwall/internal/update/bootenv"
)

// readPool reads the pool for the trial: the wording of `zpool status -x` (what the pool check shows), and the
// pool's own state from `zpool list` (ONLINE, DEGRADED, FAULTED), which the check compares when an install
// acknowledged a degraded pool (the field was compared and nothing filled it).
func readPool(ctx context.Context, run bootenv.Runner) (pool, health string) {
	if out, err := run(ctx, "zpool", "status", "-x", bootenv.Pool); err == nil && strings.Contains(out, "is healthy") {
		pool = "healthy"
	} else {
		pool = strings.TrimSpace(strings.SplitN(out, "\n", 2)[0])
	}
	if out, err := run(ctx, "zpool", "list", "-H", "-o", "health", bootenv.Pool); err == nil {
		health = strings.TrimSpace(out)
	}
	return pool, health
}
