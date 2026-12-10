package box

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/update/trial"
)

// zpoolRunner answers the two zpool commands the probe asks, as a box with a mirror would.
func zpoolRunner(status, health string, listErr error) func(context.Context, string, ...string) (string, error) {
	return func(_ context.Context, name string, args ...string) (string, error) {
		if name != "zpool" || len(args) == 0 {
			return "", errors.New("unexpected command")
		}
		switch args[0] {
		case "status":
			return status, nil
		case "list":
			return health, listErr
		}
		return "", errors.New("unexpected zpool command")
	}
}

func TestReadPoolFillsTheHealthThePoolCheckCompares(t *testing.T) {
	degraded := "pool 'zroot' is degraded\n"
	pool, health := readPool(context.Background(), zpoolRunner(degraded, "DEGRADED\n", nil))
	if health != "DEGRADED" || pool != "pool 'zroot' is degraded" {
		t.Fatalf("degraded pool read as %q, %q", pool, health)
	}
	// The product's own path: the probe's readings reach the trial's decision. Acknowledged before: passes.
	r := trial.Readings{Pool: pool, PoolHealth: health, Mounted: map[string]bool{}}
	for _, m := range trial.Mounts {
		r.Mounted[m] = true
	}
	row := func(b trial.Before) trial.Result {
		for _, c := range trial.Evaluate(b, r) {
			if c.Name == "pool" {
				return c
			}
		}
		t.Fatal("no pool row")
		return trial.Result{}
	}
	if c := row(trial.Before{PoolDegraded: true}); c.Status != trial.Pass {
		t.Fatalf("an acknowledged degraded pool read by the probe: %+v", c)
	}
	// Control: the same reading without the acknowledgement is not a pass.
	if c := row(trial.Before{}); c.Status == trial.Pass {
		t.Fatalf("a degraded pool nobody acknowledged passed: %+v", c)
	}
	// Control: healthy reads healthy, and a failed zpool list leaves the health empty (no pass for a guess).
	pool, health = readPool(context.Background(), zpoolRunner("pool 'zroot' is healthy\n", "ONLINE\n", nil))
	if pool != "healthy" || health != "ONLINE" {
		t.Fatalf("healthy pool read as %q, %q", pool, health)
	}
	_, health = readPool(context.Background(), zpoolRunner(degraded, "", errors.New("no")))
	if health != "" {
		t.Fatalf("a failed list gave health %q", health)
	}
}
