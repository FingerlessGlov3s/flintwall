package trigger

import (
	"log/slog"
	"testing"

	tr "flintwall.org/flintwall/internal/trigger"
)

// A-5438: a trigger going to its first state is logged at info; every
// later change, and a hold for changing too often, stays a warning (the controls).
func TestATriggersFirstStateIsInfo(t *testing.T) {
	for _, c := range []struct {
		from, to tr.State
		want     slog.Level
	}{
		{tr.Unknown, tr.Active, slog.LevelInfo},
		{tr.Unknown, tr.Clear, slog.LevelInfo},
		{tr.Unknown, tr.PendingActivate, slog.LevelInfo},
		{tr.Unknown, tr.HeldByLimit, slog.LevelWarn},
		{tr.Clear, tr.Active, slog.LevelWarn},
		{tr.Active, tr.Clear, slog.LevelWarn},
		{tr.PendingActivate, tr.Active, slog.LevelWarn},
		{tr.Active, tr.HeldByLimit, slog.LevelWarn},
	} {
		if got := changeLevel(tr.Change{Trigger: "t1", From: c.from, To: c.to}); got != c.want {
			t.Errorf("%s to %s: %v, want %v", c.from, c.to, got, c.want)
		}
	}
}
