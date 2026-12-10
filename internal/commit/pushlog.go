package commit

import (
	"context"

	"flintwall.org/flintwall/internal/logd"
)

// logFollow is how the status push follows the log: the logging subsystem's follow of logd, or nil when the box
// has no logd (a development core, most tests), where a page's tail reads the log by itself.
func (e *Engine) logFollow() LogFollowFunc {
	if e == nil || e.graph == nil {
		return nil
	}
	lf := e.graph.LogFollower()
	if lf == nil {
		return nil
	}
	return func(ctx context.Context, f logd.Filter, each func(logd.Entry), lost func(uint64)) error {
		return lf.FollowLog(ctx, f, each, lost)
	}
}
