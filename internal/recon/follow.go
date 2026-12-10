package recon

import (
	"context"

	"flintwall.org/flintwall/internal/logd"
)

// LogFollower is a subsystem that follows the log as it is written: the logging subsystem, through logd's follow.
// The status push's live tails use it, one follow per filter for every page (A-4736).
type LogFollower interface {
	FollowLog(ctx context.Context, f logd.Filter, each func(logd.Entry), lost func(uint64)) error
	// CanFollow says whether its client can follow at all (a test's stand-in may not).
	CanFollow() bool
}

// LogFollower is the subsystem that follows the log, or nil when there is none (no logd).
func (g *Graph) LogFollower() LogFollower {
	if g == nil {
		return nil
	}
	for _, s := range g.order {
		if lf, ok := s.(LogFollower); ok && lf.CanFollow() {
			return lf
		}
	}
	return nil
}

// RecordFollower is a subsystem that follows the connection log as its records are made: the firewall. The History's
// live tail uses it beside the log's follow (A-4805). each is given each new record as /firewall/connection-log
// writes it (a denied attempt still being counted comes again with its count); lost is told of records it could not
// keep up with.
type RecordFollower interface {
	FollowRecords(ctx context.Context, each func(map[string]any), lost func(uint64)) error
}

// RecordFollower is the subsystem that follows the connection log, or nil.
func (g *Graph) RecordFollower() RecordFollower {
	if g == nil {
		return nil
	}
	for _, s := range g.order {
		if rf, ok := s.(RecordFollower); ok {
			return rf
		}
	}
	return nil
}
