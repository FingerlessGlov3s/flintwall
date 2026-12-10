// Package state is the state watcher: it follows the kernel's events, and asks the engine
// to reconcile when something changed outside a commit. Status isn't kept here: it's read
// from the kernel when asked for.
package state

import (
	"context"
	"log/slog"
	"time"

	"flintwall.org/flintwall/internal/commit"
)

// Source is what the watcher needs from the reconciler's kernel side.
type Source interface {
	// Subscribe sends a word on ch for each kernel change, until ctx ends. It returns
	// when the subscription is up, so nothing that happens after is missed.
	Subscribe(ctx context.Context, ch chan<- Change) error
	// Tick is called once a second. It's where the rate sampler and the WireGuard endpoint
	// refresh live, and it returns anything worth logging.
	Tick(ctx context.Context) (notes []string, changed bool)
}

// Change is one kernel event.
type Change struct {
	What string
	// Carrier is set when a link's carrier moved, which is worth logging by itself.
	Carrier string
	// Note is a change worth a line at info level, such as a health check's change of state, which is
	// the plan working and no warning.
	Note string
	// Event names something for the event bus, such as a check changing state.
	Event, Detail string
}

// Options configures the watcher.
type Options struct {
	Debounce time.Duration // how long to let a burst of events settle. Default 200ms
	Interval time.Duration // the periodic pass, which repairs what no event told of. Default 30s
}

// Run watches until ctx ends. Any event, and the timer, lead to one reconcile pass, which
// does nothing when nothing differs: that's the common case, as a commit's own changes
// produce events too.
func Run(ctx context.Context, e *commit.Engine, src Source, log *slog.Logger, o Options) error {
	if o.Debounce == 0 {
		o.Debounce = 200 * time.Millisecond
	}
	if o.Interval == 0 {
		o.Interval = 30 * time.Second
	}
	changes := make(chan Change, 256)
	if err := src.Subscribe(ctx, changes); err != nil {
		return err
	}
	sub, stop := e.Subscribe()
	defer stop()

	pass := func(cause string) {
		if res, err := e.Reconcile(ctx, cause); err != nil {
			if ctx.Err() == nil {
				log.Error("reconcile", "cause", cause, "error", err)
			}
		} else if len(res.Ops) > 0 {
			log.Info("reconcile", "cause", cause, "ops", len(res.Ops))
		}
	}
	pass("start")

	periodic := time.NewTicker(o.Interval)
	defer periodic.Stop()
	second := time.NewTicker(time.Second)
	defer second.Stop()
	var settle <-chan time.Time
	cause := ""
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case c := <-changes:
			if c.Carrier != "" {
				log.Warn("link", "change", c.Carrier)
			}
			if c.Note != "" {
				log.Info("check", "change", c.Note)
			}
			if c.Event != "" {
				e.Publish(c.Event, c.Detail)
			}
			if settle == nil {
				cause = c.What
				settle = time.After(o.Debounce)
			}
		case ev := <-sub.C:
			// A commit that just applied may have changed what alerts apply.
			if ev.Kind == "commit.applied" && settle == nil {
				cause = "commit"
				settle = time.After(o.Debounce)
			}
		case <-settle:
			settle = nil
			pass(cause)
		case <-periodic.C:
			pass("periodic")
		case <-second.C:
			notes, changed := src.Tick(ctx)
			for _, n := range notes {
				log.Info("watcher", "note", n)
			}
			if changed && settle == nil {
				cause = "tick"
				settle = time.After(o.Debounce)
			}
		}
	}
}
