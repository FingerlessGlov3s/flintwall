package main

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"sync"

	"flintwall.org/flintwall/internal/addon/apisock"
	"flintwall.org/flintwall/internal/addon/events"
	"flintwall.org/flintwall/internal/addon/supervisor"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/ipfam"
	tr "flintwall.org/flintwall/internal/trigger"
)

// attach makes the addons' sockets once the engine exists, with their event sources (stage 9 of
// the M9 plan). The sockets' server gives the engine its way to ask addons about commits and to
// run their actions.
func (a *addons) attach(ctx context.Context, e *commit.Engine) {
	s, err := apisock.New(e, a.runner, "/run/flintwall/addon", a.log)
	if err != nil {
		a.log.Error("the addons' API", "error", err)
		return
	}
	hub := events.NewHub()
	for name, src := range eventSources(e, &a.board) {
		hub.Source(name, src)
	}
	s.Events = hub
	s.Webhooks = webhookProxy{a}
	s.Running = func(name string) bool { return a.runner.Status(name).State == supervisor.Running }
	a.sockMu.Lock()
	a.sock = s
	a.sockMu.Unlock()

	// Anything on the engine's bus may change some event's state, so the streams look again. The
	// hub's timer covers what the bus isn't told of.
	sub, unsub := e.Subscribe()
	go func() {
		defer unsub()
		for {
			select {
			case <-ctx.Done():
				return
			case <-sub.C:
				hub.Poke()
			}
		}
	}()
}

// eventSources gives each event in manifest.Events its state now, from the kernel's views and the
// running config. system.ha.state is the box's HA role and its peer's, so an addon can stay passive on a
// standby; dhcp.lease covers the box's own DHCP and DHCPv6 servers.
func eventSources(e *commit.Engine, board *events.Board) map[string]events.Source {
	rows := func(ctx context.Context, path string) ([]map[string]any, error) {
		return e.ViewRows(ctx, commit.SystemReader, path, nil)
	}
	view := func(path string, key []string, keep ...string) events.Source {
		return viewSource(rows, path, key, keep...)
	}
	// An address or neighbour event is of both families, from both families' views (A-5212, A-5213).
	views := func(paths []string, key []string, keep ...string) events.Source {
		return func(ctx context.Context, addon string) (map[string]any, error) {
			out := map[string]any{}
			for _, p := range paths {
				items, err := viewSource(rows, p, key, keep...)(ctx, addon)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", p, err)
				}
				maps.Copy(out, items)
			}
			return out, nil
		}
	}
	leases := leaseSource(rows)
	var mu sync.Mutex
	var lastRev int
	var lastCfg *schema.Config
	var lastPaths []string
	applied := func(context.Context, string) (map[string]any, error) {
		mu.Lock()
		defer mu.Unlock()
		rev, cfg := e.Running()
		if rev != lastRev {
			lastPaths = nil
			if lastCfg != nil {
				seen := map[string]bool{}
				for _, d := range schema.Diff(e.Registry(), lastCfg, cfg) {
					if !seen[d.Path] {
						seen[d.Path] = true
						lastPaths = append(lastPaths, d.Path)
					}
				}
			}
			lastRev, lastCfg = rev, cfg
		}
		return map[string]any{"running": map[string]any{"revision": rev, "paths": lastPaths}}, nil
	}
	checks := checkSource(func() []string {
		_, cfg := e.Running()
		var names []string
		for _, r := range cfg.Rows("/routing/check") {
			names = append(names, r.Get("name").Str())
		}
		return names
	}, func(ctx context.Context, name string) (map[string]any, error) {
		return e.RowStatus(ctx, commit.SystemReader, "/routing/check", name)
	})
	haState := haSource(func(ctx context.Context) (map[string]any, error) {
		return e.RowStatus(ctx, commit.SystemReader, ha.StatusPath, "")
	})
	release := func(_ context.Context, addon string) (map[string]any, error) {
		out := map[string]any{}
		for _, c := range e.ClaimsOf(commit.AddonOwner(addon)) {
			out[c] = true
		}
		return out, nil
	}
	return map[string]events.Source{
		"commit.applied":      applied,
		"interface.state":     view("/interface", []string{"name"}, "type", "running", "disabled", "mtu"),
		"interface.address":   views(ipfam.AddressPaths, []string{"interface", "address"}, "family", "dynamic"),
		"routing.check.state": checks,
		"system.ha.state":     haState,
		"managed.release":     release,
		"dhcp.lease":          leases,
		"neighbor":            views(ipfam.NeighborPaths, []string{"interface", "address"}, "mac-address", "state", "family"),
		"trigger.addon-event": board.Source,
	}
}

// rowsFn reads a view's rows.
type rowsFn func(ctx context.Context, path string) ([]map[string]any, error)

// viewSource is an event's state from a view: a row's key fields join into its key, and the item
// keeps the key fields and keep.
func viewSource(rows rowsFn, path string, key []string, keep ...string) events.Source {
	return func(ctx context.Context, _ string) (map[string]any, error) {
		rs, err := rows(ctx, path)
		if err != nil {
			return nil, err
		}
		out := map[string]any{}
		for _, r := range rs {
			var k []string
			for _, f := range key {
				k = append(k, fmt.Sprint(r[f]))
			}
			item := map[string]any{}
			for _, f := range append(append([]string{}, key...), keep...) {
				if v, ok := r[f]; ok {
					item[f] = v
				}
			}
			out[strings.Join(k, " ")] = item
		}
		return out, nil
	}
}

// leaseSource is dhcp.lease: both servers' active leases. A view that fails is an error, not a
// family with no leases: an addon told every lease had ended would expire their mappings.
func leaseSource(rows rowsFn) events.Source {
	return func(ctx context.Context, addon string) (map[string]any, error) {
		out := map[string]any{}
		for _, p := range []string{"/ip/dhcp-server/active", "/ipv6/dhcp-server/active"} {
			items, err := viewSource(rows, p, []string{"address"}, "mac-address", "client-id", "host-name", "server", "interface", "expires-after")(ctx, addon)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			for k, v := range items {
				out[k] = v
			}
		}
		return out, nil
	}
}

// haSource is system.ha.state: the box's HA role, its configured role and its peer's state, as one item.
// A status that cannot be read is an error, not a box with no HA.
func haSource(status func(ctx context.Context) (map[string]any, error)) events.Source {
	return func(ctx context.Context, _ string) (map[string]any, error) {
		st, err := status(ctx)
		if err != nil {
			return nil, fmt.Errorf("the HA status: %w", err)
		}
		item := map[string]any{}
		for _, f := range []string{"role", "config-role", "peer-state", "peer-role"} {
			if v, ok := st[f]; ok {
				item[f] = v
			}
		}
		return map[string]any{"box": item}, nil
	}
}

// checkSource is routing.check.state: each configured check's state. A check whose status can't be
// read is an error, not a check that is gone.
func checkSource(names func() []string, status func(ctx context.Context, name string) (map[string]any, error)) events.Source {
	return func(ctx context.Context, _ string) (map[string]any, error) {
		out := map[string]any{}
		for _, name := range names() {
			st, err := status(ctx, name)
			if err != nil {
				return nil, fmt.Errorf("routing check %s: %w", name, err)
			}
			out[name] = map[string]any{"state": st["state"]}
		}
		return out, nil
	}
}

// webhookProxy reaches the trigger subsystem's queue whenever it exists, so the order the two are
// made in doesn't matter. With no queue, a notify is refused rather than lost.
type webhookProxy struct{ a *addons }

func (p webhookProxy) get() apisock.Webhooks {
	p.a.whMu.Lock()
	defer p.a.whMu.Unlock()
	return p.a.webhooks
}

func (p webhookProxy) Enqueue(d tr.Delivery) error {
	if w := p.get(); w != nil {
		return w.Enqueue(d)
	}
	return fmt.Errorf("the webhook queue isn't open")
}

func (p webhookProxy) Pending(key string) int {
	if w := p.get(); w != nil {
		return w.Pending(key)
	}
	return 0
}
