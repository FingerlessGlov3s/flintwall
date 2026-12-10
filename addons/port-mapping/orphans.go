package main

import (
	"context"
	"fmt"

	"flintwall.org/flintwall/sdk/addon"
)

// reconcile withdraws the port map entries the box holds for this addon that no instance accounts for
// (A-2490): ones whose id was lost with the state file, or with an instance row removed while its
// withdraw was owed. It runs at start and after each event connection is made again, as the places
// an id could have been lost, and is retried while it fails.
//
// The box's list is read first and the instances' holdings after, so an entry published in between is
// not in the list, and one published before it is recorded by the time the holdings are read.
func (m *manager) reconcile(ctx context.Context) error {
	listed, err := m.c.Published(ctx, entryPath)
	if err != nil {
		return fmt.Errorf("listing the entries it has published: %w", err)
	}
	if len(listed) == 0 {
		return nil
	}
	held := map[string]bool{}
	m.mu.Lock()
	for _, r := range m.instances {
		for _, id := range r.in.Held() {
			held[id] = true
		}
	}
	m.mu.Unlock()
	n := 0
	for _, id := range listed {
		if held[id] {
			continue
		}
		// The first failure ends the pass: a box that is refusing refuses the rest, and each try
		// spends the write rate. The next pass starts again.
		if err := m.c.Withdraw(ctx, entryPath, id); err != nil {
			if e, ok := err.(*addon.Error); !ok || e.Status != 404 {
				return fmt.Errorf("withdrawing an entry no instance holds: %w", err)
			}
		}
		n++
	}
	if n > 0 {
		m.c.Log(ctx, "info", fmt.Sprintf("withdrew %d port map entries that no instance holds", n))
	}
	return nil
}
