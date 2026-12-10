package netdev

import (
	"errors"

	"golang.org/x/sys/unix"
)

// FlushBird removes every route BIRD wrote, protocol 12, from every table: when BIRD stops on
// purpose, or died and its sessions didn't come back in time (A-360), so static fallbacks forward.
func FlushBird() (int, error) {
	routes, err := listRoutesNow()
	if err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for i := range routes {
		if routes[i].Proto != protoBird {
			continue
		}
		if err := removeRoute(routes[i]); err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, err)
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}

// FlushBirdTables removes the routes BIRD wrote, protocol 12, from these kernel tables only: a table
// BIRD no longer has a kernel protocol for. Its protocols persist their routes (so a restart keeps
// forwarding), which means a table that leaves the config would keep what BIRD had put in it
// (BGP-TABLE-1).
func FlushBirdTables(tables []uint32) (int, error) {
	routes, err := listRoutesNow()
	if err != nil {
		return 0, err
	}
	want := map[uint32]bool{}
	for _, t := range tables {
		want[t] = true
	}
	n := 0
	var errs []error
	for i := range routes {
		if routes[i].Proto != protoBird || !want[routes[i].Table] {
			continue
		}
		if err := removeRoute(routes[i]); err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, err)
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}
