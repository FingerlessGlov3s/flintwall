package main

import "flintwall.org/flintwall/internal/logd"

// logReadPool is how many log reads may run at once, each on a connection of its own: one user's slow
// searches no longer hold up everyone's, up to this many. logd answers many connections.
const logReadPool = 4

// readClient is the client the core's log reads go through.
func readClient(socket string) *logd.Client {
	c := logd.NewClient(socket)
	c.Pool = logReadPool
	return c
}
