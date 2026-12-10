package run

import "sync"

// group is an addon's processes as one (A-719): every process in the manifest's processes list is
// started in the one cgroup, each by its own fw-addon-run with the same sandbox but its binary, and
// the addon is up while all are. The first to exit is the addon's exit, and its reason is the one
// told: the rest are killed with the cgroup, and the supervisor restarts them all together.
type group struct {
	mu     sync.Mutex
	left   int
	reason string
	killed bool
	kill   func()
}

func newGroup(n int, kill func()) *group { return &group{left: n, kill: kill} }

// exited records one process's end. The first kills the rest. It returns the group's reason, and
// true once every process has ended, when the addon's exit is told once.
func (g *group) exited(reason string) (string, bool) {
	g.mu.Lock()
	first := !g.killed
	if first {
		g.killed, g.reason = true, reason
	}
	g.left--
	done := g.left == 0
	kill := g.kill
	g.mu.Unlock()
	if first && !done && kill != nil {
		kill()
	}
	return g.reason, done
}
