package manager

import (
	"slices"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/container/spec"
)

// sweepHost is a fake host that also clears leftover namespace files, and keeps the question it was asked.
type sweepHost struct {
	*fakeHost
	files   []string // ids that have a leftover file
	removed []string
	asked   int
}

func (h *sweepHost) Sweep(keep func(id string) bool) (removed, bound []string, err error) {
	h.asked++
	for _, id := range h.files {
		if !keep(id) {
			h.removed = append(h.removed, id)
			removed = append(removed, "/run/netns/fw-"+id)
		}
	}
	return removed, nil, nil
}

// As the manager starts, leftovers of a killed manager for containers nobody holds are cleared (NETRUN-1):
// a container in the config and one with a shim still running are held, so their files are not.
// Controls: the held ones are asked about and kept; the sweep happens once.
func TestStartClearsLeftoversOfContainersNobodyHolds(t *testing.T) {
	fh := &fakeHost{images: map[string]bool{dig: true}, running: map[string]time.Time{"id-live": time.Now()}, fail: map[string]error{}}
	h := &sweepHost{fakeHost: fh, files: []string{"id-web", "id-live", "id-gone", "id-older"}}
	c := &clock{t: time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)}
	m := New(h, c.now)
	m.SyncHealth, m.SyncPrepare = true, true
	var logged []string
	m.Log = func(f string, a ...any) { logged = append(logged, f) }
	// id-live is not in the config: only its running shim holds it.
	m.Apply([]spec.Container{ctSpec("web", false)}, true)
	if !slices.Equal(h.removed, []string{"id-gone", "id-older"}) {
		t.Fatalf("removed %v: want the two nobody holds, and not the one in the config or the one still running", h.removed)
	}
	m.Apply([]spec.Container{ctSpec("web", false)}, false)
	if h.asked != 1 {
		t.Fatalf("the sweep ran %d times, want once at start", h.asked)
	}
	said := 0
	for _, l := range logged {
		if l == "removed %s, left by a manager that was killed, for a container that is no longer held" {
			said++
		}
	}
	if said != 2 {
		t.Fatalf("the manager said %d removals, want 2", said)
	}
}

// A host that cannot sweep is no reason to stop (the control for the interface being optional).
func TestStartWithAHostThatCannotSweep(t *testing.T) {
	m, h, _ := setup()
	m.Apply([]spec.Container{ctSpec("solo", false)}, true)
	if got := h.take(); got != "prepare solo, attach solo, spawn solo" {
		t.Fatalf("%s", got)
	}
}
