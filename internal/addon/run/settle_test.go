package run

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/addon/host"
	"flintwall.org/flintwall/internal/addon/supervisor"
	"flintwall.org/flintwall/internal/recon/addon"
)

// noZFS is a ZFS with nothing in it.
type noZFS struct{ root string }

func (noZFS) Create(string, map[string]string) error { return nil }
func (noZFS) Snapshot(string, string) error          { return nil }
func (noZFS) Rollback(string, string) error          { return nil }
func (noZFS) DestroySnapshot(string, string) error   { return nil }
func (noZFS) Destroy(string) error                   { return nil }
func (noZFS) Set(string, string, string) error       { return nil }
func (noZFS) Exists(string) bool                     { return false }
func (noZFS) HasSnapshot(string, string) bool        { return false }
func (z noZFS) Mountpoint(ds string) string          { return filepath.Join(z.root, ds) }

// A new addon's first start waits for the commit that asked for it to be over (Settle), so it
// reads that commit's config: started inside the apply, the lab's probe read the config from
// before it. Until Settle returns nothing is tried; after, the start is (here refused, as nothing
// is installed, which is the sign it was tried). Stopped while it waits, it never starts.
func TestFirstStartWaitsForTheCommit(t *testing.T) {
	dir := t.TempDir()
	h, err := host.Open(filepath.Join(dir, "state"), noZFS{dir}, host.Datasets{Pkg: "p", Data: "d"}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	r := New(Options{Host: h, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Settle: func(ctx context.Context) {
			select {
			case <-gate:
			case <-ctx.Done():
			}
		}})
	ctx := context.Background()
	if err := r.Run(ctx, "demo", addon.Want{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if st := r.Status("demo").State; st != supervisor.Stopped {
		t.Fatalf("before the commit is over: %s, want stopped", st)
	}
	if _, ok := r.Running()["demo"]; !ok {
		t.Fatal("the addon isn't kept while it waits, so the commit's verify would fail")
	}
	close(gate)
	deadline := time.Now().Add(5 * time.Second)
	for r.Status("demo").State != supervisor.Failed && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if st := r.Status("demo"); st.State != supervisor.Failed {
		t.Fatalf("after the commit: %+v, want a start tried (failed: not installed)", st)
	}

	// The control's other half: stopped before the commit is over, it's never tried.
	r2 := New(Options{Host: h, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Settle: func(ctx context.Context) { <-ctx.Done() }})
	r2.Run(ctx, "demo", addon.Want{})
	r2.Stop(ctx, "demo")
	if st := r2.Status("demo").State; st != supervisor.Stopped {
		t.Fatalf("stopped while waiting: %s", st)
	}
}

// A stopped addon's API socket is closed: the runner tells the core to close it when the
// addon is stopped, whether or not a process was ever kept for it, and not for an addon still
// running.
func TestStopClosesTheSocket(t *testing.T) {
	dir := t.TempDir()
	h, err := host.Open(filepath.Join(dir, "state"), noZFS{dir}, host.Datasets{Pkg: "p", Data: "d"}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var closed []string
	r := New(Options{Host: h, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Settle:      func(ctx context.Context) { <-ctx.Done() },
		CloseSocket: func(n string) { mu.Lock(); closed = append(closed, n); mu.Unlock() }})
	ctx := context.Background()
	r.Run(ctx, "demo", addon.Want{})
	r.Run(ctx, "other", addon.Want{})
	mu.Lock()
	if len(closed) != 0 {
		t.Fatalf("control: closed %v before any stop", closed)
	}
	mu.Unlock()
	if err := r.Stop(ctx, "demo"); err != nil {
		t.Fatal(err)
	}
	if err := r.Stop(ctx, "gone"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(closed) != 2 || closed[0] != "demo" || closed[1] != "gone" {
		t.Errorf("closed %v, want [demo gone] (and not other)", closed)
	}
}
