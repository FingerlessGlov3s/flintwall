package platform

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// A-4644: the resource status's pools are zpool's listing, kept for the status TTL and no longer. Each check has its
// control: with no TTL every read lists again and shows the change at once; a failed listing or a caller gone part
// way is not kept.
func TestPoolListIsKeptForTheStatusTTLOnly(t *testing.T) {
	dir := t.TempDir()
	s := New(Options{Proc: dir, Sys: dir})
	listings := 0
	answer := "zroot\t15.5G\t12.1G\tONLINE\n"
	var fail error
	s.runPools = func(context.Context) ([]byte, error) {
		listings++
		return []byte(answer), fail
	}
	storage := func(ctx context.Context) []string { r, _ := s.resource(ctx)["storage"].([]string); return r }
	want := []string{"zroot: 15.5G, 12.1G free, ONLINE"}

	s.statusTTL = time.Hour
	if got := storage(context.Background()); !slices.Equal(got, want) {
		t.Fatalf("storage %q, want %q", got, want)
	}
	answer = "zroot\t15.5G\t12.0G\tDEGRADED\n"
	if got := storage(context.Background()); !slices.Equal(got, want) || listings != 1 {
		t.Fatalf("within the TTL: storage %q after %d listings, want the kept %q after 1", got, listings, want)
	}

	// Control: with no TTL the next read lists again, and the change is there.
	s.statusTTL = 0
	if got := storage(context.Background()); !slices.Equal(got, []string{"zroot: 15.5G, 12.0G free, DEGRADED"}) || listings != 2 {
		t.Fatalf("past the TTL: storage %q after %d listings, want the new listing after 2", got, listings)
	}

	// A listing that failed is not kept: the next read lists again.
	s.statusTTL = time.Hour
	s.poolsHave = false
	fail = errors.New("zpool: no pools")
	if got := storage(context.Background()); len(got) != 0 {
		t.Fatalf("a failed listing gave %q", got)
	}
	fail = nil
	if got := storage(context.Background()); len(got) != 1 || listings != 4 {
		t.Fatalf("after a failed listing: %q after %d listings, want a new listing (4)", got, listings)
	}

	// Nor is one whose caller went away part way.
	s.poolsHave = false
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	storage(ctx)
	storage(context.Background())
	if listings != 6 {
		t.Fatalf("a listing for a caller that went away was kept: %d listings, want 6", listings)
	}
}
