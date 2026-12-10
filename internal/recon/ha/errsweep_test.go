package ha

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

func TestActionRefusalsSayWhoseFaultItIs(t *testing.T) {
	w := newWorld(t, t.TempDir())
	ctx := context.Background()

	// A peer that can't be reached: the pair's state refuses the takeover.
	var st *recon.StateError
	if _, err := w.s.Action(ctx, "/system/ha", "failover", nil, "", nil); !errors.As(err, &st) || st.Code != "E-HA-57" {
		t.Fatalf("got %#v, want a StateError", err)
	}

	var a *recon.ArgError
	if _, err := w.s.Action(ctx, "/system/ha/sync", "flush-caches", nil, "", nil); !errors.As(err, &a) || a.Arg != "confirm" || a.Code != "E-HA-54" {
		t.Fatalf("got %#v, want an ArgError", err)
	}

	// Not the active box: update-pair is a refusal of the box's state.
	if w.s.Role() == "active" {
		t.Skip("the world starts active")
	}
	if _, err := w.s.Action(ctx, "/system/ha", "update-pair", nil, "", nil); !errors.As(err, &st) || st.Code != "E-HA-56" {
		t.Fatalf("got %#v, want a StateError", err)
	}
}
