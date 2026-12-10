package snapshot

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// A caller's wrong argument is a 400 that names it, the snapshot's state a 409, and a host that is not
// there a 503; the same call made right is none of them, and the rule's own problem is still found.
func TestActionRefusalsAreTyped(t *testing.T) {
	z := newZfs()
	s := newSub(z, &t0)
	ctx := context.Background()
	z.put(Snap{Dataset: "zroot/data/config-1", Name: "plain", Created: t0})
	z.put(Snap{Dataset: "zroot/data/config-1", Name: "kept", Created: t0, Holds: []string{HoldKeep}})
	z.put(Snap{Dataset: "zroot/data/addon/dns2", Name: "a", Created: t0})
	for _, c := range []struct {
		what string
		name string
		args map[string]any
		arg  string
		code string
	}{
		{"a name that is not dataset@snapshot", "remove", map[string]any{"name": "nonsense"}, "name", "E-SNAP-10"},
		{"a snapshot that is not there", "remove", map[string]any{"name": "config@nothere"}, "name", "E-SNAP-6"},
		{"a dataset that is not one", "add", map[string]any{"dataset": "bogus"}, "dataset", "E-SNAP-9"},
		{"a name with a space", "add", map[string]any{"name": "a b"}, "name", "E-SNAP-1"},
	} {
		_, err := s.Action(ctx, "", c.name, nil, "", c.args)
		var ae *recon.ArgError
		if !errors.As(err, &ae) || ae.Arg != c.arg || ae.Code != c.code {
			t.Errorf("%s: %v", c.what, err)
		}
	}
	// The snapshot is held: the box's state, and still the schema's problem for whoever reads that.
	_, err := s.Action(ctx, "", "remove", nil, "", map[string]any{"name": "config@kept"})
	var se *recon.StateError
	if !errors.As(err, &se) || se.Code != "E-SNAP-2" || code(err) != "E-SNAP-2" {
		t.Errorf("a held snapshot: %v", err)
	}
	// No host to stop and start the addon.
	_, err = s.Action(ctx, "", "restore", nil, "", map[string]any{"name": "addon:dns2@a"})
	var ue *recon.UnavailableError
	if !errors.As(err, &ue) || ue.Code != "E-SNAP-7" {
		t.Errorf("a restore with no host: %v", err)
	}
	// Controls: the valid calls are refused as none of them.
	if _, err := s.Action(ctx, "", "remove", nil, "", map[string]any{"name": "config@plain"}); err != nil {
		t.Errorf("a valid remove: %v", err)
	}
	if _, err := s.Action(ctx, "", "add", nil, "", map[string]any{"name": "fine"}); err != nil {
		t.Errorf("a valid add: %v", err)
	}
}

// A restore of a container says how many of its datasets it has rolled back.
func TestRestoreReportsProgress(t *testing.T) {
	z := newZfs()
	s := newSub(z, &t0)
	s.o.Stop = func(context.Context, string, string) error { return nil }
	s.o.Start = func(context.Context, string, string) error { return nil }
	ctx := context.Background()
	if _, err := s.Action(ctx, "", "add", nil, "", map[string]any{"dataset": "container:web", "name": "before"}); err != nil {
		t.Fatal(err)
	}
	var seen []recon.ActionProgress
	rctx := recon.WithReport(ctx, func(p recon.ActionProgress) { seen = append(seen, p) })
	if _, err := s.Action(rctx, "", "restore", nil, "", map[string]any{"name": "container:web@before"}); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 4 || seen[3].Done != 3 || seen[3].Total != 4 || seen[0].Unit != "datasets" {
		t.Errorf("progress %+v", seen)
	}
}
