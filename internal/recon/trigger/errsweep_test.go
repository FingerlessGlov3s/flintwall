package trigger

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
)

type noCore struct{ Core }

func TestActionRefusalsSayWhoseFaultItIs(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	v, err := reg.Object(system.TriggerPath).Field("name").Type.Normalize("t1")
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	b.Put(system.TriggerPath, schema.NewRow("r1", "").With("name", v))
	e := &schema.Effective{Registry: reg, Config: b.Done()}
	row, ok := e.Row(system.TriggerPath, "r1")
	if !ok {
		t.Fatal("no row")
	}
	ctx := context.Background()

	s, err := New(Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	var a *recon.ArgError
	if _, err := s.Action(ctx, system.TriggerPath, "test", nil, "", nil); !errors.As(err, &a) || a.Arg != "selector" || a.Code != "E-TRIG-1" {
		t.Fatalf("got %#v, want an ArgError", err)
	}
	var u *recon.UnavailableError
	if _, err := s.Action(ctx, system.TriggerPath, "test", &row, "", nil); !errors.As(err, &u) || u.Code != "E-TRIG-2" {
		t.Fatalf("got %#v, want an UnavailableError", err)
	}

	s.o.Core = func() Core { return noCore{} }
	var st *recon.StateError
	if _, err := s.Action(ctx, system.TriggerPath, "fire", &row, "", nil); !errors.As(err, &st) || st.Code != "E-TRIG-3" {
		t.Fatalf("got %#v, want a StateError", err)
	}
	// Control: loaded, the same call gets past that, and is refused for the action it names.
	s.loaded = State{"t1": def{}}
	if _, err := s.Action(ctx, system.TriggerPath, "fire", &row, "", map[string]any{"action": "nope"}); !errors.As(err, &a) || a.Arg != "action" || a.Code != "E-TRIG-4" {
		t.Fatalf("got %#v, want an ArgError for the action", err)
	}
}
