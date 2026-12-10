package qos

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	q "flintwall.org/flintwall/internal/schema/qos"
)

func shaperEff(t *testing.T, disabled bool) schema.EffRow {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	o := reg.Object(q.ShaperPath)
	row := schema.NewRow("s1", "")
	fields := map[string]any{"interface": "wan0", "direction": "egress", "bandwidth": "100M"}
	if disabled {
		fields["disabled"] = true
	}
	for k, v := range fields {
		nv, err := o.Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatal(err)
		}
		row = row.With(k, nv)
	}
	cfg := schema.EmptyConfig().Edit()
	cfg.Put(q.ShaperPath, row)
	e := &schema.Effective{Registry: reg, Config: cfg.Done()}
	r, ok := e.Row(q.ShaperPath, "s1")
	if !ok {
		t.Fatal("no row")
	}
	return r
}

func TestActionRefusalsSayWhoseFaultItIs(t *testing.T) {
	s := New(Options{})
	ctx := context.Background()
	var a *recon.ArgError
	if _, err := s.Action(ctx, q.ShaperPath, "compile", nil, "", nil); !errors.As(err, &a) || a.Arg != "selector" || a.Code != "E-QOS-25" {
		t.Fatalf("got %#v, want an ArgError", err)
	}
	var st *recon.StateError
	off := shaperEff(t, true)
	if _, err := s.Action(ctx, q.ShaperPath, "compile", &off, "", nil); !errors.As(err, &st) || st.Code != "E-QOS-26" {
		t.Fatalf("got %#v, want a StateError", err)
	}
	on := shaperEff(t, false)
	if out, err := s.Action(ctx, q.ShaperPath, "compile", &on, "", nil); err != nil || out["commands"] == nil {
		t.Fatalf("a carried-out row is refused: %v, %v", out, err)
	}
}
