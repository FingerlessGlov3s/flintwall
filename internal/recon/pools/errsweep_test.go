package pools

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// generate-ula needs a candidate and a pool: each missing is a refusal that names it, and with both
// given the candidate is written.
func TestGenerateULARefusals(t *testing.T) {
	var set map[string]any
	ctx := recon.WithActionEnv(context.Background(), &recon.ActionEnv{StageSet: func(_, _, _ string, f map[string]any) error {
		set = f
		return nil
	}})
	s := &Subsystem{}
	check := func(name string, args map[string]any, selector, arg string) {
		t.Helper()
		_, err := s.Action(ctx, "", "generate-ula", nil, selector, args)
		var ae *recon.ArgError
		if !errors.As(err, &ae) || ae.Arg != arg || ae.Code != "E-POOL-5" {
			t.Errorf("%s: %#v", name, err)
		}
	}
	check("no candidate", map[string]any{}, "p1", "candidate")
	check("no pool", map[string]any{"candidate": "c1"}, "", "selector")
	if set != nil {
		t.Fatalf("a refused call wrote %v", set)
	}
	out, err := s.Action(ctx, "", "generate-ula", nil, "p1", map[string]any{"candidate": "c1"})
	if err != nil || set["prefix"] == nil || out["prefix"] != set["prefix"] {
		t.Errorf("control: %v %v %v", out, set, err)
	}
}
