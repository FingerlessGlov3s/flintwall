package recon_test

import (
	"context"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// A-1360: only a context a reconcile pass marked, with a desired state, is a pass's. Anything else,
// a pass that carried nothing included, reads everything.
func TestPassDesired(t *testing.T) {
	bg := context.Background()
	for name, ctx := range map[string]context.Context{
		"no mark":              bg,
		"a mark with no state": recon.WithPass(bg, nil),
	} {
		if _, ok := recon.PassDesired(ctx); ok {
			t.Errorf("%s: taken for a pass's", name)
		}
	}
	d, ok := recon.PassDesired(recon.WithPass(bg, recon.States{"routes": "wanted"}))
	if !ok || d["routes"] != "wanted" {
		t.Errorf("a marked pass: %v %v", d, ok)
	}
}
