package fw

import (
	"context"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
)

// The plan took a table for a stray trace's when no trace was running; a trace that starts
// before the apply runs must keep its table. The control: with no trace the apply removes it.
func TestAnApplyKeepsTheTableOfATraceThatStartedAfterThePlan(t *testing.T) {
	run := func(tracing bool) (script string, held bool) {
		s, err := New(Options{Root: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		s.fakeNft = func(stdin string, args []string) (string, error) {
			if strings.Contains(stdin, traceTable) && strings.Contains(stdin, "delete table") {
				script = stdin
				held = s.tracing.Load() // a trace that starts now is told to wait
			}
			return `{"nftables":[]}`, nil
		}
		s.tracing.Store(tracing)
		d := &Desired{Out: &nft.Output{}}
		data := &opData{d: d, strayTrace: true}
		if err := s.Apply(context.Background(), []recon.Op{{Data: data}}); err != nil {
			t.Logf("apply: %v", err)
		}
		return script, held
	}
	if script, _ := run(true); script != "" {
		t.Errorf("a trace was running, and the apply deleted its table:\n%s", script)
	}
	script, held := run(false)
	if script == "" {
		t.Fatal("the control: with no trace the stray table is removed")
	}
	if !held {
		t.Error("while the table is removed a trace cannot start: it would lose its table the same way")
	}
}
