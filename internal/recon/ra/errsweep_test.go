package ra

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/nd"
)

type runningProc struct{ fakeProc }

func (runningProc) Running() (int, bool) { return 1, true }

func TestActionRefusalsSayWhoseFaultItIs(t *testing.T) {
	ctx := context.Background()

	// send-now: radvd down is unavailable; up, it is sent.
	var u *recon.UnavailableError
	down := &Subsystem{o: Options{Proc: fakeProc{}}, mon: newMonitor()}
	if _, err := down.Action(ctx, nd.NDPath, "send-now", nil, "", nil); !errors.As(err, &u) || u.Code != "E-RA-1" {
		t.Fatalf("got %#v, want an UnavailableError", err)
	}
	up := &Subsystem{o: Options{Proc: runningProc{}}, mon: newMonitor()}
	if out, err := up.Action(ctx, nd.NDPath, "send-now", nil, "", nil); err != nil || out["sent"] != true {
		t.Fatalf("got %v, %v", out, err)
	}

	// remove-now with no row names the argument.
	var a *recon.ArgError
	if _, err := up.Action(ctx, nd.PrefixPath, "remove-now", nil, "", nil); !errors.As(err, &a) || a.Arg != "selector" || a.Code != "E-RA-2" {
		t.Fatalf("got %#v, want an ArgError", err)
	}

	// A prefix that isn't deprecating is the box's state.
	e, _ := world(t, t0, nil, append(lanAddrs(), ndRow(nil), row{nd.PrefixPath, "p9", map[string]any{"prefix": "2001:db8:77::/64", "interface": "lan0"}})...)
	r, ok := e.Row(nd.PrefixPath, "p9")
	if !ok {
		t.Fatal("no prefix row")
	}
	var s *recon.StateError
	if _, err := up.Action(ctx, nd.PrefixPath, "remove-now", &r, "", nil); !errors.As(err, &s) || s.Code != "E-RA-3" {
		t.Fatalf("got %#v, want a StateError", err)
	}
}
