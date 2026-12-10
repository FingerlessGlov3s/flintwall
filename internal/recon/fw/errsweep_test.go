package fw

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

func wantArg(t *testing.T, err error, arg, code string) {
	t.Helper()
	var a *recon.ArgError
	if !errors.As(err, &a) || a.Arg != arg || a.Code != code {
		t.Fatalf("got %#v, want an ArgError for %s with %s", err, arg, code)
	}
}

func wantState(t *testing.T, err error, code string) {
	t.Helper()
	var s *recon.StateError
	if !errors.As(err, &s) || s.Code != code {
		t.Fatalf("got %#v, want a StateError with %s", err, code)
	}
}

// A caller's wrong argument, or a box that isn't in the state an action needs, is a refusal that says
// so, and the same action given what it needs is not refused.
func TestActionRefusalsSayWhoseFaultItIs(t *testing.T) {
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	_, err = f.Action(ctx, fwschema.AliasPath, "refresh", nil, "", nil)
	wantArg(t, err, "selector", "E-FW-64")

	// No engine yet: what the action needs isn't running.
	_, err = f.Action(ctx, fwschema.EntryPath, "flush-owner", nil, "", map[string]any{"owner": "x"})
	var u *recon.UnavailableError
	if !errors.As(err, &u) || u.Code != "E-FW-63" {
		t.Fatalf("got %#v, want an UnavailableError", err)
	}

	_, err = f.Action(ctx, fwschema.TracePath, "trace", nil, "", map[string]any{"proto": "nonesuch"})
	wantArg(t, err, "proto", "E-FW-79")
	// Control: a known protocol gets past the argument check.
	if _, err := traceMatch(map[string]any{"proto": "tcp"}); err != nil {
		t.Fatal(err)
	}

	_, err = f.Action(ctx, fwschema.CTPath, "reload-helper", nil, "", map[string]any{"type": "nonesuch"})
	wantArg(t, err, "type", "E-FW-90")

	_, err = ServicePackets(schema.EmptyConfig(), "nonesuch", Packet{Src: netip.MustParseAddr("2001:db8::1")}, true, nil)
	wantArg(t, err, "service", "E-FW-88")

	// A dynamic entry: unknown, then someone else's, then the owner's own.
	err = f.Aliases.RemoveDynamic("a", "192.0.2.1", "o")
	wantArg(t, err, "address", "E-FW-93")
	f.Aliases.AddDynamic("a", "2001:db8::1", "o", 0)
	wantState(t, f.Aliases.RemoveDynamic("a", "2001:db8::1", "other"), "E-FW-92")
	if err := f.Aliases.RemoveDynamic("a", "2001:db8::1", "o"); err != nil {
		t.Fatal(err)
	}
}
