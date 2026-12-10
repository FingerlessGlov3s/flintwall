package dns

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	dnss "flintwall.org/flintwall/internal/schema/dns"
)

func wantArg(t *testing.T, err error, arg, code string) {
	t.Helper()
	var a *recon.ArgError
	if !errors.As(err, &a) || a.Arg != arg || a.Code != code {
		t.Fatalf("got %#v, want an ArgError for %s with %s", err, arg, code)
	}
}

func TestActionRefusalsSayWhoseFaultItIs(t *testing.T) {
	s := New(Options{Paths: Paths{Dir: t.TempDir()}})
	ctx := context.Background()

	_, err := s.Action(ctx, dnss.AccessPath, "check", nil, "", map[string]any{"address": "not-an-address"})
	wantArg(t, err, "address", "E-DNS-31")
	for _, addr := range []string{"192.0.2.1", "2001:db8::1"} {
		if _, err := s.Action(ctx, dnss.AccessPath, "check", nil, "", map[string]any{"address": addr}); err != nil {
			t.Fatalf("%s is refused: %v", addr, err)
		}
	}

	_, err = s.Action(ctx, dnss.BlocklistPath, "fetch-now", nil, "", nil)
	wantArg(t, err, "selector", "E-DNS-30")
	_, err = s.Action(ctx, dnss.ForwardPath, "flush", nil, "", nil)
	wantArg(t, err, "selector", "E-DNS-30")
	_, err = s.Action(ctx, dnss.Path, "flush-name", nil, "", map[string]any{"name": ""})
	wantArg(t, err, "name", "E-DNS-33")
	_, err = s.Action(ctx, dnss.Path, "flush-zone", nil, "", nil)
	wantArg(t, err, "zone", "E-DNS-33")

	var st *recon.StateError
	if err := s.fetchNow("nonesuch", "nonesuch"); !errors.As(err, &st) || st.Code != "E-DNS-32" {
		t.Fatalf("got %#v, want a StateError", err)
	}
}
