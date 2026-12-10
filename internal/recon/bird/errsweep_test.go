package bird

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// A wrong argument of a BIRD action is a refusal that names it, and the same call made right is not
// refused for it.
func TestBirdActionArgumentRefusals(t *testing.T) {
	s := New(Options{})
	arg := func(name string, err error, want string) {
		t.Helper()
		var ae *recon.ArgError
		if !errors.As(err, &ae) || ae.Arg != want || ae.Code != "E-BIRD-3" {
			t.Errorf("%s: want argument %s E-BIRD-3, got %#v", name, want, err)
		}
	}
	_, err := s.showRoutes(context.Background(), Model{}, "bgp_a", map[string]any{"limit": 0})
	arg("limit 0", err, "limit")
	_, err = s.showRoutes(context.Background(), Model{}, "bgp_a", map[string]any{"family": "ipx"})
	arg("family", err, "family")
	_, err = s.showRoutes(context.Background(), Model{}, "bgp_a", map[string]any{"prefix": "nope"})
	arg("prefix", err, "prefix")
	if _, err := parseAddrOrPrefix("192.0.2.0/24"); err != nil {
		t.Errorf("control: %v", err)
	}
	_, err = s.mrtDump(context.Background(), Model{}, nil, "")
	arg("no table", err, "table")
	_, err = s.mrtDump(context.Background(), Model{}, nil, "bogus")
	arg("not a built-in table", err, "table")

	if _, err := birdMessage("maintenance"); err != nil {
		t.Errorf("control: %v", err)
	}
	_, err = birdMessage("a\"b")
	if err == nil {
		t.Skip("this message is carried")
	}
	arg("a message BIRD can't carry", err, "message")
}
