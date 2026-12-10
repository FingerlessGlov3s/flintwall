//go:build linux

package netdev

import (
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// A wrong argument of a netdev action or view is a refusal that names it, and the same call made
// right is not refused.
func TestNetdevArgumentRefusalsNameTheArgument(t *testing.T) {
	arg := func(name string, err error, want, code string) {
		t.Helper()
		var ae *recon.ArgError
		if !errors.As(err, &ae) || ae.Arg != want || ae.Code != code {
			t.Errorf("%s: want argument %s %s, got %#v", name, want, code, err)
		}
	}

	if _, err := parseRouteViewQuery(map[string]string{"dst-address": "192.0.2.0/24"}, nil, 0); err != nil {
		t.Errorf("control: %v", err)
	}
	_, err := parseRouteViewQuery(map[string]string{"dst-address": "not-a-prefix"}, nil, 0)
	arg("a destination that is no prefix", err, "dst-address", "E-NET-7")

	_, err = kernelLookup(map[string]any{"destination": "not-an-address"})
	arg("a destination that is no address", err, "destination", "E-NET-7")
	_, err = kernelLookup(map[string]any{"destination": "192.0.2.1", "source": "nope"})
	arg("a source that is no address", err, "source", "E-NET-7")

	_, err = removeDynamic(map[string]LinkInfo{}, map[string]any{"interface": "nosuch0", "address": "192.0.2.1"})
	arg("an interface that isn't there", err, "interface", "E-NET-2")

}
