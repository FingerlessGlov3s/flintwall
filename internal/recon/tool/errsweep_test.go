package tool

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// A caller's mistake is a refusal that says whose it is: the argument it names, a state it can change,
// or a program that isn't there. The control of each is the same call made right.
func TestToolRefusalsSayWhoseFaultItIs(t *testing.T) {
	s := New(Options{})
	ctx := context.Background()

	argErr := func(name string, err error, arg, code string) {
		t.Helper()
		var ae *recon.ArgError
		if !errors.As(err, &ae) || ae.Arg != arg || ae.Code != code {
			t.Errorf("%s: want argument %s %s, got %#v", name, arg, code, err)
		}
	}

	if _, _, err := lookupName("example.test"); err != nil {
		t.Errorf("control: %v", err)
	}
	_, _, err := lookupName("bad name.test")
	argErr("a name with a space", err, "name", "E-LOOKUP-1")

	_, err = s.ping(ctx, nil, map[string]any{"address": "192.0.2.1", "arp-ping": true, "nd-ping": true})
	argErr("arp-ping with nd-ping", err, "nd-ping", "E-TOOL-1")
	_, err = s.ping(ctx, nil, map[string]any{"address": "192.0.2.1", "interface": "lan0", "table": "main"})
	argErr("interface with table", err, "table", "E-TOOL-1")
	_, err = s.ping(ctx, nil, map[string]any{"address": "192.0.2.1", "max-mtu": 1500})
	argErr("max-mtu without discover-mtu", err, "max-mtu", "E-TOOL-2")

	if _, err := target(ctx, map[string]any{"address": "192.0.2.1", "ipv6": false}); err != nil {
		t.Errorf("control: %v", err)
	}
	_, err = target(ctx, map[string]any{"address": "192.0.2.1", "ipv6": true})
	argErr("an IPv4 address with ipv6", err, "ipv6", "E-TOOL-4")
	_, err = target(ctx, map[string]any{"address": "2001:db8::1", "ipv6": false})
	argErr("an IPv6 address with ipv6=no", err, "ipv6", "E-TOOL-4")

	if _, err := tableNumber(nil, "main"); err == nil || recon.IsActionRefusal(err) {
		t.Errorf("no running configuration is a fault of the box: %v", err)
	}

	_, err = s.wol(ctx, nil, map[string]any{"mac": "01:00:5e:00:00:01"})
	argErr("a multicast MAC", err, "mac", "E-WOL-1")

	_, err = look("/nonexistent/flintwall-tool")
	var ue *recon.UnavailableError
	if !errors.As(err, &ue) || ue.Code != "E-TOOL-6" {
		t.Errorf("a missing program: %#v", err)
	}

	_, err = compileFilter(map[string]any{"port": []any{"70000"}}, nil)
	argErr("a port out of range", err, "port", "E-TOOL-3")
	if _, err := compileFilter(map[string]any{"port": []any{"443"}}, nil); err != nil {
		t.Errorf("control: %v", err)
	}

	// The run caps are the state of the box, not the call.
	capped := New(Options{MaxRuns: 1})
	_, end, err := capped.begin(ctx, "/tool/ping")
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	defer end()
	_, _, err = capped.begin(ctx, "/tool/ping")
	var se *recon.StateError
	if !errors.As(err, &se) || se.Code != "E-TOOL-7" {
		t.Errorf("a run over the cap: %#v", err)
	}

	// An unwatched count of 0 can't end, so it is the count that is wrong.
	err = endless(ctx, 0, 0)
	argErr("count 0 unwatched", err, "count", "E-TOOL-8")
	if err := endless(ctx, 3, 0); err != nil {
		t.Errorf("control: %v", err)
	}
}
