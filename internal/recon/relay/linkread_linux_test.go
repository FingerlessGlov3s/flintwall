//go:build linux

package relay

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

func relayEff(t *testing.T, path string, fields map[string]any) *schema.Effective {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	r := schema.NewRow("01J00000000000000000000001", "")
	for k, v := range fields {
		val, err := reg.Object(path).Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		r = r.With(k, val)
	}
	cb := schema.EmptyConfig().Edit()
	cb.Put(path, r)
	return &schema.Effective{Registry: reg, Config: cb.Done()}
}

// A failed or interrupted read of the links is not "the interface is gone": the plan
// after it has no operation for a running relay, so its delegation routes stay. The control is a
// read that works and finds no such link, which still makes the relay wait.
func TestFailedLinkReadDoesNotRestartRelays(t *testing.T) {
	orig := readAddrsDump
	defer func() { readAddrsDump = orig }()
	for _, c := range []struct {
		path   string
		fields map[string]any
		addr   string
	}{
		{dhcpsrv.RelayPath, map[string]any{"name": "r4", "interface": "lan0", "servers": []any{"192.0.2.9"}}, "192.0.2.1/24"},
		{dhcpsrv.Relay6Path, map[string]any{"name": "r6", "interface": "lan0", "servers": []any{"2001:db8:9::1"}}, "2001:db8:1::1/64"},
	} {
		e := relayEff(t, c.path, c.fields)
		good := map[string][]netip.Prefix{"lan0": {netip.MustParsePrefix(c.addr)}}
		readAddrsDump = func() (map[string][]netip.Prefix, error) { return good, nil }
		s := New(Options{})
		s.Prepare(context.Background(), e)
		running, err := s.Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		if ops := s.Plan(running, running); len(ops) != 0 {
			t.Fatalf("%s: plan against itself: %v", c.path, ops)
		}
		readAddrsDump = func() (map[string][]netip.Prefix, error) { return nil, errors.New("interrupted") }
		s.Prepare(context.Background(), e)
		after, _ := s.Desired(e)
		if ops := s.Plan(after, running); len(ops) != 0 {
			t.Errorf("%s: a failed read changed the plan: %v", c.path, ops)
		}
		// Control: the read works and the link is not there.
		readAddrsDump = func() (map[string][]netip.Prefix, error) { return map[string][]netip.Prefix{}, nil }
		s.Prepare(context.Background(), e)
		gone, _ := s.Desired(e)
		ops := s.Plan(gone, running)
		if len(ops) != 1 || ops[0].Kind != "restart" || ops[0].Detail != "waiting-for-interface" {
			t.Errorf("%s: a link that is gone must make the relay wait: %v", c.path, ops)
		}
	}
}
