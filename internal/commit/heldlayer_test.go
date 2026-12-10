package commit_test

import (
	"context"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/testbox"
)

// The dynamic layer is built from the config as the managed layer holds it. A client held
// off by HA's active-only list reads as disabled to the contributors, so a held DHCP or PPP client
// stops putting its lease's address and routes in the layer. The control is the same box active,
// where the same row is built from enabled.
func TestTheDynamicLayerIsBuiltFromTheHeldConfig(t *testing.T) {
	ctx := context.Background()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	held := true
	// seen is what the dynamic builder was given for the listed client: its disabled flag in the
	// config it was handed.
	var seen []bool
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g, ActiveOnlyHeld: func() bool { return held },
		Dynamic: func(c *schema.Config, _ map[schema.PoolName]map[string]uint32, _ bool) schema.Layer {
			for _, r := range c.Rows("/interface/pppoe-client") {
				if r.Get("name").Str() == "wan" {
					seen = append(seen, r.Get("disabled").Bool())
				}
			}
			return schema.Layer{}
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, err := e.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	a := testbox.Admin("alice")
	c, err := e.NewCandidate(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		path string
		f    map[string]any
	}{
		{"/interface/ethernet", map[string]any{"default-name": "sync0"}},
		{"/interface/ethernet", map[string]any{"default-name": "wan0"}},
		{"/firewall/zone", map[string]any{"name": "WAN", "interfaces": []any{"wan0"}}},
		{"/ip/address", map[string]any{"interface": "sync0", "address": "198.51.100.2/30"}},
		{"/ip/address", map[string]any{"interface": "wan0", "address": "203.0.113.3/29"}},
		{"/interface/pppoe-client", map[string]any{"name": "wan", "interface": "wan0", "user": "u"}},
		{"/system/ha/vrrp", map[string]any{"name": "wan4", "interface": "wan0", "virtual-router-id": 2, "virtual-address": []any{"203.0.113.1/29"}}},
	} {
		if _, _, err := e.Add(a, c.ID, r.path, r.f, commit.Placement{}); err != nil {
			t.Fatalf("%s: %v", r.path, err)
		}
	}
	for _, s := range []struct {
		path string
		f    map[string]any
	}{
		{"/system/ha", map[string]any{"disabled": false, "config-role": "primary", "peer-certificate": strings.Repeat("ab", 32),
			"active-only": []any{"/interface/pppoe-client:wan"}}},
		{"/system/ha/sync", map[string]any{"interface": "sync0", "local-address": "198.51.100.2", "peer-address": "198.51.100.1"}},
	} {
		if _, _, err := e.Set(a, c.ID, s.path, "", s.f, false); err != nil {
			t.Fatalf("%s: %v", s.path, err)
		}
	}
	var ack []string
	for range 3 {
		rep, err := e.Commit(ctx, commit.Request{Actor: a, Candidate: c.ID, Message: "test", Acknowledge: ack})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Status == commit.StatusApplied {
			break
		}
		if rep.Status != commit.StatusNeedsAck {
			t.Fatalf("commit: %s %+v %+v", rep.Status, rep.Problems, rep.Failed)
		}
		for _, p := range rep.Problems {
			ack = append(ack, p.Code)
		}
	}
	last := func() bool {
		t.Helper()
		seen = nil
		_, running := e.Running()
		e.EffectiveView(running)
		if len(seen) == 0 {
			t.Fatal("the dynamic builder was never given the listed client")
		}
		return seen[len(seen)-1]
	}
	if !last() {
		t.Error("held off by the active-only list: the dynamic layer was built from a config where the client is enabled")
	}
	held = false
	if last() {
		t.Error("the active box: the dynamic layer was built with the client disabled")
	}
}
