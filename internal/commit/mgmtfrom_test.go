package commit

import (
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// T-MGMT-4 (A-5134): a confirm is asked for when management-from changes, and when a default route out of
// an interface in a zone that grants management is added, removed or changed, on both families. The near
// misses: a default out of an interface in no such zone, a route that isn't a default, and a change to
// nothing of either.
func TestManagementFromAndDefaultsNeedAConfirm(t *testing.T) {
	e := &Engine{}
	actor := Actor{User: "alice"}
	// eth0 is the management port (zone mgmt grants ssh), eth1 the WAN (zone wan grants nothing).
	base := func() *lockoutConfig {
		c := newLockoutConfig(t)
		c.put(zonePath, "zm", map[string]any{"name": "mgmt", "interfaces": []any{"eth0"}, "management": []any{"ssh"}})
		c.put(zonePath, "zw", map[string]any{"name": "wan", "interfaces": []any{"eth1"}})
		return c
	}
	has := func(why []string, sub string) bool {
		return slices.ContainsFunc(why, func(s string) bool { return strings.Contains(s, sub) })
	}
	cases := []struct {
		name   string
		change func(c *lockoutConfig)
		want   string // a reason containing this, or "" for none
	}{
		{"management-from to config", func(c *lockoutConfig) {
			c.put("/ip/settings", schema.SingletonID, map[string]any{"management-from": "config"})
		}, "/ip/settings management-from"},
		{"IPv4 default out of the management port added", func(c *lockoutConfig) {
			c.put("/ip/route", "m4", map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"192.0.2.254"}})
		}, "a default route 0.0.0.0/0 out of eth0"},
		{"IPv6 default out of the management port added", func(c *lockoutConfig) {
			c.put("/ipv6/route", "m6", map[string]any{"dst-address": "::/0", "gateway": []any{"2001:db8:1::fe"}})
		}, "a default route ::/0 out of eth0"},
		{"IPv6 default by link-local gateway and interface", func(c *lockoutConfig) {
			c.put("/ipv6/route", "m6", map[string]any{"dst-address": "::/0", "gateway": []any{"fe80::1%eth0"}})
		}, "a default route ::/0 out of eth0"},
		{"WAN default moved to the management port", func(c *lockoutConfig) {
			c.put("/ip/route", "d4", map[string]any{"gateway": []any{"192.0.2.254"}})
		}, "a default route 0.0.0.0/0 out of eth0"},
		// Near misses.
		{"WAN IPv4 default's distance changed", func(c *lockoutConfig) {
			c.put("/ip/route", "d4", map[string]any{"distance": num(5)})
		}, ""},
		{"WAN IPv6 default's distance changed", func(c *lockoutConfig) {
			c.put("/ipv6/route", "d6", map[string]any{"distance": num(5)})
		}, ""},
		{"a route out of the management port that isn't a default", func(c *lockoutConfig) {
			c.put("/ip/route", "n4", map[string]any{"dst-address": "203.0.113.0/24", "gateway": []any{"192.0.2.254"}})
			c.put("/ipv6/route", "n6", map[string]any{"dst-address": "2001:db8:5::/48", "gateway": []any{"2001:db8:1::fe"}})
		}, ""},
		{"management-from set to boot, its default", func(c *lockoutConfig) {
			c.put("/ip/settings", schema.SingletonID, map[string]any{"management-from": "boot"})
		}, ""},
	}
	for _, k := range cases {
		c := base()
		running := c.cfg()
		k.change(c)
		why := e.managementChanges(running, c.cfg(), actor, nil)
		if k.want == "" {
			if len(why) != 0 {
				t.Errorf("%s: a confirm asked for: %v", k.name, why)
			}
		} else if !has(why, k.want) {
			t.Errorf("%s: want a reason with %q, got %v", k.name, k.want, why)
		}
	}
	// Changed one way and back: config to boot asks too.
	c := base()
	c.put("/ip/settings", schema.SingletonID, map[string]any{"management-from": "config"})
	running := c.cfg()
	c.put("/ip/settings", schema.SingletonID, map[string]any{"management-from": "boot"})
	if why := e.managementChanges(running, c.cfg(), actor, nil); !has(why, "management-from") {
		t.Errorf("config to boot: %v", why)
	}
	// A default out of the management port removed.
	c = base()
	c.put("/ip/route", "m4", map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"192.0.2.254"}})
	running = c.cfg()
	b := c.cur.Edit()
	b.Delete("/ip/route", "m4")
	c.cur = b.Done()
	if why := e.managementChanges(running, c.cfg(), actor, nil); !has(why, "a default route 0.0.0.0/0 out of eth0") {
		t.Errorf("removed: %v", why)
	}
	// A gateway no address row places, as on an upgraded box whose management address is the boot's: asked for,
	// on both families. The control is the WAN's default above, whose gateway a row does place.
	for _, gw := range []string{"203.0.113.1", "2001:db8:77::1"} {
		c = base()
		running = c.cfg()
		dst := "0.0.0.0/0"
		if strings.Contains(gw, ":") {
			dst = "::/0"
		}
		c.put(ipfam.RoutePathFor(dst), "u", map[string]any{"dst-address": dst, "gateway": []any{gw}})
		if why := e.managementChanges(running, c.cfg(), actor, nil); !has(why, "through "+gw) {
			t.Errorf("a default through %s, placed by no row: %v", gw, why)
		}
	}
	// With no zone that grants management, nothing to confirm (the control for the defaults).
	c = newLockoutConfig(t)
	running = c.cfg()
	c.put("/ip/route", "m4", map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"192.0.2.254"}})
	if why := e.managementChanges(running, c.cfg(), actor, nil); len(why) != 0 {
		t.Errorf("no management zone: %v", why)
	}
}

// N1: a change to what a check probes, on a check a default route out of the management port names, needs
// a confirm, as the route's own change does; a change to its timing does not, and neither does the same
// edit to the check of the WAN's default (the near miss), on both families.
func TestCheckProbeChangeOnManagementDefaultNeedsAConfirm(t *testing.T) {
	e := &Engine{}
	actor := Actor{User: "alice"}
	const ckID = "01J000000000000000000000CK"
	for _, f := range []struct{ route, dst, gw, t1, t2 string }{
		{"/ip/route", "0.0.0.0/0", "192.0.2.254", "198.51.100.1", "198.51.100.2"},
		{"/ipv6/route", "::/0", "2001:db8:1::fe", "2001:db8:5::1", "2001:db8:5::2"},
	} {
		build := func(gw string) *lockoutConfig {
			c := newLockoutConfig(t)
			c.put(zonePath, "zm", map[string]any{"name": "mgmt", "interfaces": []any{"eth0"}, "management": []any{"ssh"}})
			c.put(zonePath, "zw", map[string]any{"name": "wan", "interfaces": []any{"eth1"}})
			c.put("/routing/check", ckID, map[string]any{"name": "up", "target": []any{f.t1}})
			c.put(f.route, "mg", map[string]any{"dst-address": f.dst, "gateway": []any{gw}, "check": ckID})
			return c
		}
		asks := func(gw string, change map[string]any) bool {
			c := build(gw)
			running := c.cfg()
			c.put("/routing/check", ckID, change)
			return slices.ContainsFunc(e.managementChanges(running, c.cfg(), actor, nil), func(s string) bool { return strings.Contains(s, "the check of a default route") })
		}
		if !asks(f.gw, map[string]any{"target": []any{f.t1, f.t2}}) {
			t.Errorf("%s: a target added to the management default's check asked for no confirm", f.dst)
		}
		if !asks(f.gw, map[string]any{"target": []any{f.t2}}) {
			t.Errorf("%s: a target replaced on the management default's check asked for no confirm", f.dst)
		}
		if asks(f.gw, map[string]any{"interval": "30s"}) {
			t.Errorf("%s: a timing change asked for a confirm", f.dst)
		}
	}
}
