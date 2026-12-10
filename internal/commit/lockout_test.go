package commit

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
)

// lockoutConfig is a box with a management port on both families, and changes on top of it.
type lockoutConfig struct {
	t   *testing.T
	reg *schema.Registry
	cur *schema.Config
}

func newLockoutConfig(t *testing.T) *lockoutConfig {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	c := &lockoutConfig{t: t, reg: reg, cur: schema.EmptyConfig()}
	c.put("/ip/address", "a4", map[string]any{"interface": "eth0", "address": "192.0.2.1/24"})
	c.put("/ipv6/address", "a6", map[string]any{"interface": "eth0", "address": "2001:db8:1::1/64"})
	c.put("/ip/address", "w4", map[string]any{"interface": "eth1", "address": "198.51.100.2/24"})
	c.put("/ipv6/address", "w6", map[string]any{"interface": "eth1", "address": "2001:db8:ff::2/64"})
	c.put("/ip/route", "d4", map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"198.51.100.1"}})
	c.put("/ipv6/route", "d6", map[string]any{"dst-address": "::/0", "gateway": []any{"2001:db8:ff::1"}})
	return c
}

func (c *lockoutConfig) put(path, id string, fields map[string]any) {
	c.t.Helper()
	o := c.reg.Object(path)
	pos := ""
	if o.Kind == schema.Ordered {
		pos = "m" + id
	}
	row := schema.NewRow(id, pos)
	if r, ok := c.cur.Row(path, id); ok {
		row = r
	}
	for k, v := range fields {
		val, err := o.Field(k).Type.Normalize(v)
		if err != nil {
			c.t.Fatalf("%s %s=%v: %v", path, k, v, err)
		}
		row = row.With(k, val)
	}
	b := c.cur.Edit()
	b.Put(path, row)
	c.cur = b.Done()
}

func (c *lockoutConfig) cfg() *schema.Config { return c.cur }

func num(n int) json.Number { return json.Number(strconv.Itoa(n)) }

var (
	v4Session = recon.SessionPath{Source: netip.MustParseAddrPort("192.0.2.10:50000"), Local: netip.MustParseAddrPort("192.0.2.1:22"), Auth: "password"}
	v6Session = recon.SessionPath{Source: netip.MustParseAddrPort("[2001:db8:1::10]:50000"), Local: netip.MustParseAddrPort("[2001:db8:1::1]:22"), Auth: "publickey"}
)

// T-SAFE-8: each kind of self-lockout the commit's own data can show warns, and a near miss of
// each, which changes the same thing without cutting the session, doesn't. On both families.
// The firewall's kind is the firewall's own test (internal/recon/fw).
func TestLockoutWarnsForEachKind(t *testing.T) {
	e := &Engine{}
	kinds := []struct {
		name   string
		change func(c *lockoutConfig)
		v4, v6 string // what each session's warning says, or "" for none
	}{
		{"nothing", func(c *lockoutConfig) {}, "", ""},
		{"the IPv4 management address changed", func(c *lockoutConfig) {
			c.put("/ip/address", "a4", map[string]any{"address": "192.0.2.2/24"})
		}, "the address: 192.0.2.1 would no longer be on eth0", ""},
		{"the IPv6 management address changed", func(c *lockoutConfig) {
			c.put("/ipv6/address", "a6", map[string]any{"address": "2001:db8:1::2/64"})
		}, "", "the address: 2001:db8:1::1 would no longer be on eth0"},
		{"the address moved to another interface", func(c *lockoutConfig) {
			c.put("/ip/address", "a4", map[string]any{"interface": "eth2"})
		}, "the address: 192.0.2.1 would move from eth0 to eth2; the route back: replies to 192.0.2.10 would go unicast on eth2, not unicast on eth0", ""},
		{"another address on the port, the near miss", func(c *lockoutConfig) {
			c.put("/ip/address", "x4", map[string]any{"interface": "eth0", "address": "192.0.2.3/24"})
		}, "", ""},
		{"a blackhole for the session's source", func(c *lockoutConfig) {
			c.put("/ip/route", "b4", map[string]any{"dst-address": "192.0.2.10/32", "type": "blackhole"})
			c.put("/ipv6/route", "b6", map[string]any{"dst-address": "2001:db8:1::10/128", "type": "blackhole"})
		}, "the route back: replies to 192.0.2.10 would go blackhole, not unicast on eth0",
			"the route back: replies to 2001:db8:1::10 would go blackhole, not unicast on eth0"},
		{"a blackhole for a neighbour, the near miss", func(c *lockoutConfig) {
			c.put("/ip/route", "b4", map[string]any{"dst-address": "192.0.2.11/32", "type": "blackhole"})
			c.put("/ipv6/route", "b6", map[string]any{"dst-address": "2001:db8:1::11/128", "type": "blackhole"})
		}, "", ""},
		{"a route sending replies out of the WAN", func(c *lockoutConfig) {
			c.put("/ip/route", "r4", map[string]any{"dst-address": "192.0.2.0/28", "gateway": []any{"198.51.100.1"}})
		}, "the route back: replies to 192.0.2.10 would go unicast on eth1, not unicast on eth0", ""},
		{"a less specific route, the near miss", func(c *lockoutConfig) {
			c.put("/ip/route", "r4", map[string]any{"dst-address": "192.0.0.0/16", "gateway": []any{"198.51.100.1"}})
		}, "", ""},
		{"a routing rule dropping replies", func(c *lockoutConfig) {
			c.put("/routing/rule", "u4", map[string]any{"dst-address": "192.0.2.0/24", "action": "blackhole"})
			c.put("/routing/rule", "u6", map[string]any{"dst-address": "2001:db8:1::/64", "action": "blackhole"})
		}, "the route back: replies to 192.0.2.10 would go blackhole, by a routing rule, not unicast on eth0",
			"the route back: replies to 2001:db8:1::10 would go blackhole, by a routing rule, not unicast on eth0"},
		{"a routing rule for marked traffic, the near miss", func(c *lockoutConfig) {
			c.put("/routing/rule", "u4", map[string]any{"dst-address": "192.0.2.0/24", "action": "blackhole", "fwmark": num(1)})
		}, "", ""},
		{"ssh on another port", func(c *lockoutConfig) {
			c.put(system.SSHServicePath, schema.SingletonID, map[string]any{"port": []any{num(2222)}})
		}, "the SSH service: it would no longer listen on port 22", "the SSH service: it would no longer listen on port 22"},
		{"ssh on a second port, the near miss", func(c *lockoutConfig) {
			c.put(system.SSHServicePath, schema.SingletonID, map[string]any{"port": []any{num(22), num(2222)}})
		}, "", ""},
		{"allowed-from leaving the session out", func(c *lockoutConfig) {
			c.put(system.SSHServicePath, schema.SingletonID, map[string]any{"allowed-from": []any{"198.51.100.0/24", "2001:db8:ff::/64"}})
		}, "the SSH service: allowed-from wouldn't include 192.0.2.10", "the SSH service: allowed-from wouldn't include 2001:db8:1::10"},
		{"allowed-from keeping the session, IPv4-mapped, the near miss", func(c *lockoutConfig) {
			c.put(system.SSHServicePath, schema.SingletonID, map[string]any{"allowed-from": []any{"::ffff:192.0.2.0/120", "2001:db8:1::/64"}})
		}, "", ""},
		{"listen-address on IPv6 only", func(c *lockoutConfig) {
			c.put(system.SSHServicePath, schema.SingletonID, map[string]any{"listen-address": []any{"2001:db8:1::1"}})
		}, "the SSH service: listen-address wouldn't include 192.0.2.1", ""},
		{"address-family inet", func(c *lockoutConfig) {
			c.put(system.SSHServicePath, schema.SingletonID, map[string]any{"address-family": "inet"})
		}, "", "the SSH service: it would listen on IPv4 only"},
		{"passwords off: the password session warns, the key session doesn't", func(c *lockoutConfig) {
			c.put(system.SSHServicePath, schema.SingletonID, map[string]any{"password-auth": false})
		}, "the SSH service: this session logged in with a password, and password-auth would be off", ""},
		{"ssh off", func(c *lockoutConfig) {
			c.put(system.SSHServicePath, schema.SingletonID, map[string]any{"disabled": true})
		}, "the SSH service: it would be off", "the SSH service: it would be off"},
		{"max-sessions, the near miss", func(c *lockoutConfig) {
			c.put(system.SSHServicePath, schema.SingletonID, map[string]any{"max-sessions": num(5)})
		}, "", ""},
	}
	for _, k := range kinds {
		base := newLockoutConfig(t)
		running := base.cfg()
		k.change(base)
		next := base.cfg()
		for _, s := range []struct {
			path recon.SessionPath
			want string
		}{{v4Session, k.v4}, {v6Session, k.v6}} {
			var got []string
			for _, f := range []func(running, next *schema.Config, s recon.SessionPath) string{addressLockout, routeLockout, e.serviceLockout} {
				if w := f(running, next, s.path); w != "" {
					got = append(got, w)
				}
			}
			if strings.Join(got, "; ") != s.want {
				t.Errorf("%s, from %s:\n got %q\nwant %q", k.name, s.path.Source.Addr(), got, s.want)
			}
		}
	}
}

// A session with no network path, the console or the local socket, has nothing to check.
func TestLockoutNeedsANetworkPath(t *testing.T) {
	for _, a := range []Actor{{User: "root"}, {User: "x", Via: "console"}, {User: "x", Source: "192.0.2.10"}, {User: "x", Source: "192.0.2.10", Local: "nonsense"}} {
		if _, ok := sessionPath(a); ok {
			t.Errorf("%+v has a path", a)
		}
	}
	s, ok := sessionPath(Actor{Source: "::ffff:192.0.2.10", Local: "[::ffff:192.0.2.1]:22", Auth: "password"})
	if !ok || s.Source.Addr().String() != "192.0.2.10" || s.Local.String() != "192.0.2.1:22" {
		t.Errorf("an IPv4-mapped session: %v %v", s, ok)
	}
}

// The states triggers could put the box in (15-triggers, Safety): a trigger whose disable action
// would take the session's address away, or whose enable action would turn on a blackhole for its
// source, warns at commit, naming the trigger and what it holds, on both families. The near miss: a
// trigger holding another address doesn't warn, and with no network path nothing does.
func TestLockoutCoversTriggerStates(t *testing.T) {
	e := &Engine{}
	actor := func(s recon.SessionPath) Actor {
		return Actor{User: "alice", Source: s.Source.Addr().String(), Local: s.Local.String(), Auth: s.Auth}
	}
	n := 0
	trigger := func(c *lockoutConfig, name, typ, object string) {
		n++
		id := "01J0000000000000000000TR" + strconv.Itoa(10+n)
		c.put(system.TriggerPath, id, map[string]any{"name": name})
		c.put(system.TriggerActionPath, "a-"+name, map[string]any{"trigger": id, "type": typ, "object": object})
	}
	for _, k := range []struct {
		name   string
		change func(c *lockoutConfig)
		v4, v6 bool
	}{
		{"disabling the IPv4 address", func(c *lockoutConfig) { trigger(c, "wan-down", "disable", "/ip/address/a4") }, true, false},
		{"disabling the IPv6 address", func(c *lockoutConfig) { trigger(c, "wan-down", "disable", "/ipv6/address/a6") }, false, true},
		{"enabling blackholes for the sessions", func(c *lockoutConfig) {
			c.put("/ip/route", "b4", map[string]any{"dst-address": "192.0.2.10/32", "type": "blackhole", "disabled": true})
			c.put("/ipv6/route", "b6", map[string]any{"dst-address": "2001:db8:1::10/128", "type": "blackhole", "disabled": true})
			trigger(c, "four", "enable", "/ip/route/b4")
			trigger(c, "six", "enable", "/ipv6/route/b6")
		}, true, true},
		{"disabling another address, the near miss", func(c *lockoutConfig) {
			c.put("/ip/address", "x4", map[string]any{"interface": "eth2", "address": "203.0.113.1/24"})
			trigger(c, "other", "disable", "/ip/address/x4")
		}, false, false},
	} {
		c := newLockoutConfig(t)
		k.change(c)
		next := c.cfg()
		for _, s := range []struct {
			path recon.SessionPath
			want bool
		}{{v4Session, k.v4}, {v6Session, k.v6}} {
			probs := e.lockoutProblems(next, next, actor(s.path))
			got := false
			for _, p := range probs {
				if p.Code == "W-FW-38" && strings.Contains(p.Message, "is active (it ") {
					got = true
				}
			}
			if got != s.want {
				t.Errorf("%s, from %s: warned=%v %v", k.name, s.path.Source.Addr(), got, probs)
			}
		}
		if probs := e.lockoutProblems(next, next, Actor{User: "root"}); len(probs) != 0 {
			t.Errorf("%s, no network path: %v", k.name, probs)
		}
	}
}

// A web session is held to the web service, and a token to the API service, as an SSH session
// is to sshd, both families. The near misses change the other service, or the same one with the session
// kept in.
func TestLockoutKnowsTheWebAndAPIServices(t *testing.T) {
	e := &Engine{}
	web4 := recon.SessionPath{Source: netip.MustParseAddrPort("192.0.2.10:50000"), Local: netip.MustParseAddrPort("192.0.2.1:443"), Via: "web"}
	web6 := recon.SessionPath{Source: netip.MustParseAddrPort("[2001:db8:1::10]:50000"), Local: netip.MustParseAddrPort("[2001:db8:1::1]:443"), Via: "web"}
	api4, api6 := web4, web6
	api4.Via, api6.Via = "api", "api"
	cases := []struct {
		name   string
		change func(c *lockoutConfig)
		path   recon.SessionPath
		want   string
	}{
		{"web allowed-from leaving a v4 session out", func(c *lockoutConfig) {
			c.put(system.WebServicePath, schema.SingletonID, map[string]any{"allowed-from": []any{"198.51.100.0/24"}})
		}, web4, "the web service: allowed-from wouldn't include 192.0.2.10"},
		{"web allowed-from leaving a v6 session out", func(c *lockoutConfig) {
			c.put(system.WebServicePath, schema.SingletonID, map[string]any{"allowed-from": []any{"198.51.100.0/24"}})
		}, web6, "the web service: allowed-from wouldn't include 2001:db8:1::10"},
		{"web allowed-from keeping the session, the near miss", func(c *lockoutConfig) {
			c.put(system.WebServicePath, schema.SingletonID, map[string]any{"allowed-from": []any{"192.0.2.0/24", "2001:db8:1::/64"}})
		}, web6, ""},
		{"web on another port", func(c *lockoutConfig) {
			c.put(system.WebServicePath, schema.SingletonID, map[string]any{"port": num(8443)})
		}, web4, "the web service: it would no longer listen on port 443"},
		{"web off", func(c *lockoutConfig) {
			c.put(system.WebServicePath, schema.SingletonID, map[string]any{"disabled": true})
		}, web6, "the web service: it would be off"},
		{"ssh narrowed, which a web session does not use", func(c *lockoutConfig) {
			c.put(system.SSHServicePath, schema.SingletonID, map[string]any{"allowed-from": []any{"198.51.100.0/24"}})
		}, web4, ""},
		{"api allowed-from leaving a token's source out", func(c *lockoutConfig) {
			c.put(system.APIServicePath, schema.SingletonID, map[string]any{"allowed-from": []any{"198.51.100.0/24"}})
		}, api6, "the API service: allowed-from wouldn't include 2001:db8:1::10"},
		{"api port moved", func(c *lockoutConfig) {
			c.put(system.APIServicePath, schema.SingletonID, map[string]any{"port": num(8443)})
		}, api4, "the API service: it would no longer listen on port 443"},
		{"web narrowed, which a token does not use", func(c *lockoutConfig) {
			c.put(system.WebServicePath, schema.SingletonID, map[string]any{"allowed-from": []any{"198.51.100.0/24"}})
		}, api4, ""},
	}
	for _, k := range cases {
		base := newLockoutConfig(t)
		base.put(system.APIServicePath, schema.SingletonID, map[string]any{"disabled": false})
		running := base.cfg()
		k.change(base)
		got := e.serviceLockout(running, base.cfg(), k.path)
		if got != k.want {
			t.Errorf("%s:\n got %q\nwant %q", k.name, got, k.want)
		}
		// Whatever the lockout says, the confirm is asked for: managementChanges names the service.
		if k.want != "" {
			svc := system.WebServicePath
			if k.path.Via == "api" {
				svc = system.APIServicePath
			}
			why := e.managementChanges(running, base.cfg(), Actor{User: "alice", Via: k.path.Via, Source: k.path.Source.Addr().String(), Local: k.path.Local.String()}, nil)
			if !slices.ContainsFunc(why, func(s string) bool { return strings.HasPrefix(s, svc+" ") }) {
				t.Errorf("%s: the confirm is not asked for: %v", k.name, why)
			}
		}
	}
	// Control: a commit that changes neither service asks for neither.
	base := newLockoutConfig(t)
	running := base.cfg()
	base.put(system.WebServicePath, schema.SingletonID, map[string]any{"max-sessions": num(5)})
	webActor := Actor{User: "alice", Via: "web", Source: "192.0.2.10", Local: "192.0.2.1:443"}
	if why := e.managementChanges(running, base.cfg(), webActor, nil); len(why) != 0 {
		t.Errorf("max-sessions needs a confirm: %v", why)
	}
	// And an administrator on another channel is not asked for one by a change of the web service.
	base.put(system.WebServicePath, schema.SingletonID, map[string]any{"port": num(8443)})
	if why := e.managementChanges(running, base.cfg(), Actor{User: "alice"}, nil); len(why) != 0 {
		t.Errorf("an actor with no network path is asked for a confirm: %v", why)
	}
	if why := e.managementChanges(running, base.cfg(), webActor, nil); len(why) != 1 {
		t.Errorf("a web session moving the web port: %v", why)
	}
}
