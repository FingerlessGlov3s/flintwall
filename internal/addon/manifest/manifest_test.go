package manifest

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

const good = `{
  "name": "vpn-manager",
  "version": "1.2.0",
  "api-version": 1,
  "publisher": "flintwall",
  "description": "Keeps WireGuard VPN tunnels connected, with forwarded ports",
  "license": "AGPL-3.0-or-later",
  "processes": [{"name": "main", "binary": "bin/x86_64/vpn-manager"}],
  "capabilities": {
    "claims": [{"path": "/interface/wireguard", "fields": ["private-key"]}],
    "publish": ["/interface/wireguard/peer", "/ip/address", "/firewall/service"],
    "events": ["interface.state", "managed.release"],
    "read": ["/interface/wireguard", "/firewall/zone"],
    "secrets": true,
    "network": {
      "outbound": [{"ports": ["tcp/443", "udp/any"], "why": "the provider's API and its servers"}],
      "bind-to-device": true,
      "ping": true
    }
  },
  "resources": {"memory-max": "64M", "cpu-weight": 50, "pids-max": 32},
  "ha": {"/interface/wireguard/peer": "replicate"},
  "objects": [
    {"path": "", "kind": "singleton", "title": "VPN manager", "help": "The provider login.",
     "fields": [{"name": "password", "type": "secret", "help": "The login's password."}]},
    {"path": "tunnel", "kind": "collection", "key": "name", "title": "Managed tunnels", "help": "Tunnels it keeps up.",
     "fields": [
       {"name": "name", "type": "label", "required": true, "help": "Its name."},
       {"name": "interface", "type": "ref", "ref": "/interface/wireguard", "required": true, "help": "The tunnel."},
       {"name": "region", "type": "string", "max-len": 32, "help": "Where."},
       {"name": "handshake-timeout", "type": "duration", "min": 30, "max": 3600, "default": "190s", "help": "Change server after this long without one."},
       {"name": "features", "type": "set", "elem": "enum", "values": ["port-forward", "ipv6"], "help": "What a server must offer."}
     ],
     "status": [{"name": "tunnel-state", "type": "enum", "values": ["up", "down"], "help": "Up or not.", "watchable": true}],
     "grants": [
       {"from": "interface", "fields": ["private-key"]},
       {"from": "interface", "publish": "/interface/wireguard/peer", "scope": "interface"}
     ]}
  ]
}`

func parse(t *testing.T, s string) (*Manifest, error) {
	t.Helper()
	return Parse([]byte(s))
}

// edit applies a change to the good manifest as a generic JSON map, so each test starts from a
// manifest that passes and breaks one thing.
func edit(t *testing.T, f func(m map[string]any)) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(good), &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestGoodManifest(t *testing.T) {
	m, err := parse(t, good)
	if err != nil {
		t.Fatal(err)
	}
	objs, err := m.SchemaObjects()
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != 2 || objs[0].Path != "/addon/vpn-manager" || objs[1].Path != "/addon/vpn-manager/tunnel" {
		t.Fatalf("objects: %+v", objs)
	}
	if objs[1].GrantsIn == nil {
		t.Fatal("the tunnel grants nothing")
	}
	row := schema.NewRow("r1", "").With("interface", schema.Value{}).With("name", schema.Value{})
	if got := objs[1].GrantsIn(row, schema.EmptyConfig()); len(got) != 0 {
		t.Fatalf("a row naming no tunnel granted %+v", got)
	}
	tun := schema.NewID()
	ref, err := schema.Ref("/interface/wireguard").Normalize(tun)
	if err != nil {
		t.Fatal(err)
	}
	got := objs[1].GrantsIn(schema.NewRow("r1", "").With("interface", ref), schema.EmptyConfig())
	want := []schema.Claim{
		{Owner: "addon:vpn-manager", Path: "/interface/wireguard", ID: tun, Fields: []string{"private-key"}},
		{Owner: "addon:vpn-manager", Path: "/interface/wireguard/peer", Publish: true, ScopeField: "interface", ScopeValue: tun},
	}
	if len(got) != 2 || got[0].ID != want[0].ID || got[0].Owner != want[0].Owner || !slices.Equal(got[0].Fields, want[0].Fields) ||
		got[1].Path != want[1].Path || !got[1].Publish || got[1].ScopeField != "interface" || got[1].ScopeValue != tun {
		t.Fatalf("grants: got %+v, want %+v", got, want)
	}
}

func TestManifestRefusals(t *testing.T) {
	cases := []struct {
		name string
		f    func(m map[string]any)
		want string
	}{
		{"unknown key", func(m map[string]any) { m["capabilitys"] = map[string]any{} }, "unknown field"},
		{"bad name", func(m map[string]any) { m["name"] = "VPN" }, "name"},
		{"bad version", func(m map[string]any) { m["version"] = "1.2" }, "version"},
		{"other api", func(m map[string]any) { m["api-version"] = 2 }, "api-version"},
		{"no process", func(m map[string]any) { m["processes"] = []any{} }, "processes"},
		{"binary outside bin", func(m map[string]any) {
			m["processes"] = []any{map[string]any{"name": "main", "binary": "../../bin/sh"}}
		}, "binary"},
		{"binary for another arch", func(m map[string]any) {
			m["processes"] = []any{map[string]any{"name": "main", "binary": "bin/aarch64/x"}}
		}, "binary"},
		{"claim on addon path", func(m map[string]any) {
			caps(m)["claims"] = []any{map[string]any{"path": "/addon/other", "fields": []any{"x"}}}
		}, "claim path"},
		{"claim with no fields", func(m map[string]any) {
			caps(m)["claims"] = []any{map[string]any{"path": "/interface/wireguard", "fields": []any{}}}
		}, "no fields"},
		{"unknown event", func(m map[string]any) { caps(m)["events"] = []any{"everything"} }, "catalogue"},
		{"read secrets", func(m map[string]any) { caps(m)["read"] = []any{"/system/secret"} }, "never readable"},
		{"read another addon", func(m map[string]any) { caps(m)["read"] = []any{"/addon/ddns"} }, "another addon"},
		// S-3: by what a prefix covers, not its text.
		{"read all of system", func(m map[string]any) { caps(m)["read"] = []any{"/system"} }, "never readable"},
		{"read users", func(m map[string]any) { caps(m)["read"] = []any{"/system/user/group"} }, "never readable"},
		{"read every addon", func(m map[string]any) { caps(m)["read"] = []any{"/addon"} }, "another addon"},
		// S-7: no escape sequence reaches the approval screen, in any string.
		{"escape in description", func(m map[string]any) { m["description"] = "VPN\x1b[2A\x1b[J" }, "control character"},
		{"escape in a reason", func(m map[string]any) {
			net(m)["outbound"] = []any{map[string]any{"ports": []any{"tcp/443"}, "why": "api\x1b]0;x\x07"}}
		}, "control character"},
		{"C1 in a help", func(m map[string]any) { objects(m)[1]["help"] = "Tunnels\u009b2A" }, "control character"},
		{"bidi override in a title", func(m map[string]any) { objects(m)[1]["title"] = "Tunnels\u202e" }, "control character"},
		{"newline in a description", func(m map[string]any) { m["description"] = "two\nlines" }, "control character"},
		{"listen below 1024", func(m map[string]any) {
			net(m)["listen"] = []any{map[string]any{"proto": "udp", "port": 53, "why": "dns"}}
		}, "1024"},
		{"outbound with no reason", func(m map[string]any) {
			net(m)["outbound"] = []any{map[string]any{"ports": []any{"tcp/443"}}}
		}, "reason"},
		{"bad port", func(m map[string]any) {
			net(m)["outbound"] = []any{map[string]any{"ports": []any{"icmp/1"}, "why": "x"}}
		}, "port"},
		// Numbers nft would refuse.
		{"outbound port above 65535", func(m map[string]any) {
			net(m)["outbound"] = []any{map[string]any{"ports": []any{"tcp/70000"}, "why": "x"}}
		}, "65535"},
		{"outbound range written backwards", func(m map[string]any) {
			net(m)["outbound"] = []any{map[string]any{"ports": []any{"udp/90-80"}, "why": "x"}}
		}, "low first"},
		{"outbound range ending above 65535", func(m map[string]any) {
			net(m)["outbound"] = []any{map[string]any{"ports": []any{"tcp/80-65536"}, "why": "x"}}
		}, "65535"},
		{"outbound port 0", func(m map[string]any) {
			net(m)["outbound"] = []any{map[string]any{"ports": []any{"tcp/0"}, "why": "x"}}
		}, "65535"},
		{"outbound port with leading zeros", func(m map[string]any) {
			net(m)["outbound"] = []any{map[string]any{"ports": []any{"tcp/0080"}, "why": "x"}}
		}, "65535"},
		{"local port above 65535", func(m map[string]any) { net(m)["local"] = []any{"tcp/99999"} }, "65535"},
		{"bad ha", func(m map[string]any) { m["ha"] = map[string]any{"/x": "sometimes"} }, "replicate"},
		{"pids too high", func(m map[string]any) { m["resources"] = map[string]any{"pids-max": 100000} }, "pids-max"},
		{"cache escapes", func(m map[string]any) { m["cache"] = []any{"../etc"} }, "cache"},
		{"grant beyond capabilities", func(m map[string]any) {
			o := objects(m)[1]
			o["grants"] = []any{map[string]any{"from": "interface", "fields": []any{"mtu"}}}
		}, "don't list"},
		{"publish grant without scope", func(m map[string]any) {
			o := objects(m)[1]
			o["grants"] = []any{map[string]any{"from": "interface", "publish": "/interface/wireguard/peer"}}
		}, "scope"},
		{"scope-by something else", func(m map[string]any) {
			o := objects(m)[1]
			o["grants"] = []any{map[string]any{"from": "interface", "publish": "/interface/wireguard/peer", "scope": "interface", "scope-by": "label"}}
		}, "scope-by"},
		{"scope-by without publish", func(m map[string]any) {
			o := objects(m)[1]
			o["grants"] = []any{map[string]any{"from": "interface", "fields": []any{"private-key"}, "scope-by": "name"}}
		}, "scope-by"},
		{"grant from a non-ref", func(m map[string]any) {
			o := objects(m)[1]
			o["grants"] = []any{map[string]any{"from": "region", "fields": []any{"private-key"}}}
		}, "ref field"},
		{"set-ports grant without the capability", func(m map[string]any) {
			o := objects(m)[1]
			o["fields"] = append(o["fields"].([]any), map[string]any{"name": "port-service", "type": "ref", "ref": "/firewall/service-list", "help": "The service."})
			o["grants"] = []any{map[string]any{"from": "port-service", "set-ports": true}}
		}, "don't list"},
		{"set-ports grant on something other than a service", func(m map[string]any) {
			caps(m)["set-ports"] = true
			o := objects(m)[1]
			o["grants"] = []any{map[string]any{"from": "interface", "set-ports": true}}
		}, "service-list"},
		{"default outside range", func(m map[string]any) {
			o := objects(m)[1]
			fs := o["fields"].([]any)
			fs[3].(map[string]any)["default"] = "5s"
		}, "default"},
		{"unknown type", func(m map[string]any) {
			o := objects(m)[1]
			fs := o["fields"].([]any)
			fs[2].(map[string]any)["type"] = "blob"
		}, "unknown type"},
		{"duplicate object", func(m map[string]any) {
			os := objects(m)
			m["objects"] = []any{os[0], os[1], os[1]}
		}, "twice"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := parse(t, edit(t, c.f))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error containing %q", err, c.want)
			}
		})
	}
}

// A-710: a set-ports grant, with the capability and a ref to a service, is the control the refusals
// above are beside: it parses, is in the approval list, and grants set-ports on the named service
// alone, claiming no field.
func TestSetPortsGrant(t *testing.T) {
	m, err := parse(t, edit(t, func(m map[string]any) {
		caps(m)["set-ports"] = true
		o := objects(m)[1]
		o["fields"] = append(o["fields"].([]any), map[string]any{"name": "port-service", "type": "ref", "ref": "/firewall/service-list", "help": "The service."})
		o["grants"] = []any{map[string]any{"from": "port-service", "set-ports": true}}
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(m.Capabilities.Items(), "set the ports of services granted to it") {
		t.Errorf("not in the approval list: %v", m.Capabilities.Items())
	}
	objs, err := m.SchemaObjects()
	if err != nil {
		t.Fatal(err)
	}
	svc := schema.NewID()
	ref, _ := schema.Ref("/firewall/service-list").Normalize(svc)
	got := objs[1].GrantsIn(schema.NewRow("r1", "").With("port-service", ref), schema.EmptyConfig())
	if len(got) != 1 || !got[0].SetPorts || got[0].Path != ServicePath || got[0].ID != svc || len(got[0].Fields) != 0 || got[0].Publish || got[0].Owner != "addon:vpn-manager" {
		t.Fatalf("grants: %+v", got)
	}
	if got := objs[1].GrantsIn(schema.NewRow("r1", ""), schema.EmptyConfig()); len(got) != 0 {
		t.Fatalf("a row naming no service granted %+v", got)
	}
}

// A-815: host-metrics is a capability the operator approves: in the approval list in its own words,
// so in the hash, and an upgrade that adds it asks for approval of it alone. The same manifest
// without it, the control, has no such item.
func TestHostMetricsIsApproved(t *testing.T) {
	m, err := parse(t, good)
	if err != nil {
		t.Fatal(err)
	}
	const item = "read the box's CPU, memory, load, uptime, disk and interface counters"
	if slices.Contains(m.Capabilities.Items(), item) || m.Capabilities.HostMetrics {
		t.Fatalf("the control asks for host-metrics: %v", m.Capabilities.Items())
	}
	more, err := parse(t, edit(t, func(m map[string]any) { caps(m)["host-metrics"] = true }))
	if err != nil {
		t.Fatal(err)
	}
	if !more.Capabilities.HostMetrics || !slices.Contains(more.Capabilities.Items(), item) {
		t.Errorf("host-metrics isn't in the approval list: %v", more.Capabilities.Items())
	}
	if more.Capabilities.Hash() == m.Capabilities.Hash() {
		t.Error("an approval without host-metrics covers it")
	}
	if got := Added(m.Capabilities, more.Capabilities); !slices.Equal(got, []string{item}) {
		t.Errorf("an upgrade adding host-metrics asks for %v", got)
	}
	if _, err := parse(t, edit(t, func(m map[string]any) { caps(m)["host-metrics"] = "yes" })); err == nil {
		t.Error("host-metrics took a string")
	}
}

func caps(m map[string]any) map[string]any { return m["capabilities"].(map[string]any) }
func net(m map[string]any) map[string]any  { return caps(m)["network"].(map[string]any) }
func objects(m map[string]any) []map[string]any {
	var out []map[string]any
	for _, o := range m["objects"].([]any) {
		out = append(out, o.(map[string]any))
	}
	return out
}

func TestApprovalHashAndUpgradeDifference(t *testing.T) {
	m, err := parse(t, good)
	if err != nil {
		t.Fatal(err)
	}
	same, _ := parse(t, good)
	if m.Capabilities.Hash() != same.Capabilities.Hash() {
		t.Fatal("one list hashed two ways")
	}
	// The order a manifest lists them in doesn't change what's approved.
	reordered, err := parse(t, edit(t, func(x map[string]any) {
		caps(x)["publish"] = []any{"/firewall/service", "/ip/address", "/interface/wireguard/peer"}
	}))
	if err != nil {
		t.Fatal(err)
	}
	if reordered.Capabilities.Hash() != m.Capabilities.Hash() {
		t.Fatal("reordering changed the hash")
	}
	more, err := parse(t, edit(t, func(x map[string]any) { caps(x)["routes"] = true }))
	if err != nil {
		t.Fatal(err)
	}
	if more.Capabilities.Hash() == m.Capabilities.Hash() {
		t.Fatal("an approval for one list would install another")
	}
	if got := Added(m.Capabilities, more.Capabilities); !slices.Equal(got, []string{"routes in tables granted to it"}) {
		t.Fatalf("an upgrade asking for routes shows %q", got)
	}
	less, err := parse(t, edit(t, func(x map[string]any) { net(x)["ping"] = false }))
	if err != nil {
		t.Fatal(err)
	}
	if got := Added(m.Capabilities, less.Capabilities); len(got) != 0 {
		t.Fatalf("an upgrade asking for less needs approval for %q", got)
	}
	// A change of reason is a change of what's shown, so it's approved again.
	why, err := parse(t, edit(t, func(x map[string]any) {
		net(x)["outbound"] = []any{map[string]any{"ports": []any{"tcp/443", "udp/any"}, "why": "something else"}}
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(Added(m.Capabilities, why.Capabilities)) != 1 {
		t.Fatal("a new reason for the same ports wasn't shown")
	}
}

// S-3: a manifest whose prefixes cover secrets, users or other addons, as one installed before Parse
// refused them could, still can't read them; the control, /system/logging under the same /system,
// can (A-795).
func TestReadScopesNeverCoverSecrets(t *testing.T) {
	m, err := parse(t, good)
	if err != nil {
		t.Fatal(err)
	}
	m.Capabilities.Read = []string{"/system", "/addon"}
	for path, want := range map[string]bool{
		"/system/logging":        true,
		"/system/user":           false,
		"/system/user/group":     false,
		"/system/secret":         false,
		"/addon/ddns":            false,
		"/addon/ddns/record":     false,
		"/addon/vpn-manager/tun": true,
	} {
		if got := m.CanRead(path); got != want {
			t.Errorf("CanRead(%s) = %v, want %v", path, got, want)
		}
	}
}

func TestReadScopes(t *testing.T) {
	m, err := parse(t, good)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{
		"/addon/vpn-manager":        true,
		"/addon/vpn-manager/tunnel": true,
		"/addon/vpn-manager-evil":   false,
		"/interface/wireguard":      true,
		"/interface/wireguard/peer": true,
		"/interface/wireguardx":     false,
		"/firewall/zone":            true,
		"/firewall/rule":            false,
		"/system/secret":            false,
		"/addon/ddns":               false,
	} {
		if got := m.CanRead(path); got != want {
			t.Errorf("CanRead(%s) = %v, want %v", path, got, want)
		}
	}
}

// A grant scoped by name carries the named row's name, as the config has it, for a field that names
// an interface by name: a tunnel's addresses. A row that's gone grants nothing.
func TestGrantScopedByName(t *testing.T) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(good), &raw); err != nil {
		t.Fatal(err)
	}
	caps := raw["capabilities"].(map[string]any)
	caps["publish"] = append(caps["publish"].([]any), "/ip/address")
	objects(raw)[1]["grants"] = []any{map[string]any{"from": "interface", "publish": "/ip/address", "scope": "interface", "scope-by": "name"}}
	data, _ := json.Marshal(raw)
	m, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	objs, err := m.SchemaObjects()
	if err != nil {
		t.Fatal(err)
	}
	tun := schema.NewID()
	ref, _ := schema.Ref("/interface/wireguard").Normalize(tun)
	row := schema.NewRow("r1", "").With("interface", ref)
	name, _ := schema.Label.Normalize("vpn0")
	b := schema.EmptyConfig().Edit()
	b.Put("/interface/wireguard", schema.NewRow(tun, "").With("name", name))
	got := objs[1].GrantsIn(row, b.Done())
	if len(got) != 1 || got[0].Path != "/ip/address" || got[0].ScopeField != "interface" || got[0].ScopeValue != "vpn0" {
		t.Fatalf("grants: %+v", got)
	}
	if got := objs[1].GrantsIn(row, schema.EmptyConfig()); len(got) != 0 {
		t.Fatalf("a tunnel that's gone granted %+v", got)
	}
}

// An int field's default in a manifest is a JSON number, and builds as one.
func TestIntDefault(t *testing.T) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(good), &raw); err != nil {
		t.Fatal(err)
	}
	o := objects(raw)[1]
	o["fields"] = append(o["fields"].([]any), map[string]any{"name": "keepalive", "type": "int", "min": 0, "max": 65535, "default": 25, "help": "Seconds."})
	data, _ := json.Marshal(raw)
	m, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	objs, err := m.SchemaObjects()
	if err != nil {
		t.Fatal(err)
	}
	// SchemaObjects checked the default against the type, which a float fails.
	if f := objs[1].Field("keepalive"); f == nil || fmt.Sprint(f.Default) != "25" {
		t.Fatalf("keepalive: %+v", f)
	}
}

// The controls for the refusals above: the edges of the same patterns that are fine.
func TestPortEdgesAreAccepted(t *testing.T) {
	for _, p := range []string{"tcp/1", "tcp/65535", "udp/1-65535", "tcp/80-80", "udp/any"} {
		if !portRE.MatchString(p) || !portsInRange(p) {
			t.Errorf("%s is refused", p)
		}
	}
	for _, p := range []string{"tcp/0", "tcp/65536", "tcp/90-80", "tcp/80-65536", "udp/007", "tcp/70000"} {
		if portRE.MatchString(p) && portsInRange(p) {
			t.Errorf("%s is accepted", p)
		}
	}
}

// A manifest naming a path version 7 split is read as naming its IPv6 twin too (A-5222), and a prefix over the
// old path covers the twin alone, never the rest of /ipv6.
func TestMovedPathsCoverTheirTwins(t *testing.T) {
	m, err := parse(t, edit(t, func(m map[string]any) {
		caps := m["capabilities"].(map[string]any)
		caps["read"] = []any{"/ip/address", "/ip/settings"}
		caps["publish"] = []any{"/ip/address"}
		caps["claims"] = []any{map[string]any{"path": "/ip/address", "fields": []any{"comment"}}}
		objects(m)[1]["grants"] = []any{}
	}))
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{
		"/ip/address":              true,
		"/ipv6/address":            true,
		"/ip/settings/interface":   true,
		"/ipv6/settings":           true,
		"/ipv6/settings/interface": true,
		"/ipv6/pool":               false,
		"/ipv6/neighbor":           false,
		"/ip/neighbor":             false,
	} {
		if got := m.CanRead(path); got != want {
			t.Errorf("CanRead(%s) = %v, want %v", path, got, want)
		}
	}
	if !m.MayPublish("/ip/address") || !m.MayPublish("/ipv6/address") || m.MayPublish("/ipv6/pool") || m.MayPublish("/ipv6/neighbor") {
		t.Error("publish does not follow the twin alone")
	}
	if len(m.ClaimFields("/ipv6/address")) != 1 || m.ClaimFields("/ipv6/pool") != nil {
		t.Error("claims do not follow the twin alone")
	}
	// A prefix over /ip covers the twins of what moved under it, and no more of /ipv6.
	wide, err := parse(t, edit(t, func(m map[string]any) {
		m["capabilities"].(map[string]any)["read"] = []any{"/ip"}
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !wide.CanRead("/ipv6/address") || !wide.CanRead("/ipv6/neighbor") || wide.CanRead("/ipv6/pool") {
		t.Error("a read prefix of /ip is widened wrongly")
	}
	// Control: naming nothing of /ip gains no twin.
	none, err := parse(t, edit(t, func(m map[string]any) {
		caps := m["capabilities"].(map[string]any)
		caps["read"] = []any{"/firewall/zone"}
		caps["publish"] = []any{"/interface/wireguard/peer"}
		caps["claims"] = []any{map[string]any{"path": "/interface/wireguard", "fields": []any{"private-key"}}}
	}))
	if err != nil {
		t.Fatal(err)
	}
	if none.CanRead("/ipv6/address") || none.MayPublish("/ipv6/address") || none.ClaimFields("/ipv6/address") != nil {
		t.Error("a manifest naming nothing of /ip gained a twin")
	}
}
