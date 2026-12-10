package firewall_test

import (
	"flintwall.org/flintwall/internal/schema/ipfam"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// T-LINT-1 and T-LINT-2: each code has a case that fires it, and a near miss that doesn't. Rows go
// through each field's real type, so a value here has passed its own check.

type cfgRow struct {
	path   string
	id     string
	fields map[string]any
}

func row(path string, fields map[string]any) cfgRow { return cfgRow{path: path, fields: fields} }

func zone(name string, ifs ...string) cfgRow {
	return cfgRow{path: fw.ZonePath, id: zoneID(name), fields: map[string]any{"name": name, "interfaces": ifs}}
}

func zoneID(name string) string {
	return fmt.Sprintf("01J%-23X", name)[:3] + strings.ReplaceAll(fmt.Sprintf("%-23X", name), " ", "0")
}

const tid = "01J00000000000000000000000"

var tbl = cfgRow{path: "/routing/table", id: tid, fields: map[string]any{"name": "t1"}}

func policy(from, to string, more ...map[string]any) cfgRow {
	f := map[string]any{"from": zoneWord(from), "to": zoneWord(to)}
	for _, m := range more {
		for k, v := range m {
			f[k] = v
		}
	}
	return row(fw.PolicyPath, f)
}

func zoneWord(n string) string {
	if n == "self" || n == "any" {
		return n
	}
	return zoneID(n)
}

func rule(from, to string, more ...map[string]any) cfgRow {
	f := map[string]any{"from": zoneWord(from), "to": zoneWord(to)}
	for _, m := range more {
		for k, v := range m {
			f[k] = v
		}
	}
	return row(fw.RulePath, f)
}

// npt is an nptv6 row: a ULA inside, a documentation prefix outside, on wan0. A nil value removes a
// field.
func npt(more m) cfgRow {
	f := m{"action": "nptv6", "family": "ipv6", "inside-prefix": "fd00:db8:1::/64", "outside-prefix": "2001:db8:71::/64", "out-interface": "wan0"}
	for k, v := range more {
		if v == nil {
			delete(f, k)
			continue
		}
		f[k] = v
	}
	return nat(f)
}

// secretRef is a reference to a secret, as a write-only field holds one.
var secretRef = schema.SecretRefPrefix + "01J0000000000000000000SECR"

func ctp(name, proto string, more m) cfgRow {
	f := m{"name": name, "protocol": proto}
	for k, v := range more {
		f[k] = v
	}
	return row(fw.TimeoutPath, f)
}

func hlp(name, typ string, more m) cfgRow {
	f := m{"name": name, "type": typ}
	for k, v := range more {
		f[k] = v
	}
	return row(fw.HelperPath, f)
}

func nat(fields map[string]any) cfgRow    { return row(fw.NATPath, fields) }
func mangle(fields map[string]any) cfgRow { return row(fw.ManglePath, fields) }
func alias(fields map[string]any) cfgRow  { return row(fw.AliasPath, fields) }

type m = map[string]any

func build(t testing.TB, rows []cfgRow) *schema.Config {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, c := range rows {
		o := reg.Object(c.path)
		id := c.id
		if id == "" {
			id = fmt.Sprintf("01J00000000000000000000%03d", i)
		}
		rw := schema.NewRow(id, "")
		if o.Kind == schema.Singleton {
			rw = schema.NewRow(schema.SingletonID, "")
		}
		if o.Kind == schema.Ordered {
			rw = schema.NewRow(id, fmt.Sprintf("a%03d", i))
		}
		for name, v := range c.fields {
			f := o.Field(name)
			if f == nil {
				t.Fatalf("%s has no field %s", c.path, name)
			}
			if ss, ok := v.([]string); ok {
				as := make([]any, len(ss))
				for i, s := range ss {
					as[i] = s
				}
				v = as
			}
			val, err := f.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", c.path, name, v, err)
			}
			rw = rw.With(name, val)
		}
		b.Put(c.path, rw)
	}
	return b.Done()
}

func problems(t *testing.T, rows []cfgRow, prev []cfgRow, source string) []schema.Problem {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	cfg := build(t, rows)
	p := cfg
	if prev != nil {
		p = build(t, prev)
	}
	out := schema.ValidateRows(reg, cfg)
	return append(out, schema.ValidateConfig(reg, cfg, p, source)...)
}

func has(list []schema.Problem, code string) bool {
	return slices.ContainsFunc(list, func(p schema.Problem) bool { return p.Code == code })
}

func base() []cfgRow { return []cfgRow{zone("LAN", "lan0"), zone("WAN", "wan0"), zone("DMZ", "dmz0")} }

func wr(rows ...cfgRow) []cfgRow { return append(base(), rows...) }

// lintCase is one code: what fires it, and what comes close and doesn't.
type lintCase struct {
	code          string
	fires, misses []cfgRow
	prevFires     []cfgRow
	prevMiss      []cfgRow
	source        string
}

var tcp443 = m{"protocol": []string{"tcp"}, "dst-port": []string{"443"}}

func wg(more m) cfgRow {
	f := m{"name": "wg0", "listen-port": 51820}
	for k, v := range more {
		f[k] = v
	}
	return row("/interface/wireguard", f)
}

func defaultVia(dev string) cfgRow {
	return row("/ip/route", m{"dst-address": "0.0.0.0/0", "gateway": []string{"198.51.100.1%" + dev}})
}

var lintCases = []lintCase{
	// Where a match can be true (A-4760).
	{code: "E-FW-96", fires: wr(rule("LAN", "WAN", m{"connection-state": []string{"invalid"}})), misses: wr(policy("LAN", "WAN", m{"implicit-invalid-drop": false}), rule("LAN", "WAN", m{"connection-state": []string{"invalid"}}))},
	{code: "E-FW-96", fires: wr(nat(m{"action": "masquerade", "icmp-type": []string{"echo-reply"}})), misses: wr(nat(m{"action": "masquerade", "icmp-type": []string{"echo-request"}}))},
	{code: "E-FW-97", fires: wr(policy("LAN", "DMZ", m{"tracking": "stateless"}), rule("LAN", "DMZ", m{"connection-state": []string{"untracked"}})), misses: wr(policy("LAN", "DMZ", m{"tracking": "stateless"}), rule("LAN", "DMZ", m{"dst-port": []string{"53"}, "protocol": []string{"udp"}}))},
	{code: "N-FW-1", fires: wr(rule("LAN", "WAN", m{"disabled": true, "comment": "Disabled on upgrade: packet-type=multicast could never match."})), misses: wr(rule("LAN", "WAN", m{"disabled": true, "comment": "mine"}))},
	{code: "N-FW-2", fires: wr(rule("LAN", "WAN", m{"comment": "Split on upgrade: port=53 matched the source port or the destination port, so it is two rows."})), misses: wr(rule("LAN", "WAN", m{"comment": "mine"}))},
	{code: "E-FW-01", fires: []cfgRow{zone("A", "x0"), zone("B", "x0")}, misses: []cfgRow{zone("A", "x0"), zone("B", "x1")}},
	{code: "E-FW-02", fires: []cfgRow{{path: fw.ZonePath, id: zoneID("self"), fields: m{"name": "self", "interfaces": []string{"x0"}}}}, misses: []cfgRow{zone("selfish", "x0")}},
	{code: "E-FW-03", fires: wr(policy("LAN", "WAN"), policy("LAN", "WAN")), misses: wr(policy("LAN", "WAN"), policy("WAN", "LAN"))},
	{code: "E-FW-04", fires: wr(policy("any", "WAN")), misses: wr(policy("LAN", "WAN"))},
	{code: "E-FW-05", fires: wr(policy("LAN", "WAN", m{"tracking": "stateless"}), policy("WAN", "LAN", m{"tracking": "stateless"}), nat(m{"action": "masquerade", "out-zone": []string{"WAN"}})),
		misses: wr(policy("LAN", "WAN", m{"tracking": "stateless"}), policy("WAN", "LAN", m{"tracking": "stateless"}), nat(m{"action": "masquerade", "out-zone": []string{"DMZ"}, "in-zone": []string{"DMZ"}}))},
	{code: "E-FW-06", fires: wr(policy("LAN", "WAN", m{"tracking": "stateless", "offload": true})), misses: wr(policy("LAN", "WAN", m{"offload": true}))},
	{code: "E-FW-08", fires: wr(rule("LAN", "WAN", m{"family": "ipv4", "protocol": []string{"ipv6-icmp"}})), misses: wr(rule("LAN", "WAN", m{"family": "ipv6", "protocol": []string{"ipv6-icmp"}}))},
	{code: "E-FW-08", fires: wr(rule("LAN", "WAN", m{"family": "ipv4", "protocol": []string{"58"}})), misses: wr(rule("LAN", "WAN", m{"family": "both", "protocol": []string{"58"}}))},
	{code: "E-FW-08", fires: wr(rule("LAN", "WAN", m{"icmp-type": []string{"8:0"}})), misses: wr(rule("LAN", "WAN", m{"family": "ipv4", "icmp-type": []string{"8:0"}}))},
	{code: "E-FW-09", fires: wr(rule("LAN", "WAN", m{"track": "no", "connection-state": []string{"new"}})), misses: wr(rule("LAN", "WAN", m{"track": "no", "dst-address": []string{"192.0.2.1"}}))},
	// A-3950: an alias add on a track= or stage=raw row is refused; the near miss is the same add on an ordinary row.
	{code: "E-FW-09", fires: wr(alias(m{"name": "a", "type": "host"}), rule("LAN", "WAN", m{"track": "no", "add-src-to-alias": "a"})), misses: wr(alias(m{"name": "a", "type": "host"}), rule("LAN", "WAN", m{"add-src-to-alias": "a"}))},
	{code: "E-FW-09", fires: wr(alias(m{"name": "a", "type": "host"}), rule("WAN", "LAN", m{"stage": "raw", "action": "drop", "add-dst-to-alias": "a"})), misses: wr(alias(m{"name": "a", "type": "host"}), rule("WAN", "LAN", m{"action": "drop", "add-dst-to-alias": "a"}))},
	{code: "E-FW-10", fires: wr(policy("LAN", "WAN", m{"tracking": "stateless"}), rule("LAN", "WAN", m{"connection-state": []string{"new"}})), misses: wr(policy("LAN", "WAN"), rule("LAN", "WAN", m{"connection-state": []string{"new"}}))},
	{code: "E-FW-11", fires: wr(policy("LAN", "WAN", m{"tracking": "stateless"}), row("/ip/route", m{"dst-address": "192.0.2.0/24", "gateway": []string{"198.51.100.1%wan0", "198.51.100.2%dmz0"}})),
		misses: wr(policy("LAN", "WAN", m{"tracking": "stateless"}), row("/ip/route", m{"dst-address": "192.0.2.0/24", "gateway": []string{"198.51.100.1%wan0", "198.51.100.2%wan0"}}))},
	{code: "E-FW-12", fires: wr(policy("LAN", "self", m{"tracking": "stateless"})), misses: wr(policy("LAN", "self"))},
	{code: "E-FW-14", fires: wr(rule("LAN", "WAN", m{"in-interface": "wan0"})), misses: wr(rule("LAN", "WAN", m{"in-interface": "lan0"}))},
	{code: "E-FW-15", fires: wr(rule("LAN", "self", m{"out-interface": "wan0"})), misses: wr(rule("LAN", "self", m{"in-interface": "lan0"}))},
	{code: "E-FW-16", fires: wr(rule("LAN", "self", m{"track": "no"})), misses: wr(rule("LAN", "WAN", m{"track": "no"}))},
	{code: "E-FW-17", fires: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "out-zone": []string{"WAN"}})), misses: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "in-zone": []string{"WAN"}}))},
	{code: "E-FW-18", fires: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "dst-port": []string{"80"}})), misses: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "protocol": []string{"tcp"}, "dst-port": []string{"80"}}))},
	{code: "E-FW-19", fires: wr(nat(m{"action": "dest-nat", "to-addresses": "2001:db8::1"})), misses: wr(nat(m{"action": "dest-nat", "family": "ipv6", "to-addresses": "2001:db8::1"}))},
	{code: "E-FW-20", fires: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "companion-accept": true})), misses: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "companion-accept": true, "companion-from": "WAN", "companion-to": "LAN"}))},
	{code: "E-FW-21", fires: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "in-zone": []string{"WAN"}}), nat(m{"action": "dest-nat", "to-addresses": "192.0.2.2", "in-zone": []string{"WAN"}})),
		misses: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "in-zone": []string{"WAN"}, "dst-address": []string{"198.51.100.1"}}), nat(m{"action": "dest-nat", "to-addresses": "192.0.2.2", "in-zone": []string{"WAN"}, "dst-address": []string{"198.51.100.2"}}))},
	{code: "E-FW-60", fires: wr(rule("LAN", "WAN", m{"protocol": []string{"tcp"}, "nth": "4:7"})), misses: wr(rule("LAN", "WAN", m{"protocol": []string{"tcp"}, "nth": "4:3"}))},
	{code: "E-FW-94", fires: wr(mangle(m{"chain": "prerouting", "action": "change-dscp", "new-dscp": "af11", "passthrough": false, "connection-limit": "20", "dst-limit": "10/second,src-address"})), misses: wr(mangle(m{"chain": "prerouting", "action": "change-dscp", "new-dscp": "af11", "passthrough": true, "connection-limit": "20", "dst-limit": "10/second,src-address"}))},
	{code: "E-FW-22", fires: wr(mangle(m{"chain": "prerouting", "action": "mark-packet"})), misses: wr(mangle(m{"chain": "prerouting", "action": "mark-packet", "new-packet-mark": "p1"}))},
	{code: "E-FW-23", fires: wr(mangle(m{"chain": "raw-prerouting", "action": "mark-connection", "new-connection-mark": "c1"})), misses: wr(mangle(m{"chain": "prerouting", "action": "mark-connection", "new-connection-mark": "c1"}))},
	{code: "E-FW-24", fires: wr(mangle(m{"chain": "forward", "action": "mark-routing", "new-routing-mark": "r1"})), misses: wr(mangle(m{"chain": "prerouting", "action": "mark-routing", "new-routing-mark": "r1"}))},
	{code: "E-FW-25", fires: wr(mangle(m{"chain": "prerouting", "action": "change-mss"})), misses: wr(mangle(m{"chain": "forward", "action": "change-mss"}))},
	{code: "E-FW-26", fires: wr(mangle(m{"chain": "forward", "action": "change-mss", "new-mss": 1400, "tcp-mss": "1000-1300"})), misses: wr(mangle(m{"chain": "forward", "action": "change-mss", "new-mss": 1200, "tcp-mss": "1000-1300"}))},
	{code: "E-FW-27", fires: wr(mangle(m{"chain": "prerouting", "action": "mark-packet", "new-packet-mark": "same"}), mangle(m{"chain": "prerouting", "action": "mark-connection", "new-connection-mark": "same"})),
		misses: wr(mangle(m{"chain": "prerouting", "action": "mark-packet", "new-packet-mark": "one"}), mangle(m{"chain": "prerouting", "action": "mark-connection", "new-connection-mark": "two"}))},
	{code: "E-FW-28", fires: wr(alias(m{"name": "a", "type": "host", "entries": []string{"2001:DB8::1", "2001:db8:0::1"}})), misses: wr(alias(m{"name": "a", "type": "host", "entries": []string{"2001:db8::1", "2001:db8::2"}}))},
	{code: "E-FW-31", fires: wr(row(fw.ServicePath, m{"name": "s", "protocol": []string{"icmp"}, "dst-port": []string{"80"}})), misses: wr(row(fw.ServicePath, m{"name": "s", "protocol": []string{"tcp"}, "dst-port": []string{"80"}}))},
	{code: "E-FW-32", fires: wr(row(fw.ServicePath, m{"name": "a", "members": []string{"b"}}), row(fw.ServicePath, m{"name": "b", "members": []string{"a"}})), misses: wr(row(fw.ServicePath, m{"name": "a", "members": []string{"b"}}), row(fw.ServicePath, m{"name": "b", "protocol": []string{"tcp"}}))},
	{code: "E-FW-33", fires: wr(row(fw.ServicePath, m{"name": "https", "protocol": []string{"tcp"}, "dst-port": []string{"8443"}})), misses: wr(row(fw.ServicePath, m{"name": "my-https", "protocol": []string{"tcp"}, "dst-port": []string{"8443"}})), prevFires: base()},
	{code: "E-FW-36", fires: wr(alias(m{"name": "a", "type": "nested", "members": []string{"b"}}), alias(m{"name": "b", "type": "nested", "members": []string{"a"}})), misses: wr(alias(m{"name": "a", "type": "nested", "members": []string{"b"}}), alias(m{"name": "b", "type": "host"}))},
	{code: "E-FW-37", fires: wr(alias(m{"name": "a", "type": "network", "entries": []string{"192.0.2.1/24"}})), misses: wr(alias(m{"name": "a", "type": "network", "entries": []string{"192.0.2.0/24"}}))},
	{code: "E-FW-38", fires: wr(rule("LAN", "WAN", m{"src-alias": "gone"})), misses: wr(alias(m{"name": "here", "type": "host", "entries": []string{"192.0.2.1", "2001:db8::1"}}), rule("LAN", "WAN", m{"src-alias": "here"}))},
	{code: "E-FW-39", fires: wr(rule("LAN", "WAN", m{"name": "x"}), rule("LAN", "DMZ", m{"name": "x"})), misses: wr(rule("LAN", "WAN", m{"name": "x"}), rule("LAN", "DMZ", m{"name": "y"}))},
	{code: "E-FW-41", fires: wr(rule("LAN", "WAN", m{"dst-service": []string{"https", "nothing"}})), misses: wr(rule("LAN", "WAN", m{"dst-service": []string{"https", "dns"}}))},
	{code: "E-FW-41", fires: wr(rule("WAN", "LAN", m{"src-service": []string{"nothing"}})), misses: wr(rule("WAN", "LAN", m{"src-service": []string{"dns"}}))},
	{code: "E-FW-41", fires: wr(row("/routing/rule", m{"action": "blackhole", "dst-service": []string{"nothing"}})), misses: wr(row("/routing/rule", m{"action": "blackhole", "dst-service": []string{"https"}}))},
	{code: "E-RULE-SERVICE", fires: wr(row("/routing/rule", m{"action": "blackhole", "dst-service": []string{"ping"}})), misses: wr(row("/routing/rule", m{"action": "blackhole", "dst-service": []string{"gre"}}))},
	{code: "E-FW-42", fires: wr(nat(m{"action": "source-nat", "to-addresses": "203.0.113.127/29", "out-interface": "wan0"})), misses: wr(nat(m{"action": "source-nat", "to-addresses": "203.0.113.120/29", "out-interface": "wan0"}))},
	{code: "E-FW-42", fires: wr(nat(m{"action": "source-nat", "family": "ipv6", "to-addresses": "2001:db8::9-2001:db8::1", "out-interface": "wan0"})), misses: wr(nat(m{"action": "source-nat", "family": "ipv6", "to-addresses": "2001:db8::1-2001:db8::9", "out-interface": "wan0"}))},
	// On the WAN's subnet, an address the box doesn't have can't get replies. One it has can, and so can a range routed to it.
	{code: "W-FW-48", fires: wr(row("/ip/address", m{"address": "198.51.100.2/24", "interface": "wan0"}), nat(m{"action": "source-nat", "to-addresses": "198.51.100.2-198.51.100.3", "out-interface": "wan0"})),
		misses: wr(row("/ip/address", m{"address": "198.51.100.2/24", "interface": "wan0"}), row("/ip/address", m{"address": "198.51.100.3/24", "interface": "wan0"}), nat(m{"action": "source-nat", "to-addresses": "198.51.100.2-198.51.100.3", "out-interface": "wan0"}))},
	{code: "W-FW-48", fires: wr(row("/ipv6/address", m{"address": "2001:db8:1::2/64", "interface": "wan0"}), nat(m{"action": "source-nat", "family": "ipv6", "to-addresses": "2001:db8:1::10", "out-zone": []string{"WAN"}})),
		misses: wr(row("/ipv6/address", m{"address": "2001:db8:1::2/64", "interface": "wan0"}), nat(m{"action": "source-nat", "family": "ipv6", "to-addresses": "2001:db8:2::10", "out-zone": []string{"WAN"}}))},
	{code: "W-FW-49", fires: wr(row("/ip/address", m{"address": "198.51.100.2/24", "interface": "wan0"}), nat(m{"action": "source-nat", "to-addresses": "198.51.100.0/30", "out-interface": "wan0"})),
		misses: wr(row("/ip/address", m{"address": "198.51.100.2/24", "interface": "wan0"}), nat(m{"action": "source-nat", "to-addresses": "203.0.113.0/30", "out-interface": "wan0"}))},
	// A-174 and A-175: feeds with their own Authorization, and the database from a mirror.
	{code: "W-FW-54", fires: wr(alias(m{"name": "a", "type": "url-refresh", "url": "http://lists.example.org/x", "allow-http": true, "url-auth": secretRef})),
		misses: wr(alias(m{"name": "a", "type": "url-refresh", "url": "https://lists.example.org/x", "url-auth": secretRef}))},
	{code: "W-FW-54", fires: wr(row(fw.DBPath, m{"provider": "maxmind", "account-id": "1", "license-key": secretRef, "url": "http://mirror.example.org/{edition}.tar.gz", "allow-http": true})),
		misses: wr(row(fw.DBPath, m{"provider": "maxmind", "account-id": "1", "license-key": secretRef, "url": "https://mirror.example.org/{edition}.tar.gz"}))},
	{code: "E-FW-48", fires: wr(row(fw.DBPath, m{"provider": "maxmind", "account-id": "1", "license-key": secretRef, "url": "https://mirror.example.org/GeoLite2-Country.tar.gz"})),
		misses: wr(row(fw.DBPath, m{"provider": "maxmind", "account-id": "1", "license-key": secretRef, "url": "https://mirror.example.org/{edition}.tar.gz"}))},
	{code: "E-FW-48", fires: wr(row(fw.DBPath, m{"provider": "maxmind", "account-id": "1", "license-key": secretRef, "url": "ftp://mirror.example.org/{edition}"})),
		misses: wr(row(fw.DBPath, m{"provider": "maxmind", "account-id": "1", "license-key": secretRef, "url": "http://mirror.example.org/{edition}", "allow-http": true}))},
	// Plain HTTP carries the account id and licence key, so it is refused unless allowed.
	{code: "E-FW-48", fires: wr(row(fw.DBPath, m{"provider": "maxmind", "account-id": "1", "license-key": secretRef, "url": "http://mirror.example.org/{edition}.tar.gz"})),
		misses: wr(row(fw.DBPath, m{"provider": "maxmind", "account-id": "1", "license-key": secretRef, "url": "http://mirror.example.org/{edition}.tar.gz", "allow-http": true}))},
	{code: "E-FW-48", fires: wr(row(fw.DBPath, m{"provider": "maxmind", "account-id": "1", "license-key": secretRef, "url": "http://[2001:db8::1]/{edition}.tar.gz"})),
		misses: wr(row(fw.DBPath, m{"provider": "maxmind", "account-id": "1", "license-key": secretRef, "url": "https://[2001:db8::1]/{edition}.tar.gz"}))},
	{code: "E-FW-37", fires: wr(alias(m{"name": "a", "type": "geoip"})), misses: wr(alias(m{"name": "a", "type": "geoip", "geoip-continent": []string{"EU"}}))},
	{code: "E-WHEN", fires: wr(alias(m{"name": "a", "type": "host", "url-auth": secretRef})), misses: wr(alias(m{"name": "a", "type": "url-import", "url": "https://lists.example.org/x", "url-auth": secretRef}))},
	{code: "E-WHEN", fires: wr(alias(m{"name": "a", "type": "bgp-asn", "asn": []any{64500}, "geoip-continent": []string{"EU"}})), misses: wr(alias(m{"name": "a", "type": "geoip", "geoip-continent": []string{"EU"}}))},
	{code: "E-WHEN", fires: wr(row(fw.DBPath, m{"provider": "maxmind", "account-id": "1", "license-key": secretRef, "city-file": "/x.mmdb"})), misses: wr(row(fw.DBPath, m{"provider": "file", "file": "/c.mmdb", "city-file": "/x.mmdb"}))},
	// A-173: NPTv6, IPv6 alone.
	{code: "E-FW-49", fires: wr(npt(m{"family": "ipv4"})), misses: wr(npt(m{"family": "ipv6"}))},
	{code: "E-FW-49", fires: wr(npt(m{"family": "both"})), misses: wr(npt(nil))},
	{code: "E-FW-49", fires: wr(npt(m{"family": nil})), misses: wr(npt(nil))},
	{code: "E-FW-49", fires: wr(npt(m{"inside-prefix": "10.1.0.0/24", "outside-prefix": "198.51.100.0/24"})), misses: wr(npt(nil))},
	{code: "E-FW-49", fires: wr(npt(m{"outside-prefix": "2001:db8:71::/56"})), misses: wr(npt(m{"outside-prefix": "2001:db8:72::/64"}))},
	{code: "E-FW-49", fires: wr(npt(m{"outside-prefix": "fd00:db8:1::/64"})), misses: wr(npt(m{"outside-prefix": "fd00:db8:2::/64"}))},
	{code: "E-FW-22", fires: wr(npt(m{"out-interface": nil})), misses: wr(npt(nil))},
	{code: "E-WHEN", fires: wr(npt(m{"to-addresses": "2001:db8:71::1"})), misses: wr(npt(nil))},
	{code: "E-WHEN", fires: wr(npt(m{"src-address": []string{"fd00:db8:1::5"}})), misses: wr(npt(m{"name": "named"}))},
	{code: "E-WHEN", fires: wr(nat(m{"action": "masquerade", "out-interface": "wan0", "inside-prefix": "fd00:db8:1::/64"})), misses: wr(nat(m{"action": "masquerade", "out-interface": "wan0"}))},
	{code: "E-FW-50", fires: wr(npt(m{"proxy-ndp": true})), misses: wr(row("/ipv6/settings/interface", m{"interface": "wan0", "proxy-ndp": true}), npt(m{"proxy-ndp": true}))},
	{code: "W-FW-55", fires: wr(row("/ipv6/address", m{"address": "2001:db8:71::1/64", "interface": "wan0"}), npt(nil)),
		misses: wr(row("/ipv6/address", m{"address": "2001:db8:71::1/64", "interface": "wan0"}), row("/ipv6/settings/interface", m{"interface": "wan0", "proxy-ndp": true}), npt(m{"proxy-ndp": true}))},
	// A-339: the hold and the hosts always answered for are proxy-ndp's, and a host is one the row translates.
	// A-2382: the cap on the proxy entries is proxy-ndp's too.
	{code: "E-WHEN", fires: wr(npt(m{"proxy-ndp-max": 100})), misses: wr(row("/ipv6/settings/interface", m{"interface": "wan0", "proxy-ndp": true}), npt(m{"proxy-ndp": true, "proxy-ndp-max": 100}))},
	{code: "E-WHEN", fires: wr(npt(m{"proxy-ndp-hold": "10m"})), misses: wr(row("/ipv6/settings/interface", m{"interface": "wan0", "proxy-ndp": true}), npt(m{"proxy-ndp": true, "proxy-ndp-hold": "10m"}))},
	{code: "E-WHEN", fires: wr(npt(m{"proxy-ndp-addresses": []string{"2001:db8:71::80"}})),
		misses: wr(row("/ipv6/settings/interface", m{"interface": "wan0", "proxy-ndp": true}), npt(m{"proxy-ndp": true, "proxy-ndp-hold": "unlimited", "proxy-ndp-addresses": []string{"2001:db8:71::80", "fd00:db8:1::25"}}))},
	{code: "E-WHEN", fires: wr(nat(m{"action": "masquerade", "out-interface": "wan0", "proxy-ndp-hold": "10m"})), misses: wr(nat(m{"action": "masquerade", "out-interface": "wan0"}))},
	{code: "E-FW-49", fires: wr(row("/ipv6/settings/interface", m{"interface": "wan0", "proxy-ndp": true}), npt(m{"proxy-ndp": true, "proxy-ndp-addresses": []string{"2001:db8:99::80"}})),
		misses: wr(row("/ipv6/settings/interface", m{"interface": "wan0", "proxy-ndp": true}), npt(m{"proxy-ndp": true, "proxy-ndp-addresses": []string{"2001:db8:71::80"}}))},
	{code: "W-FW-55", fires: wr(row("/ipv6/address", m{"address": "2001:db8:71::1/64", "interface": "wan0"}), npt(nil)),
		misses: wr(row("/ipv6/address", m{"address": "2001:db8:70::1/64", "interface": "wan0"}), npt(nil))},
	// Two on one interface, from two inside prefixes, are no conflict.
	{code: "E-FW-21", fires: wr(npt(nil), npt(m{"outside-prefix": "2001:db8:72::/64"})), misses: wr(npt(nil), npt(m{"inside-prefix": "fd00:db8:2::/64", "outside-prefix": "2001:db8:72::/64"}))},
	// A-112, A-250: helpers.
	{code: "E-FW-51", fires: wr(hlp("f", "ftp", m{"protocol": "udp"})), misses: wr(hlp("f", "ftp", m{"protocol": "tcp"}))},
	{code: "E-FW-52", fires: wr(hlp("i", "irc", nil)), misses: wr(hlp("i", "irc", m{"l3proto": "ipv4"}))},
	{code: "E-FW-52", fires: wr(hlp("i", "netbios-ns", m{"l3proto": "ipv6"})), misses: wr(hlp("i", "tftp", m{"l3proto": "ipv6"}))},
	{code: "E-FW-53", fires: wr(hlp("f", "ftp", nil), rule("LAN", "WAN", m{"helper": "other"})), misses: wr(hlp("f", "ftp", nil), rule("LAN", "WAN", m{"helper": "f"}))},
	{code: "E-FW-54", fires: wr(hlp("f", "ftp", nil), rule("LAN", "WAN", m{"action": "drop", "helper": "f"})), misses: wr(hlp("f", "ftp", nil), rule("LAN", "WAN", m{"action": "accept", "helper": "f"}))},
	{code: "E-FW-54", fires: wr(hlp("f", "ftp", nil), rule("LAN", "WAN", m{"track": "no", "helper": "f"})), misses: wr(hlp("f", "ftp", nil), rule("LAN", "WAN", m{"track": "default", "helper": "f"}))},
	{code: "E-FW-07", fires: wr(hlp("f", "ftp", nil), policy("LAN", "WAN", m{"tracking": "stateless"}), rule("LAN", "WAN", m{"helper": "f"})),
		misses: wr(hlp("f", "ftp", nil), policy("LAN", "WAN", m{"tracking": "stateful"}), rule("LAN", "WAN", m{"helper": "f"}))},
	{code: "W-FW-23", fires: wr(hlp("f", "ftp", nil), rule("LAN", "WAN", m{"helper": "f"})), prevFires: base(), misses: wr(hlp("f", "ftp", nil), rule("LAN", "WAN", m{"helper": "f"}))},
	{code: "W-FW-56", fires: wr(hlp("f", "ftp", m{"disabled": true}), rule("LAN", "WAN", m{"helper": "f"})), misses: wr(hlp("f", "ftp", m{"disabled": false}), rule("LAN", "WAN", m{"helper": "f"}))},
	{code: "W-FW-57", fires: wr(hlp("s", "sip", nil), rule("LAN", "WAN", m{"helper": "s"})), misses: wr(hlp("s", "tftp", nil), rule("LAN", "WAN", m{"helper": "s"}))},
	{code: "W-FW-58", fires: wr(hlp("f", "ftp", nil), rule("LAN", "WAN")), misses: wr(hlp("f", "ftp", nil), rule("LAN", "WAN", m{"helper": "f"}))},
	{code: "W-FW-59", fires: wr(hlp("f", "ftp", m{"l3proto": "ipv6"}), rule("LAN", "WAN", m{"family": "ipv4", "helper": "f"})), misses: wr(hlp("f", "ftp", m{"l3proto": "ipv4"}), rule("LAN", "WAN", m{"family": "ipv4", "helper": "f"}))},
	{code: "W-FW-59", fires: wr(hlp("f", "ftp", nil), rule("LAN", "WAN", m{"protocol": []string{"udp"}, "helper": "f"})), misses: wr(hlp("f", "ftp", nil), rule("LAN", "WAN", m{"protocol": []string{"tcp"}, "helper": "f"}))},
	{code: "W-FW-60", fires: wr(hlp("f", "ftp", nil), rule("LAN", "WAN", m{"helper": "f"}), rule("WAN", "LAN", m{"connection-type": []string{"tftp"}})),
		misses: wr(hlp("f", "ftp", nil), rule("LAN", "WAN", m{"helper": "f"}), rule("WAN", "LAN", m{"connection-type": []string{"ftp"}}))},
	// A-171: timeout policies.
	{code: "E-WHEN", fires: wr(ctp("t", "tcp", m{"udp-timeout": 5})), misses: wr(ctp("t", "udp", m{"udp-timeout": 5}))},
	{code: "E-FW-45", fires: wr(ctp("t", "tcp", nil), rule("LAN", "WAN", m{"ct-timeout-policy": []string{"other"}})), misses: wr(ctp("t", "tcp", nil), rule("LAN", "WAN", m{"ct-timeout-policy": []string{"t"}}))},
	{code: "E-FW-45", fires: wr(policy("LAN", "WAN", m{"ct-timeout-policy": []string{"other"}})), misses: wr(ctp("other", "udp", nil), policy("LAN", "WAN", m{"ct-timeout-policy": []string{"other"}}))},
	// Two for TCP, where one is IPv4's and the other IPv6's, is no overlap.
	{code: "E-FW-46", fires: wr(ctp("a", "tcp", nil), ctp("b", "tcp", m{"l3proto": "ipv6"}), rule("LAN", "WAN", m{"ct-timeout-policy": []string{"a", "b"}})),
		misses: wr(ctp("a", "tcp", m{"l3proto": "ipv4"}), ctp("b", "tcp", m{"l3proto": "ipv6"}), rule("LAN", "WAN", m{"ct-timeout-policy": []string{"a", "b"}}))},
	{code: "E-FW-47", fires: wr(ctp("t", "tcp", nil), rule("LAN", "WAN", m{"action": "drop", "ct-timeout-policy": []string{"t"}})), misses: wr(ctp("t", "tcp", nil), rule("LAN", "WAN", m{"ct-timeout-policy": []string{"t"}}))},
	{code: "E-FW-47", fires: wr(ctp("t", "tcp", nil), rule("LAN", "WAN", m{"track": "no", "ct-timeout-policy": []string{"t"}})), misses: wr(ctp("t", "tcp", nil), rule("LAN", "WAN", m{"track": "default", "ct-timeout-policy": []string{"t"}}))},
	{code: "E-FW-47", fires: wr(ctp("t", "tcp", nil), policy("LAN", "WAN", m{"tracking": "stateless", "ct-timeout-policy": []string{"t"}})), misses: wr(ctp("t", "tcp", nil), policy("LAN", "WAN", m{"tracking": "stateful", "ct-timeout-policy": []string{"t"}}))},
	{code: "W-FW-52", fires: wr(ctp("t", "tcp", m{"disabled": true}), rule("LAN", "WAN", m{"ct-timeout-policy": []string{"t"}})), misses: wr(ctp("t", "tcp", m{"disabled": false}), rule("LAN", "WAN", m{"ct-timeout-policy": []string{"t"}}))},
	{code: "W-FW-53", fires: wr(ctp("t", "tcp", nil), rule("LAN", "WAN", m{"protocol": []string{"udp"}, "ct-timeout-policy": []string{"t"}})), misses: wr(ctp("t", "tcp", nil), rule("LAN", "WAN", m{"protocol": []string{"udp", "tcp"}, "ct-timeout-policy": []string{"t"}}))},
	{code: "W-FW-53", fires: wr(ctp("t", "tcp", m{"l3proto": "ipv6"}), rule("LAN", "WAN", m{"family": "ipv4", "ct-timeout-policy": []string{"t"}})), misses: wr(ctp("t", "tcp", m{"l3proto": "ipv6"}), rule("LAN", "WAN", m{"family": "ipv6", "ct-timeout-policy": []string{"t"}}))},
	{code: "W-FW-50", fires: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "in-interface": "wan0", "static-port": true})), misses: wr(nat(m{"action": "masquerade", "out-interface": "wan0", "static-port": false}))},
	{code: "E-FW-43", fires: wr(rule("LAN", "WAN", m{"dst-service": []string{"https"}, "dst-port": []string{"443"}, "protocol": []string{"tcp"}})), misses: wr(rule("LAN", "WAN", m{"dst-service": []string{"https"}, "src-port": []string{"443"}, "protocol": []string{"tcp"}}))},
	{code: "E-FW-43", fires: wr(nat(m{"action": "masquerade", "src-service": []string{"dns"}, "src-port": []string{"53"}, "protocol": []string{"udp"}})), misses: wr(nat(m{"action": "masquerade", "src-service": []string{"dns"}, "dst-port": []string{"53"}, "protocol": []string{"udp"}}))},
	{code: "E-FW-20", fires: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "dst-service": []string{"https"}, "companion-accept": true, "companion-from": "WAN", "companion-to": "LAN"})),
		misses: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "companion-accept": true, "companion-from": "WAN", "companion-to": "LAN"}))},

	{code: "W-FW-01", fires: wr(row("/ip/address", m{"address": "192.0.2.1/24", "interface": "other0"})), misses: wr(row("/ip/address", m{"address": "192.0.2.1/24", "interface": "lan0"}))},
	// A bridge's port and a bond's member are defined, in no zone, and aren't denied: the firewall sees what they're part of.
	{code: "W-FW-01", fires: wr(row("/interface/ethernet", m{"name": "other0"})), misses: wr(row("/interface/ethernet", m{"name": "other0"}), row("/interface/bridge/port", m{"interface": "other0", "bridge": "br9"}))},
	{code: "W-FW-01", fires: wr(row("/interface/ethernet", m{"name": "other0"})), misses: wr(zone("B", "bond9"), row("/interface/ethernet", m{"name": "other0"}), row("/interface/bond", m{"name": "bond9", "slaves": []string{"other0"}}))},
	// A PPPoE client's Ethernet parent carries no IP (A-862). Positive control: the same parent with the client
	// disabled still warns, and the session's own interface, in no zone, still warns.
	{code: "W-FW-01", fires: wr(row("/interface/ethernet", m{"name": "eth9"}), row("/interface/pppoe-client", m{"name": "pppoe0", "interface": "eth9", "disabled": true})), misses: wr(zone("W", "pppoe0"), row("/interface/ethernet", m{"name": "eth9"}), row("/interface/pppoe-client", m{"name": "pppoe0", "interface": "eth9"}))},
	{code: "W-FW-01", fires: wr(row("/interface/ethernet", m{"name": "eth9"}), row("/interface/pppoe-client", m{"name": "pppoe0", "interface": "eth9"}), row("/ip/address", m{"address": "192.0.2.1/24", "interface": "pppoe0"})), misses: wr(zone("W", "pppoe0"), row("/interface/ethernet", m{"name": "eth9"}), row("/interface/pppoe-client", m{"name": "pppoe0", "interface": "eth9"}), row("/ip/address", m{"address": "192.0.2.1/24", "interface": "pppoe0"}))},
	{code: "W-FW-02", fires: []cfgRow{zone("EMPTY")}, misses: []cfgRow{zone("FULL", "x0")}},
	{code: "W-FW-03", fires: wr(policy("LAN", "WAN", m{"tracking": "stateless"})), misses: wr(policy("LAN", "WAN", m{"tracking": "stateless"}), policy("WAN", "LAN", m{"tracking": "stateless"}))},
	{code: "W-FW-04", fires: wr(policy("LAN", "WAN", m{"tracking": "stateless"}), policy("WAN", "LAN", m{"tracking": "stateless"})), misses: wr(policy("LAN", "WAN", m{"tracking": "stateless"}), policy("WAN", "LAN", m{"tracking": "stateless", "default-action": "accept"}), rule("LAN", "WAN"))},
	{code: "W-FW-05", fires: wr(policy("LAN", "WAN", m{"tracking": "stateless"}), row("/routing/rule", m{"interface": "lan0", "table": "main"})), misses: wr(policy("LAN", "WAN", m{"tracking": "stateless"}), row("/routing/rule", m{"src-address": "192.0.2.0/24", "table": "main"}))},
	{code: "W-FW-06", fires: wr(row("/ip/address", m{"address": "203.0.113.1/24", "interface": "dmz0"}), policy("WAN", "DMZ", m{"tracking": "stateless"}), policy("DMZ", "WAN", m{"tracking": "stateless"}), nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "dst-address": []string{"203.0.113.5"}, "companion-from": "WAN", "companion-to": "LAN"})),
		misses: wr(row("/ip/address", m{"address": "203.0.113.1/24", "interface": "dmz0"}), nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "dst-address": []string{"203.0.113.5"}, "companion-from": "WAN", "companion-to": "LAN"}))},
	{code: "W-FW-07", fires: wr(policy("LAN", "WAN", m{"offload": true}), tbl, row("/routing/rule", m{"interface": "lan0", "table": tid, "action": "lookup-only-in-table"}), row(fw.SetPath, m{"flow-offload": "software"})),
		misses: wr(policy("LAN", "WAN", m{"offload": false}), tbl, row("/routing/rule", m{"interface": "lan0", "table": tid, "action": "lookup-only-in-table"}), row(fw.SetPath, m{"flow-offload": "software"}))},
	{code: "W-FW-08", fires: wr(policy("LAN", "WAN", m{"implicit-established": false})), misses: wr(policy("LAN", "WAN"))},
	{code: "W-FW-09", fires: wr(policy("LAN", "WAN", m{"tracking": "stateless"}), policy("WAN", "LAN", m{"tracking": "stateless"}), rule("LAN", "WAN", m{"track": "yes"})), misses: wr(policy("LAN", "WAN", m{"tracking": "stateless"}), policy("WAN", "LAN", m{"tracking": "stateless"}), rule("LAN", "WAN", m{"track": "yes"}), rule("WAN", "LAN", m{"track": "yes"}))},
	{code: "W-FW-10", fires: wr(alias(m{"name": "v4only", "type": "host", "entries": []string{"192.0.2.1"}}), rule("LAN", "WAN", m{"src-alias": "v4only", "action": "drop"}), rule("LAN", "WAN", tcp443)),
		misses: wr(alias(m{"name": "v4only", "type": "host", "entries": []string{"192.0.2.1"}}), rule("LAN", "WAN", m{"src-alias": "v4only", "action": "drop", "family": "ipv4"}), rule("LAN", "WAN", tcp443))},
	{code: "W-FW-12", fires: wr(rule("LAN", "WAN"), rule("LAN", "WAN", tcp443)), misses: wr(rule("LAN", "WAN", tcp443), rule("LAN", "WAN"))},
	{code: "W-FW-13", fires: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "hairpin": "auto", "companion-from": "WAN", "companion-to": "LAN"})), misses: wr(rule("LAN", "LAN"), nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "hairpin": "auto", "companion-from": "WAN", "companion-to": "LAN"}))},
	{code: "W-FW-13", fires: wr(policy("LAN", "LAN", m{"default-action": "drop"}), nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "hairpin": "auto", "companion-from": "WAN", "companion-to": "LAN"})), misses: wr(policy("LAN", "LAN", m{"default-action": "accept"}), nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "hairpin": "auto", "companion-from": "WAN", "companion-to": "LAN"}))},
	{code: "W-FW-14", fires: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1"})), misses: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "in-zone": []string{"WAN"}}))},
	// A container's publish (A-696) limits its dest-nat to the box's own addresses (found on the lab:
	// every publish drew W-FW-14).
	{code: "W-FW-14", fires: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1"})), misses: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "dst-address-type": "local"}))},
	{code: "W-FW-15", fires: wr(policy("WAN", "LAN", m{"default-action": "accept"}), policy("LAN", "WAN", m{"default-action": "accept"}), nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "companion-accept": true, "companion-from": "WAN", "companion-to": "LAN"})), misses: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "companion-accept": true, "companion-from": "WAN", "companion-to": "LAN"}))},
	{code: "W-FW-16", fires: wr(policy("LAN", "WAN", m{"tracking": "stateless"}), mangle(m{"chain": "prerouting", "action": "mark-routing", "new-routing-mark": "r1"})), misses: wr(policy("LAN", "WAN", m{"tracking": "stateless"}), mangle(m{"chain": "raw-prerouting", "action": "mark-routing", "new-routing-mark": "r1"}))},
	// W-FW-18: a name to look up, with the resolver off and no servers. The near misses: the resolver on
	// (the default), servers listed, only addresses (IPv4 and IPv6), and an entry row of another alias.
	{code: "W-FW-18", fires: wr(row("/ip/dns", m{"disabled": true}), alias(m{"name": "a", "type": "host", "entries": []string{"host.example.test"}})),
		misses: wr(alias(m{"name": "a", "type": "host", "entries": []string{"host.example.test"}}))},
	{code: "W-FW-18", fires: wr(row("/ip/dns", m{"disabled": true}), alias(m{"name": "a", "type": "host", "entries": []string{"host.example.test"}})),
		misses: wr(row("/ip/dns", m{"disabled": false}), alias(m{"name": "a", "type": "host", "entries": []string{"host.example.test"}}))},
	{code: "W-FW-18", fires: wr(row("/ip/dns", m{"disabled": true}), alias(m{"name": "a", "type": "host"}), row(fw.EntryPath, m{"alias": "a", "address": "host.example.test"})),
		misses: wr(row("/ip/dns", m{"disabled": true}), alias(m{"name": "a", "type": "host", "entries": []string{"192.0.2.1", "2001:db8::1"}}), row(fw.EntryPath, m{"alias": "a", "address": "2001:db8::2"}))},
	{code: "W-FW-18", fires: wr(row("/ip/dns", m{"disabled": true}), alias(m{"name": "a", "type": "host", "entries": []string{"host.example.test"}})),
		misses: wr(row("/ip/dns", m{"disabled": true, "servers": []string{"192.0.2.53"}}), alias(m{"name": "a", "type": "host", "entries": []string{"host.example.test"}}))},
	// W-FW-71 (A-2100): match-everything where it can't change anything. Near misses: the same setting on
	// a drop and a reject on an alias that isn't negated (either side), and match-nothing on an accept.
	{code: "W-FW-71", fires: wr(alias(m{"name": "a", "type": "host"}), rule("LAN", "WAN", m{"dst-alias": "a", "unresolved-hostname": "match-everything"})),
		misses: wr(alias(m{"name": "a", "type": "host"}), rule("LAN", "WAN", m{"dst-alias": "a", "action": "drop", "unresolved-hostname": "match-everything"}))},
	{code: "W-FW-71", fires: wr(alias(m{"name": "a", "type": "host"}), rule("LAN", "WAN", m{"src-alias": "!a", "action": "reject", "unresolved-hostname": "match-everything"})),
		misses: wr(alias(m{"name": "a", "type": "host"}), rule("LAN", "WAN", m{"src-alias": "a", "action": "reject", "unresolved-hostname": "match-everything"}))},
	{code: "W-FW-71", fires: wr(rule("LAN", "WAN", m{"action": "drop", "unresolved-hostname": "match-everything"})),
		misses: wr(alias(m{"name": "a", "type": "host"}), rule("LAN", "WAN", m{"dst-alias": "a", "unresolved-hostname": "match-nothing"}))},
	// W-FW-74 (A-4620): reject-with where nothing is rejected, on a rule and on a pair, on each family. Near misses: the same
	// answer on a reject, and an accept with none set (the default is not a setting).
	{code: "W-FW-74", fires: wr(rule("LAN", "WAN", m{"action": "accept", "reject-with": "icmp-port-unreachable"})), misses: wr(rule("LAN", "WAN", m{"action": "reject", "reject-with": "icmp-port-unreachable"}))},
	{code: "W-FW-74", fires: wr(rule("LAN", "WAN", m{"action": "drop", "family": "ipv6", "reject-with": "icmp-admin-prohibited"})), misses: wr(rule("LAN", "WAN", m{"action": "drop", "family": "ipv6"}))},
	{code: "W-FW-74", fires: wr(rule("LAN", "WAN", m{"action": "accept", "family": "ipv4", "reject-with": "icmp-no-route"})), misses: wr(rule("LAN", "WAN", m{"action": "reject", "family": "ipv4", "reject-with": "icmp-no-route"}))},
	{code: "W-FW-74", fires: wr(policy("LAN", "WAN", m{"default-action": "drop", "reject-with": "icmp-no-route"})), misses: wr(policy("LAN", "WAN", m{"default-action": "reject", "reject-with": "icmp-no-route"}))},
	{code: "W-FW-74", fires: wr(policy("LAN", "WAN", m{"default-action": "accept", "reject-with": "icmp-admin-prohibited"})), misses: wr(policy("LAN", "WAN", m{"default-action": "accept"}))},
	{code: "W-FW-19", fires: wr(alias(m{"name": "a", "type": "host"}), rule("LAN", "WAN", m{"add-src-to-alias": "a", "alias-timeout": "0s"})), misses: wr(alias(m{"name": "a", "type": "host"}), rule("LAN", "WAN", m{"add-src-to-alias": "a"}))},
	{code: "W-FW-20", fires: wr(row(fw.ServicePath, m{"name": "s", "protocol": []string{"tcp"}, "dst-port": []string{"8000"}, "owner": "addon:x"}), nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "in-zone": []string{"WAN"}, "protocol": []string{"tcp"}, "dst-port": []string{"8000"}})),
		misses: wr(row(fw.ServicePath, m{"name": "s", "protocol": []string{"tcp"}, "dst-port": []string{"8000"}, "owner": "addon:x"}), nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "in-zone": []string{"WAN"}, "protocol": []string{"tcp"}, "dst-port": []string{"8001"}}))},
	{code: "W-FW-21", fires: wr(row(fw.CTPath, m{"max-entries": 100000, "buckets": 1024})), misses: wr(row(fw.CTPath, m{"max-entries": 8000, "buckets": 1024}))},
	{code: "W-FW-22", fires: wr(row(fw.CTPath, m{"acct": false})), misses: wr(row(fw.CTPath, m{"acct": true}))},
	{code: "W-FW-24", fires: wr(row(fw.CTPath, m{"liberal-tcp-tracking": true})), misses: wr(row(fw.CTPath, m{"liberal-tcp-tracking": false}))},
	{code: "W-FW-51", fires: wr(rule("LAN", "WAN", m{"log": true, "log-level": "info"})), misses: wr(row(fw.SetPath, m{"log-target": "kernel"}), rule("LAN", "WAN", m{"log": true, "log-level": "info"}))},
	{code: "E-FW-13", fires: wr(policy("LAN", "WAN", m{"offload": true}), row(fw.SetPath, m{"flow-offload": "software", "flow-offload-devices": []string{"eth9"}}), row("/interface/ethernet", m{"name": "eth9"}), row("/interface/pppoe-client", m{"name": "pppoe0", "interface": "eth9"}), row("/queue/shaper", m{"interface": "pppoe0", "direction": "egress", "bandwidth": "10M"})),
		misses: wr(policy("LAN", "WAN", m{"offload": true}), row(fw.SetPath, m{"flow-offload": "software", "flow-offload-devices": []string{"eth9"}}), row("/interface/ethernet", m{"name": "eth9"}), row("/interface/pppoe-client", m{"name": "pppoe0", "interface": "eth9"}), row("/queue/shaper", m{"interface": "pppoe0", "direction": "egress", "bandwidth": "10M", "attach-to-lower": true}))},
	{code: "W-FW-26", fires: wr(policy("LAN", "WAN", m{"offload": true})), misses: wr(policy("LAN", "WAN", m{"offload": true}), row(fw.SetPath, m{"flow-offload": "software"}))},
	{code: "W-FW-27", fires: wr(row(fw.SetPath, m{"flow-offload": "hardware-if-available"})), misses: wr(row(fw.SetPath, m{"flow-offload": "software"}))},
	{code: "W-FW-28", fires: wr(alias(m{"name": "a", "type": "host"}), rule("LAN", "WAN", m{"src-alias": "a"})), misses: wr(alias(m{"name": "a", "type": "host"}))},
	{code: "W-FW-31", fires: wr(alias(m{"name": "a", "type": "geoip", "geoip-country": []string{"GB"}}), rule("WAN", "LAN", m{"src-alias": "a"})), misses: wr(alias(m{"name": "a", "type": "geoip", "geoip-country": []string{"GB"}}))},
	{code: "W-FW-32", fires: wr(alias(m{"name": "a", "type": "url-refresh", "url": "https://lists.example.org/x"}), rule("WAN", "LAN", m{"src-alias": "a"})), misses: wr(alias(m{"name": "a", "type": "url-refresh", "url": "https://lists.example.org/x"}), rule("WAN", "LAN", m{"src-alias": "a", "action": "drop"}))},
	{code: "W-FW-33", fires: wr(alias(m{"name": "a", "type": "geoip", "geoip-country": []string{"GB"}}), defaultVia("wan0"), rule("LAN", "WAN", m{"src-alias": "a"})), misses: wr(alias(m{"name": "a", "type": "geoip", "geoip-country": []string{"GB"}}), defaultVia("wan0"), rule("WAN", "LAN", m{"src-alias": "a"}))},
	{code: "W-FW-34", fires: wr(alias(m{"name": "a", "type": "dynamic-ipv6-host", "interface": "lan0"}), row(fw.EntryPath, m{"alias": "a", "address": "::"})), misses: wr(alias(m{"name": "a", "type": "dynamic-ipv6-host", "interface": "lan0"}), row(fw.EntryPath, m{"alias": "a", "address": "::10"}))},
	{code: "W-FW-35", fires: wr(tbl, row("/routing/rule", m{"src-address": "192.0.2.0/24", "table": tid}), mangle(m{"chain": "forward", "action": "change-mss"})), misses: wr(tbl, row("/routing/rule", m{"src-address": "192.0.2.0/24", "table": tid}), mangle(m{"chain": "forward", "action": "change-mss", "clamp-interface": "wan0"}))},
	{code: "W-FW-36", fires: wr(defaultVia("wan0"), defaultVia("dmz0"), policy("WAN", "LAN", m{"tracking": "stateless"})), misses: wr(defaultVia("wan0"), policy("WAN", "LAN", m{"tracking": "stateless"}))},
	{code: "W-FW-37", fires: wr(tbl, row("/routing/rule", m{"interface": "lan0", "table": tid, "action": "lookup-only-in-table"}), nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "companion-from": "WAN", "companion-to": "LAN"})), misses: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "companion-from": "WAN", "companion-to": "LAN"}))},
	{code: "W-FW-38", source: "192.0.2.7", fires: wr(rule("LAN", "WAN")), misses: wr(rule("LAN", "self", m{"src-address": []string{"192.0.2.0/24"}}))},
	{code: "W-FW-39", fires: wr(wg(m{})), misses: wr(wg(m{"allow-from": []string{"WAN"}}))},
	{code: "W-FW-40", fires: wr(policy("LAN", "WAN", m{"tracking": "stateless"}), row("/ip/settings/interface", m{"interface": "lan0", "rp-filter": "strict"})), misses: wr(policy("LAN", "WAN", m{"tracking": "stateless"}), row("/ip/settings/interface", m{"interface": "lan0", "rp-filter": "loose"}))},
	{code: "W-FW-41", fires: wr(nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "companion-from": "WAN", "companion-to": "LAN"})), misses: wr(rule("WAN", "LAN"), nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "companion-from": "WAN", "companion-to": "LAN"}))},
	// A-820: a forward with no companion ahead of one with, on its ports and target. Near misses: another
	// target, ports apart, the companion on the earlier one, and the order the other way round.
	{code: "W-FW-63", fires: wr(fwdNoComp("ipv4", "8086", "192.0.2.1"), fwdComp("ipv4", "8080-8090", "192.0.2.1")), misses: wr(fwdNoComp("ipv4", "8086", "192.0.2.1"), fwdComp("ipv4", "8080-8090", "192.0.2.2"))},
	{code: "W-FW-63", fires: wr(fwdNoComp("ipv6", "8086", "2001:db8::1"), fwdComp("ipv6", "8080-8090", "2001:db8::1")), misses: wr(fwdNoComp("ipv6", "8091", "2001:db8::1"), fwdComp("ipv6", "8080-8090", "2001:db8::1"))},
	{code: "W-FW-63", fires: wr(fwdNoComp("ipv4", "8086", "192.0.2.1"), fwdComp("ipv4", "8080-8090", "192.0.2.1")), misses: wr(fwdComp("ipv4", "8086", "192.0.2.1"), fwdComp("ipv4", "8080-8090", "192.0.2.1"))},
	{code: "W-FW-63", fires: wr(fwdNoComp("ipv6", "8086", "2001:db8::1"), fwdComp("ipv6", "8080-8090", "2001:db8::1")), misses: wr(fwdComp("ipv6", "8080-8090", "2001:db8::1"), fwdNoComp("ipv6", "8086", "2001:db8::1"))},
	{code: "W-FW-42", fires: wr(alias(m{"name": "a", "type": "host", "entries": []string{"192.0.2.1"}}), rule("LAN", "WAN", m{"src-alias": "a"})), misses: wr(alias(m{"name": "a", "type": "host", "entries": []string{"192.0.2.1", "2001:db8::1"}}), rule("LAN", "WAN", m{"src-alias": "a"}))},
	{code: "W-FW-43", fires: wr(tbl, row("/routing/rule", m{"routing-mark": "m1", "table": tid})), misses: wr(tbl, row("/routing/rule", m{"routing-mark": "m1", "table": tid}), mangle(m{"chain": "prerouting", "action": "mark-routing", "new-routing-mark": "m1"}))},
	{code: "W-FW-44", fires: wr(defaultVia("wan0"), defaultVia("dmz0"), row("/ip/settings/interface", m{"interface": "wan0", "rp-filter": "strict"})), misses: wr(defaultVia("wan0"), defaultVia("dmz0"), row("/ip/settings/interface", m{"interface": "wan0", "rp-filter": "loose"}))},
	{code: "W-FW-47", fires: wr(rule("LAN", "WAN", m{"connection-state": []string{"new"}, "action": "drop"}), rule("LAN", "WAN", m{"track": "no", "protocol": []string{"tcp"}})),
		misses: wr(rule("LAN", "WAN", m{"track": "no", "protocol": []string{"tcp"}}), rule("LAN", "WAN", m{"connection-state": []string{"new"}, "action": "drop"}))},
	{code: "W-FW-47", fires: wr(rule("LAN", "WAN", m{"connection-state": []string{"new"}, "action": "drop"}), rule("LAN", "WAN", m{"track": "no", "protocol": []string{"tcp"}})),
		misses: wr(rule("LAN", "WAN", m{"connection-state": []string{"new"}, "action": "drop", "disabled": true}), rule("LAN", "WAN", m{"track": "no", "protocol": []string{"tcp"}}))},
	{code: "W-FW-47", fires: wr(rule("LAN", "WAN", m{"connection-state": []string{"new"}, "action": "drop"}), rule("LAN", "WAN", m{"track": "no", "protocol": []string{"tcp"}})),
		misses: wr(rule("LAN", "WAN", m{"src-address": []string{"192.0.2.1"}, "action": "drop"}), rule("LAN", "WAN", m{"track": "no", "protocol": []string{"tcp"}}))},
	{code: "W-FW-46", fires: wr(row(fw.ServicePath, m{"name": "https", "protocol": []string{"tcp"}, "dst-port": []string{"8443"}})), prevMiss: base(), misses: wr(row(fw.ServicePath, m{"name": "my-https", "protocol": []string{"tcp"}, "dst-port": []string{"8443"}}))},
	// Port maps (A-333).
	{code: "E-FW-55", fires: wr(pmap, pmEntry("tcp", 8080, "2001:db8::10", m{"to-port": 8081})), misses: wr(pmap, pmEntry("tcp", 8080, "2001:db8::10", m{"to-port": 8080}))},
	{code: "E-FW-55", fires: wr(pmap, pmEntry("tcp", 8080, "fd00:db8::10", nil)), misses: wr(pmap, pmEntry("tcp", 8080, "2001:db8::10", nil))},
	{code: "E-FW-55", fires: wr(pmap, pmEntry("tcp", 8080, "224.0.0.1", nil)), misses: wr(pmap, pmEntry("tcp", 8080, "192.0.2.10", nil))},
	{code: "E-FW-56", fires: wr(pmap, pmEntry("tcp", 5000, "192.0.2.10", nil), pmEntry("tcp", 5000, "192.0.2.11", nil)),
		misses: wr(pmap, pmEntry("tcp", 5000, "192.0.2.10", nil), pmEntry("udp", 5000, "192.0.2.11", nil))},
	{code: "E-FW-56", fires: wr(pmap, pmEntry("tcp", 5000, "192.0.2.10", nil), pmEntry("tcp", 5000, "192.0.2.11", nil)),
		misses: wr(pmap, pmEntry("tcp", 5000, "192.0.2.10", nil), pmEntry("tcp", 5000, "192.0.2.11", m{"disabled": true}))},
	// The box's own listeners: the web service by default, a WireGuard listen port. Near misses:
	// the other protocol, another port, a tunnel with no such port.
	{code: "E-FW-56", fires: wr(pmap, pmEntry("tcp", 443, "192.0.2.10", nil)), misses: wr(pmap, pmEntry("udp", 443, "192.0.2.10", nil))},
	{code: "E-FW-56", fires: wr(pmap, pmEntry("tcp", 443, "2001:db8::10", nil)), misses: wr(pmap, pmEntry("tcp", 444, "2001:db8::10", nil))},
	{code: "E-FW-56", fires: wr(pmap, wg(m{}), pmEntry("udp", 51820, "192.0.2.10", nil)), misses: wr(pmap, wg(m{}), pmEntry("tcp", 51820, "192.0.2.10", nil))},
	{code: "E-FW-56", fires: wr(pmap, wg(m{}), pmEntry("udp", 51820, "2001:db8::10", nil)), misses: wr(pmap, wg(m{}), pmEntry("udp", 51821, "2001:db8::10", nil))},
	// A pinhole is its address's own port, so two hosts can have one each.
	{code: "E-FW-56", fires: wr(pmap, pmEntry("tcp", 5000, "2001:db8::10", nil), pmEntry("tcp", 5000, "2001:db8::10", nil)),
		misses: wr(pmap, pmEntry("tcp", 5000, "2001:db8::10", nil), pmEntry("tcp", 5000, "2001:db8::11", nil))},
	{code: "E-FW-57", fires: wr(pmap, rule("WAN", "LAN", m{"port-map": pmapID, "dst-port": []string{"5000"}, "protocol": []string{"tcp"}})), misses: wr(pmap, rule("WAN", "LAN", m{"port-map": pmapID}))},
	{code: "E-FW-57", fires: wr(pmap, nat(m{"action": "dest-nat", "in-interface": "wan0", "port-map": pmapID, "to-addresses": "192.0.2.10"})),
		misses: wr(pmap, nat(m{"action": "dest-nat", "in-interface": "wan0", "port-map": pmapID}))},
	{code: "E-FW-57", fires: wr(pmap, nat(m{"action": "dest-nat", "in-interface": "wan0", "port-map": pmapID, "hairpin": "auto"})),
		misses: wr(pmap, nat(m{"action": "dest-nat", "in-interface": "wan0", "port-map": pmapID, "hairpin": "no"}))},
	{code: "E-FW-19", fires: wr(pmap, nat(m{"action": "dest-nat", "family": "ipv6", "in-interface": "wan0", "port-map": pmapID})),
		misses: wr(pmap, nat(m{"action": "dest-nat", "family": "ipv4", "in-interface": "wan0", "port-map": pmapID}))},
	{code: "W-FW-61", fires: wr(vpnService, nat(m{"action": "dest-nat", "to-addresses": "192.0.2.10", "dst-service": []string{"vpn-port"}})),
		misses: wr(vpnService, nat(m{"action": "dest-nat", "to-addresses": "192.0.2.10", "dst-service": []string{"vpn-port"}, "in-interface": "wg0"}))},
	{code: "W-FW-61", fires: wr(vpnService, nat(m{"action": "dest-nat", "to-addresses": "192.0.2.10", "dst-service": []string{"vpn-port"}})),
		misses: wr(vpnService, nat(m{"action": "dest-nat", "to-addresses": "192.0.2.10", "dst-service": []string{"vpn-port"}, "in-zone": []string{"WAN"}}))},
	// Only an addon's: a service an operator's tool owns is theirs to place.
	{code: "W-FW-61", fires: wr(vpnService, nat(m{"action": "dest-nat", "to-addresses": "192.0.2.10", "dst-service": []string{"vpn-port"}})),
		misses: wr(row(fw.ServicePath, m{"name": "vpn-port", "protocol": []string{"tcp"}, "owner": "script"}), nat(m{"action": "dest-nat", "to-addresses": "192.0.2.10", "dst-service": []string{"vpn-port"}}))},
}

const pmapID = "01J0000000000000000000PMAP"

var (
	pmap       = cfgRow{path: fw.PortMapPath, id: pmapID, fields: m{"name": "games"}}
	vpnService = row(fw.ServicePath, m{"name": "vpn-port", "protocol": []string{"tcp"}, "owner": "addon:vpn-manager"})
)

// roleWAN is the base zones with WAN tagged role=wan, and more rows (A-821).
func roleWAN(rows ...cfgRow) []cfgRow {
	out := []cfgRow{zone("LAN", "lan0"), {path: fw.ZonePath, id: zoneID("WAN"), fields: m{"name": "WAN", "interfaces": []string{"wan0"}, "role": "wan"}}, zone("DMZ", "dmz0")}
	return append(out, rows...)
}

// A pair's per-source connection limit (A-821): a count on a stateless pair, a limit that a few
// sources could fill the table with, and the WAN default turned off.
var connLimitCases = []lintCase{
	{code: "E-FW-58", fires: wr(policy("LAN", "WAN", m{"tracking": "stateless", "source-connection-limit": "100"})), misses: wr(policy("LAN", "WAN", m{"tracking": "stateless"}))},
	{code: "E-FW-58", fires: wr(policy("LAN", "WAN", m{"tracking": "stateless", "source-connection-limit": "100"})), misses: wr(policy("LAN", "WAN", m{"source-connection-limit": "100"}))},
	{code: "W-FW-64", fires: wr(row(fw.CTPath, m{"max-entries": 100000}), policy("LAN", "WAN", m{"source-connection-limit": "10000"})), misses: wr(row(fw.CTPath, m{"max-entries": 100000}), policy("LAN", "WAN", m{"source-connection-limit": "6000"}))},
	{code: "W-FW-64", fires: roleWAN(row(fw.CTPath, m{"max-entries": 10000}), policy("WAN", "LAN")), misses: wr(row(fw.CTPath, m{"max-entries": 10000}), policy("WAN", "LAN"))},
	{code: "W-FW-65", fires: roleWAN(policy("WAN", "LAN", m{"source-connection-limit": "none"})), misses: wr(policy("WAN", "LAN", m{"source-connection-limit": "none"}))},
	{code: "W-FW-65", fires: roleWAN(policy("WAN", "LAN", m{"source-connection-limit": "none"})), misses: roleWAN(policy("WAN", "LAN"))},
}

func init() {
	lintCases = append(lintCases, connLimitCases...)
	lintCases = append(lintCases, lintCase{code: "E-FW-61", fires: wr(row(fw.CTPath, m{"frag6-high-thresh": 1000000})), misses: wr(row(fw.CTPath, m{"frag6-high-thresh": 4000000}))})
}

// fwdNoComp and fwdComp are TCP port forwards on wan0, without and with a companion (W-FW-63).
func fwdNoComp(fam, ports, to string) cfgRow {
	return nat(m{"family": fam, "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{ports}, "to-addresses": to})
}

func fwdComp(fam, ports, to string) cfgRow {
	return nat(m{"family": fam, "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{ports}, "to-addresses": to,
		"companion-accept": true, "companion-from": "WAN", "companion-to": "LAN"})
}

func pmEntry(proto string, port int, to string, more m) cfgRow {
	f := m{"map": pmapID, "protocol": proto, "external-port": port, "to-address": to}
	for k, v := range more {
		f[k] = v
	}
	return row(fw.PortMapEntryPath, f)
}

func TestEachCodeFiresAndHasANearMiss(t *testing.T) {
	for _, c := range lintCases {
		t.Run(c.code, func(t *testing.T) {
			prev := c.prevFires
			if strings.HasPrefix(c.code, "W-FW-46") {
				prev = c.fires // The row was there before, so a release made it a built-in.
			}
			if got := problems(t, c.fires, prev, c.source); !has(got, c.code) {
				t.Errorf("%s didn't fire. Got: %v", c.code, got)
			}
			if got := problems(t, c.misses, nil, c.source); has(got, c.code) {
				t.Errorf("%s fired on its near miss: %v", c.code, got)
			}
		})
	}
}

// A built-in's name taken for the first time is an error, and one that a later release made a
// built-in stays the operator's: the same row, and only history differs.
func TestBuiltinNameByHistory(t *testing.T) {
	rows := wr(row(fw.ServicePath, m{"name": "https", "protocol": []string{"tcp"}, "dst-port": []string{"8443"}}))
	if got := problems(t, rows, base(), ""); !has(got, "E-FW-33") || has(got, "W-FW-46") {
		t.Errorf("new: %v", got)
	}
	if got := problems(t, rows, rows, ""); has(got, "E-FW-33") || !has(got, "W-FW-46") {
		t.Errorf("existing: %v", got)
	}
}

// Every code in the merged list is either tested here, or says why it can't be yet. The list in the
// catalogue is what's checked, so a code can't be added and forgotten.
func TestEveryCodeIsAccountedFor(t *testing.T) {
	data, err := os.ReadFile("../../../docs/spec/settings/firewall.md")
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, code := range regexp.MustCompile(`[EW]-FW-\d+`).FindAllString(string(data), -1) {
		listed[code] = true
	}
	tested := map[string]bool{}
	for _, c := range lintCases {
		tested[c.code] = true
	}
	for code, why := range notTestedHere {
		if why == "" {
			t.Errorf("%s has no reason", code)
		}
		tested[code] = true
	}
	var missing []string
	for code := range listed {
		if !tested[code] {
			missing = append(missing, code)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("in the catalogue, with no case and no reason: %v", missing)
	}
}

var notTestedHere = map[string]string{
	"E-FW-98": "a refusal of the History read's arguments, not a check of a configuration: tested in internal/recon/fw (history_test.go)",
	"E-FW-63": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-64": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-65": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-66": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-67": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-68": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-69": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-70": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-71": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-72": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-73": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-74": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-75": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-76": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-77": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-78": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-79": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-80": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-95": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (killreset_test.go)",
	"E-FW-81": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-82": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-83": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-84": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-85": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-86": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-87": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-88": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-89": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-90": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-91": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-92": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"E-FW-93": "a refusal of an action handler, not a check of a configuration: tested in internal/recon/fw (errsweep_test.go)",
	"W-FW-72": "its size is set by a package variable, which TestATableOfAnyRulesIsWarnedAndBounded lowers: it warns, it is silent under the size, and the same rules for one pair are the control",
	"E-FW-62": "the same test: the refusal above the larger size",
	"E-FW-34": "buckets is range-checked by its type, so E-TYPE says it",
	"W-FW-62": "the zone check that reads DHCP, PPP and routes, in internal/schema/system: TestUntaggedWANIsWarnedOf, each mark with its near miss on both families",
	"E-FW-35": "an action's refusal: test/net's TestConnectionTable",
	"W-FW-11": "needs services bound to interfaces, at M7",
	"W-FW-17": "the allocator's own refusal: internal/store tests a pool running out",
	"W-FW-25": "an action's warning: test/net's TestConnectionTable",
	"W-FW-45": "raised by /system/logging's lint, and tested in internal/recon/logging",
}

// A pair's per-source new-connection rate (A-835): a rate on a stateless pair, a rate at which a few
// sources' closed connections could fill the table, which follows tcp-time-wait-timeout, and the WAN
// default turned off.
var connRateCases = []lintCase{
	{code: "E-FW-59", fires: wr(policy("LAN", "WAN", m{"tracking": "stateless", "source-connection-rate": "20/second"})), misses: wr(policy("LAN", "WAN", m{"tracking": "stateless"}))},
	{code: "E-FW-59", fires: wr(policy("LAN", "WAN", m{"tracking": "stateless", "source-connection-rate": "20/second"})), misses: wr(policy("LAN", "WAN", m{"source-connection-rate": "20/second"}))},
	{code: "W-FW-66", fires: wr(row(fw.CTPath, m{"max-entries": 100000}), policy("LAN", "WAN", m{"source-connection-rate": "1000/second"})), misses: wr(row(fw.CTPath, m{"max-entries": 100000}), policy("LAN", "WAN", m{"source-connection-rate": "40/second:100"}))},
	{code: "W-FW-66", fires: wr(row(fw.CTPath, m{"max-entries": 100000}), policy("LAN", "WAN", m{"source-connection-rate": "1000/second"})), misses: wr(row(fw.CTPath, m{"max-entries": 100000, "tcp-time-wait-timeout": 1}), policy("LAN", "WAN", m{"source-connection-rate": "1000/second"}))},
	{code: "W-FW-66", fires: roleWAN(row(fw.CTPath, m{"max-entries": 10000}), policy("WAN", "LAN")), misses: wr(row(fw.CTPath, m{"max-entries": 10000}), policy("WAN", "LAN"))},
	{code: "W-FW-67", fires: roleWAN(policy("WAN", "LAN", m{"source-connection-rate": "none"})), misses: wr(policy("WAN", "LAN", m{"source-connection-rate": "none"}))},
	{code: "W-FW-67", fires: roleWAN(policy("WAN", "LAN", m{"source-connection-rate": "none"})), misses: roleWAN(policy("WAN", "LAN"))},
}

func init() { lintCases = append(lintCases, connRateCases...) }

// mgmtZone is an out-of-band management port's zone, with the role given (A-839).
func mgmtZone(role string) cfgRow {
	f := map[string]any{"name": "MGMT", "interfaces": []string{"mgmt0"}}
	if role != "" {
		f["role"] = role
	}
	return cfgRow{path: fw.ZonePath, id: zoneID("MGMT"), fields: f}
}

// W-FW-68 (A-839): a pair from a role=wan zone to a role=management zone that accepts anything. Each
// way in has a near miss: the pair's default drop, the accept from LAN, the zone's role internal or
// left at the default, WAN untagged, a drop rule, a rule from management to WAN that doesn't go
// both ways, and a forward whose companion lands in LAN.
var wanToMgmtCases = []lintCase{
	{code: "W-FW-68", fires: roleWAN(mgmtZone("management"), policy("WAN", "MGMT", m{"default-action": "accept"})), misses: roleWAN(mgmtZone("management"), policy("WAN", "MGMT", m{"default-action": "drop"}))},
	{code: "W-FW-68", fires: roleWAN(mgmtZone("management"), rule("WAN", "MGMT", m{"action": "accept"})), misses: roleWAN(mgmtZone("management"), rule("LAN", "MGMT", m{"action": "accept"}))},
	{code: "W-FW-68", fires: roleWAN(mgmtZone("management"), rule("any", "MGMT", m{"action": "accept"})), misses: roleWAN(mgmtZone("internal"), rule("any", "MGMT", m{"action": "accept"}))},
	{code: "W-FW-68", fires: roleWAN(mgmtZone("management"), rule("WAN", "any", m{"action": "accept"})), misses: roleWAN(mgmtZone(""), rule("WAN", "any", m{"action": "accept"}))},
	{code: "W-FW-68", fires: roleWAN(mgmtZone("management"), rule("WAN", "MGMT", m{"action": "accept"})), misses: wr(mgmtZone("management"), rule("WAN", "MGMT", m{"action": "accept"}))},
	{code: "W-FW-68", fires: roleWAN(mgmtZone("management"), rule("WAN", "MGMT", m{"action": "accept"})), misses: roleWAN(mgmtZone("management"), rule("WAN", "MGMT", m{"action": "drop"}))},
	{code: "W-FW-68", fires: roleWAN(mgmtZone("management"), rule("MGMT", "WAN", m{"action": "accept", "both-directions": true})), misses: roleWAN(mgmtZone("management"), rule("MGMT", "WAN", m{"action": "accept"}))},
	{code: "W-FW-68", fires: roleWAN(mgmtZone("management"), nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "companion-accept": true, "companion-from": "WAN", "companion-to": "MGMT"})),
		misses: roleWAN(mgmtZone("management"), nat(m{"action": "dest-nat", "to-addresses": "192.0.2.1", "companion-accept": true, "companion-from": "WAN", "companion-to": "LAN"}))},
}

func init() { lintCases = append(lintCases, wanToMgmtCases...) }

func pppClient(more ...map[string]any) cfgRow {
	f := map[string]any{"name": "ppp0", "interface": "wan0", "user": "u"}
	for _, x := range more {
		for k, v := range x {
			f[k] = v
		}
	}
	return row("/interface/pppoe-client", f)
}

func dhcp6(req ...string) cfgRow {
	return row("/ipv6/dhcp-client", m{"interface": "ppp0", "request": req})
}

func masq(more ...map[string]any) cfgRow {
	f := m{"action": "masquerade", "family": "both", "out-interface": "ppp0"}
	for _, x := range more {
		for k, v := range x {
			f[k] = v
		}
	}
	for k, v := range f {
		if v == nil {
			delete(f, k)
		}
	}
	return nat(f)
}

// W-FW-69 (A-861): an IPv6 masquerade out of a PPP client whose IPv6 is delegation-only. Each way
// it fires has a near miss that differs in one thing: the family, a SLAAC address, a DHCPv6
// request for an address, another interface, a disabled row.
var masqNoAddrCases = []lintCase{
	// autoconf off and nothing else
	{code: "W-FW-69", fires: wr(pppClient(m{"ipv6-autoconf": false}), masq()), misses: wr(pppClient(), masq())},
	// the same, for IPv6 alone
	{code: "W-FW-69", fires: wr(pppClient(m{"ipv6-autoconf": false}), masq(m{"family": "ipv6"})), misses: wr(pppClient(m{"ipv6-autoconf": false}), masq(m{"family": "ipv4"}))},
	// a DHCPv6 client that asks for a prefix alone is no source of an address
	{code: "W-FW-69", fires: wr(pppClient(m{"ipv6-autoconf": false}), dhcp6("prefix"), masq()), misses: wr(pppClient(m{"ipv6-autoconf": false}), dhcp6("address", "prefix"), masq())},
	// no router advertisements reach it
	{code: "W-FW-69", fires: wr(pppClient(m{"accept-ra": false}), masq()), misses: wr(pppClient(m{"accept-ra": true}), masq())},
	// by the zone it is in
	{code: "W-FW-69", fires: wr(pppClient(m{"ipv6-autoconf": false}), zone("PPP", "ppp0"), masq(m{"out-interface": nil, "out-zone": []string{"PPP"}})),
		misses: wr(pppClient(m{"ipv6-autoconf": false}), zone("PPP", "ppp0"), masq(m{"out-interface": nil, "out-zone": []string{"LAN"}}))},
	// IPv6CP off: no IPv6 on the session to translate
	{code: "W-FW-69", fires: wr(pppClient(m{"ipv6-autoconf": false}), masq()), misses: wr(pppClient(m{"ipv6-autoconf": false, "use-ipv6": "no"}), masq())},
	// a disabled row, and an interface that is no PPP client
	{code: "W-FW-69", fires: wr(pppClient(m{"ipv6-autoconf": false}), masq()), misses: wr(pppClient(m{"ipv6-autoconf": false}), masq(m{"disabled": true}))},
	{code: "W-FW-69", fires: wr(pppClient(m{"ipv6-autoconf": false}), masq()), misses: wr(pppClient(m{"ipv6-autoconf": false}), masq(m{"out-interface": "wan0"}))},
	// a source-nat is no masquerade
	{code: "W-FW-69", fires: wr(pppClient(m{"ipv6-autoconf": false}), masq()), misses: wr(pppClient(m{"ipv6-autoconf": false}), masq(m{"action": "source-nat", "to-addresses": "2001:db8::1"}))},
}

func init() { lintCases = append(lintCases, masqNoAddrCases...) }

// A-879: a PPPoE or L2TP client's session interface is covered by W-FW-01 with no address row, as the
// session gets its address from its peer. Controls: zoned, no warning; a disabled client is still listed,
// as any disabled interface is; an enabled PPPoE client's Ethernet parent isn't warned about (A-862).
func TestW_FW01_SessionInterfaces(t *testing.T) {
	unzoned := func(rows []cfgRow, name string) bool {
		for _, p := range problems(t, rows, nil, "") {
			if p.Code == "W-FW-01" && strings.Contains(p.Message, fmt.Sprintf("%q", name)) {
				return true
			}
		}
		return false
	}
	pppoe := func(dis bool) cfgRow {
		return row("/interface/pppoe-client", m{"name": "pppoe0", "interface": "par0", "user": "u", "disabled": dis})
	}
	l2tp := func(dis bool) cfgRow {
		return row("/interface/l2tp-client", m{"name": "l2tp0", "connect-to": "203.0.113.9", "user": "u", "disabled": dis})
	}
	par := row("/interface/ethernet", m{"name": "par0"})
	for _, c := range []struct {
		name  string
		rows  []cfgRow
		iface string
		warns bool
	}{
		{"pppoe in no zone, no address row", wr(par, pppoe(false)), "pppoe0", true},
		{"l2tp in no zone, no address row", wr(l2tp(false)), "l2tp0", true},
		{"pppoe zoned", wr(zone("P", "pppoe0"), par, pppoe(false)), "pppoe0", false},
		{"l2tp zoned", wr(zone("P", "l2tp0"), l2tp(false)), "l2tp0", false},
		{"disabled pppoe, as any disabled interface", wr(par, pppoe(true)), "pppoe0", true},
		{"disabled l2tp, as any disabled interface", wr(l2tp(true)), "l2tp0", true},
		{"enabled pppoe's parent", wr(zone("P", "pppoe0"), par, pppoe(false)), "par0", false},
	} {
		if got := unzoned(c.rows, c.iface); got != c.warns {
			t.Errorf("%s: W-FW-01 for %s = %v, want %v", c.name, c.iface, got, c.warns)
		}
	}
}

// W-FW-70 (A-1302): a source-nat to an address held on, or routed to the box by, one WAN
// interface, with nothing tying the rule to it. Each near miss differs in one thing: the gate
// (out-interface, or a zone of that interface alone), and the owner's case, a block address on a
// loopback, valid by every WAN, which needs no gate. Both families.
func snat(to string, more ...map[string]any) cfgRow {
	f := m{"action": "source-nat", "to-addresses": to, "src-address": []string{"10.0.0.0/8"}}
	if strings.Contains(to, ":") {
		f["family"], f["src-address"] = "ipv6", []string{"fd00::/8"}
	}
	for _, x := range more {
		for k, v := range x {
			f[k] = v
		}
	}
	return nat(f)
}

var snatUngatedCases = []lintCase{
	{code: "W-FW-70", fires: wr(row("/ip/address", m{"address": "198.51.100.17/28", "interface": "wan0"}), snat("198.51.100.17")),
		misses: wr(row("/ip/address", m{"address": "198.51.100.17/28", "interface": "wan0"}), snat("198.51.100.17", m{"out-interface": "wan0"}))},
	{code: "W-FW-70", fires: wr(row("/ipv6/address", m{"address": "2001:db8:a1::1/64", "interface": "wan0"}), snat("2001:db8:a1::1", m{"out-zone": []string{"WAN", "DMZ"}})),
		misses: wr(row("/ipv6/address", m{"address": "2001:db8:a1::1/64", "interface": "wan0"}), snat("2001:db8:a1::1", m{"out-zone": []string{"WAN"}}))},
	{code: "W-FW-70", fires: wr(row("/ip/settings/interface", m{"interface": "wan0", "routed-prefix": []string{"192.0.2.0/24"}}), snat("192.0.2.10")),
		misses: wr(row("/interface/loopback", m{"name": "lo0"}), row("/ip/address", m{"address": "192.0.2.10/32", "interface": "lo0"}), snat("192.0.2.10"))},
}

func init() { lintCases = append(lintCases, snatUngatedCases...) }

// mgmtDefault is a default route out of the management port, mgmt0, with the fields given.
func mgmtDefault(dst, gw string, more m) cfgRow {
	f := m{"dst-address": dst, "gateway": []string{gw + "%mgmt0"}}
	for k, v := range more {
		f[k] = v
	}
	return row(ipfam.RoutePathFor(dst), f)
}

// W-MGMT-1 (A-5134): a checked default out of an interface in a zone that grants management, alone in its
// table and family, withdrawn while the check is down. Near misses, on both families: a second default of
// the family, if-all-checks-down=keep, no check, and a zone that grants no management. A second default of
// the other family is not a way out, so it still fires.
var mgmtDefaultCases = []lintCase{
	{code: "W-MGMT-1", fires: wr(mgmtZone("management"), mgmtDefault("0.0.0.0/0", "192.0.2.1", m{"check-gateway": "icmp"})),
		misses: wr(mgmtZone("management"), mgmtDefault("0.0.0.0/0", "192.0.2.1", m{"check-gateway": "icmp"}), defaultVia("wan0"))},
	{code: "W-MGMT-1", fires: wr(mgmtZone("management"), mgmtDefault("::/0", "2001:db8::1", m{"check-gateway": "icmp"})),
		misses: wr(mgmtZone("management"), mgmtDefault("::/0", "2001:db8::1", m{"check-gateway": "icmp"}), row("/ipv6/route", m{"dst-address": "::/0", "gateway": []string{"2001:db8:ff::1%wan0"}}))},
	{code: "W-MGMT-1", fires: wr(mgmtZone("management"), mgmtDefault("::/0", "2001:db8::1", m{"check-gateway": "icmp"}), defaultVia("wan0")),
		misses: wr(mgmtZone("management"), mgmtDefault("::/0", "2001:db8::1", m{"check-gateway": "icmp", "if-all-checks-down": "keep"}), defaultVia("wan0"))},
	{code: "W-MGMT-1", fires: wr(mgmtZone("management"), mgmtDefault("0.0.0.0/0", "192.0.2.1", m{"check-gateway": "icmp"})),
		misses: wr(mgmtZone("management"), mgmtDefault("0.0.0.0/0", "192.0.2.1", m{"check-gateway": "icmp", "if-all-checks-down": "keep"}))},
	{code: "W-MGMT-1", fires: wr(mgmtZone("management"), mgmtDefault("0.0.0.0/0", "192.0.2.1", m{"check-gateway": "icmp"})),
		misses: wr(mgmtZone("management"), mgmtDefault("0.0.0.0/0", "192.0.2.1", nil))},
	{code: "W-MGMT-1", fires: wr(mgmtZone("management"), mgmtDefault("::/0", "2001:db8::1", m{"check-gateway": "icmp"})),
		misses: wr(mgmtZone("internal"), mgmtDefault("::/0", "2001:db8::1", m{"check-gateway": "icmp"}))},
}

func init() { lintCases = append(lintCases, mgmtDefaultCases...) }
