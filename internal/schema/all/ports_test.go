package all

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// portClashes is the check with the web service off unless a case says otherwise, as the cases of
// the older services use ports web would otherwise take.
func portClashes(t *testing.T, rows map[string]map[string]any) []schema.Problem {
	t.Helper()
	if _, ok := rows["/system/service/web"]; !ok {
		rows["/system/service/web"] = map[string]any{"disabled": true}
	}
	return portClashesRaw(t, rows)
}

// portClashesRaw is the check on exactly these rows: web is on by default.
func portClashesRaw(t *testing.T, rows map[string]map[string]any) []schema.Problem {
	t.Helper()
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for path, f := range rows {
		o := reg.Object(path)
		r := schema.NewRow(schema.SingletonID, "")
		for k, v := range f {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", path, k, err)
			}
			r = r.With(k, val)
		}
		b.Put(path, r)
	}
	cfg := b.Done()
	var out []schema.Problem
	for _, p := range schema.ValidateConfig(reg, cfg, cfg, "") {
		if p.Code == "E-PORT-1" {
			out = append(out, p)
		}
	}
	return out
}

// Two services on one port and overlapping addresses are refused before commit. The
// expectations come from which sockets the kernel lets coexist: a bind on every address and one on
// a single address of the same port and protocol cannot.
func TestPortLint(t *testing.T) {
	const ssh, dns, ntp = "/system/service/ssh", "/ip/dns", "/system/ntp/server"
	cases := []struct {
		what string
		rows map[string]map[string]any
		want int
	}{
		{"ssh on every address and DoT on its port", map[string]map[string]any{
			ssh: {"port": []any{853}}, dns: {"dot-server": true, "dot-port": 853, "listen-address": []any{"192.0.2.1"}}}, 1},
		{"control: ssh on 22, DoT on 853", map[string]map[string]any{
			dns: {"dot-server": true, "listen-address": []any{"192.0.2.1"}}}, 0},
		{"same IPv4 address, same port", map[string]map[string]any{
			ssh: {"port": []any{443}, "listen-address": []any{"192.0.2.1"}}, dns: {"doh-server": true, "listen-address": []any{"192.0.2.1"}}}, 1},
		{"control: two IPv4 addresses, same port", map[string]map[string]any{
			ssh: {"port": []any{443}, "listen-address": []any{"192.0.2.2"}}, dns: {"doh-server": true, "listen-address": []any{"192.0.2.1"}}}, 0},
		{"same IPv6 address, same port", map[string]map[string]any{
			ssh: {"port": []any{443}, "listen-address": []any{"2001:db8::1"}}, dns: {"doh-server": true, "listen-address": []any{"2001:db8::1"}}}, 1},
		{"control: two IPv6 addresses, same port", map[string]map[string]any{
			ssh: {"port": []any{443}, "listen-address": []any{"2001:db8::2"}}, dns: {"doh-server": true, "listen-address": []any{"2001:db8::1"}}}, 0},
		{"control: IPv4 and IPv6 address, same port", map[string]map[string]any{
			ssh: {"port": []any{443}, "listen-address": []any{"192.0.2.1"}}, dns: {"doh-server": true, "listen-address": []any{"2001:db8::1"}}}, 0},
		{"DoH on its default port and ssh moved there, every address", map[string]map[string]any{
			ssh: {"port": []any{443}}, dns: {"doh-server": true, "listen-address": []any{"192.0.2.1"}}}, 1},
		{"NTS-KE and DoT on one port, both on every address they can", map[string]map[string]any{
			ntp: {"disabled": false, "nts-server": true, "nts-port": 853, "listen-address": []any{"192.0.2.1"}},
			dns: {"dot-server": true, "listen-address": []any{"192.0.2.1"}}}, 1},
		{"DoH disabled, so ssh on 443 is alone", map[string]map[string]any{
			ssh: {"port": []any{443}}, dns: {"listen-address": []any{"192.0.2.1"}}}, 0},
		{"ssh disabled, so DoT on 22 is alone", map[string]map[string]any{
			ssh: {"disabled": true}, dns: {"dot-server": true, "dot-port": 22, "listen-address": []any{"192.0.2.1"}}}, 0},
	}
	for _, c := range cases {
		if got := portClashes(t, c.rows); len(got) != c.want {
			t.Errorf("%s: %d E-PORT-1, want %d: %v", c.what, len(got), c.want, got)
		}
	}
}

// F4: the web and API listeners are in the check, as they would otherwise fail to bind at apply. web
// is on by default, api off. web and api may share one port. Each clash has its control beside it.
func TestPortLintWebAndAPI(t *testing.T) {
	const ssh, dns, web, api = "/system/service/ssh", "/ip/dns", "/system/service/web", "/system/service/api"
	cases := []struct {
		what string
		rows map[string]map[string]any
		want int
	}{
		{"web on its default 443 and DoH on 443, same IPv4 address", map[string]map[string]any{
			web: {"listen-address": []any{"192.0.2.1"}}, dns: {"doh-server": true, "listen-address": []any{"192.0.2.1"}}}, 1},
		{"web on 443 and DoH on 443, same IPv6 address", map[string]map[string]any{
			web: {"listen-address": []any{"2001:db8::1"}}, dns: {"doh-server": true, "listen-address": []any{"2001:db8::1"}}}, 1},
		{"web on every address (the default) and DoH on one address", map[string]map[string]any{
			dns: {"doh-server": true, "listen-address": []any{"192.0.2.1"}}}, 1},
		{"control: web moved to 8443", map[string]map[string]any{
			web: {"port": 8443}, dns: {"doh-server": true, "listen-address": []any{"192.0.2.1"}}}, 0},
		{"control: web and DoH on different IPv6 addresses", map[string]map[string]any{
			web: {"listen-address": []any{"2001:db8::2"}}, dns: {"doh-server": true, "listen-address": []any{"2001:db8::1"}}}, 0},
		{"control: web on an IPv4 address and DoH on an IPv6 one", map[string]map[string]any{
			web: {"listen-address": []any{"192.0.2.1"}}, dns: {"doh-server": true, "listen-address": []any{"2001:db8::1"}}}, 0},
		{"control: web disabled, DoH on 443", map[string]map[string]any{
			web: {"disabled": true}, dns: {"doh-server": true, "listen-address": []any{"192.0.2.1"}}}, 0},
		{"the redirect port and ssh on 80", map[string]map[string]any{
			web: {"http-redirect": true}, ssh: {"port": []any{80}}}, 1},
		{"control: redirect off, ssh on 80", map[string]map[string]any{
			web: {"http-redirect": false}, ssh: {"port": []any{80}}}, 0},
		{"the redirect on another port, ssh on 80", map[string]map[string]any{
			web: {"http-redirect": true, "http-port": 8080}, ssh: {"port": []any{80}}}, 0},
		{"api on 443 and ssh on 443", map[string]map[string]any{
			web: {"disabled": true}, api: {"disabled": false}, ssh: {"port": []any{443}}}, 1},
		{"control: api disabled, ssh on 443", map[string]map[string]any{
			web: {"disabled": true}, ssh: {"port": []any{443}}}, 0},
		{"web and api share 443 and agree", map[string]map[string]any{
			api: {"disabled": false}}, 0},
		{"web and api on one port, one on a single address", map[string]map[string]any{
			web: {"listen-address": []any{"192.0.2.1"}}, api: {"disabled": false}}, 0},
	}
	for _, c := range cases {
		if got := portClashesRaw(t, c.rows); len(got) != c.want {
			t.Errorf("%s: %d E-PORT-1, want %d: %v", c.what, len(got), c.want, got)
		}
	}
}

// A-1195: SNMP's agent is in the port check. Each clash has its control: the UDP socket of the agent
// and the resolver's on one address clash, on two addresses (or two families, or two ports) they don't.
func TestPortLintSNMP(t *testing.T) {
	const snmp, dns, ntp = "/system/snmp", "/ip/dns", "/system/ntp/server"
	cases := []struct {
		what string
		rows map[string]map[string]any
		want int
	}{
		{"agent on 161 and the resolver moved to 161, same IPv4 address", map[string]map[string]any{
			snmp: {"disabled": false, "listen-address": []any{"192.0.2.1"}}, dns: {"port": 161, "listen-address": []any{"192.0.2.1"}}}, 1},
		{"control: the resolver on another IPv4 address", map[string]map[string]any{
			snmp: {"disabled": false, "listen-address": []any{"192.0.2.1"}}, dns: {"port": 161, "listen-address": []any{"192.0.2.2"}}}, 0},
		{"same IPv6 address, same port", map[string]map[string]any{
			snmp: {"disabled": false, "listen-address": []any{"2001:db8::1"}}, dns: {"port": 161, "listen-address": []any{"2001:db8::1"}}}, 1},
		{"control: IPv6 address against an IPv4 one", map[string]map[string]any{
			snmp: {"disabled": false, "listen-address": []any{"2001:db8::1"}}, dns: {"port": 161, "listen-address": []any{"192.0.2.1"}}}, 0},
		{"control: the agent on its own port 1161", map[string]map[string]any{
			snmp: {"disabled": false, "listen-address": []any{"192.0.2.1:1161"}}, dns: {"port": 161, "listen-address": []any{"192.0.2.1"}}}, 0},
		{"agent given port 123 against the NTP server on every address", map[string]map[string]any{
			snmp: {"disabled": false, "listen-address": []any{"192.0.2.1:123"}}, ntp: {"disabled": false}}, 1},
		{"control: the agent on 161 against the NTP server", map[string]map[string]any{
			snmp: {"disabled": false, "listen-address": []any{"192.0.2.1"}}, ntp: {"disabled": false}}, 0},
		{"SNMP off, so the resolver on 161 is alone", map[string]map[string]any{
			snmp: {"disabled": true, "listen-address": []any{"192.0.2.1"}}, dns: {"port": 161, "listen-address": []any{"192.0.2.1"}}}, 0},
	}
	for _, c := range cases {
		if got := portClashes(t, c.rows); len(got) != c.want {
			t.Errorf("%s: %d E-PORT-1, want %d: %v", c.what, len(got), c.want, got)
		}
	}
}

// An addon's listen grant refuses a port the box's own services or a tunnel use, on a TCP or
// UDP match of the protocol. The controls: another port, a clash with no grant, a disabled addon, and
// the same port on the other protocol are all accepted.
func TestAddonListenClash(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	reg.DeclareListeners("addon:pmap", []schema.Listener{{Proto: "udp", Port: 51820}, {Proto: "tcp", Port: 8443}})
	check := func(addon map[string]any, wg map[string]any, web map[string]any) int {
		b := schema.EmptyConfig().Edit()
		put := func(path, id string, f map[string]any) {
			o := reg.Object(path)
			r := schema.NewRow(id, "")
			for k, v := range f {
				val, err := o.Field(k).Type.Normalize(v)
				if err != nil {
					t.Fatalf("%s %s: %v", path, k, err)
				}
				r = r.With(k, val)
			}
			b.Put(path, r)
		}
		put("/system/service/web", schema.SingletonID, web)
		if wg != nil {
			put("/interface/wireguard", "wg1", wg)
		}
		put("/system/addon", "pmap", addon)
		cfg := b.Done()
		n := 0
		for _, p := range schema.ValidateConfig(reg, cfg, cfg, "") {
			if p.Code == "E-ADDON-4" {
				n++
			}
		}
		return n
	}
	on := map[string]any{"name": "pmap", "disabled": false, "listen-zones": []any{"LAN"}}
	web := map[string]any{"disabled": true}
	wg := map[string]any{"name": "wg0", "listen-port": 51820}
	if n := check(on, wg, web); n != 1 {
		t.Errorf("udp 51820 of a tunnel: %d errors, want 1", n)
	}
	if n := check(on, nil, map[string]any{"disabled": false, "port": 8443}); n != 1 {
		t.Errorf("tcp 8443 of the web service: %d errors, want 1", n)
	}
	if n := check(on, map[string]any{"name": "wg0", "listen-port": 51821}, map[string]any{"disabled": false, "port": 9443}); n != 0 {
		t.Errorf("no clash: %d errors", n)
	}
	if n := check(on, map[string]any{"name": "wg0", "listen-port": 51820, "disabled": true}, web); n != 0 {
		t.Errorf("a disabled tunnel listens on nothing: %d errors", n)
	}
	if n := check(map[string]any{"name": "pmap", "disabled": false}, wg, web); n != 0 {
		t.Errorf("an addon with no listen-zones opens nothing: %d errors", n)
	}
	if n := check(map[string]any{"name": "pmap", "listen-zones": []any{"LAN"}}, wg, web); n != 0 {
		t.Errorf("a disabled addon opens nothing: %d errors", n)
	}
	// The same port on the other protocol is another socket: tcp 51820 is not WireGuard's.
	reg.DeclareListeners("addon:pmap", []schema.Listener{{Proto: "tcp", Port: 51820}})
	if n := check(on, wg, web); n != 0 {
		t.Errorf("tcp 51820 against a udp tunnel: %d errors", n)
	}
}
