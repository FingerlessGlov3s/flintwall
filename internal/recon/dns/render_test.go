package dns

import (
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	dnss "flintwall.org/flintwall/internal/schema/dns"
)

func cfg(t *testing.T, rows map[string][]map[string]any) *schema.Config {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	n := 0
	for path, list := range rows {
		o := reg.Object(path)
		for _, f := range list {
			n++
			r := schema.NewRow(schema.NewID(), "")
			if o.Kind == schema.Singleton {
				r = schema.NewRow(schema.SingletonID, "")
			}
			for k, v := range f {
				if ss, ok := v.([]string); ok {
					as := make([]any, len(ss))
					for i, s := range ss {
						as[i] = s
					}
					v = as
				}
				val, err := o.Field(k).Type.Normalize(v)
				if err != nil {
					t.Fatalf("%s %s: %v", path, k, err)
				}
				r = r.With(k, val)
			}
			b.Put(path, r)
		}
	}
	return b.Done()
}

// What the config says, line by line, and what only a restart changes. A forward under one of
// unbound's built-in zones makes it transparent, an expired exception is left out, and TLS servers
// get port 853.
func TestRender(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	c := cfg(t, map[string][]map[string]any{
		dnss.Path: {{"servers": []string{"192.0.2.53#dns.example.net", "2001:db8::53@8853#dns.example.net"}, "use-tls": true, "listen-address": []string{"192.0.2.1", "lan0"},
			"dnssec-insecure-domains": []string{"old.example,2026-11-01", "now.example,2026-11-07", "always.example"}, "cache-max-ttl": "2h", "serve-expired-client-timeout": "1500ms"}},
		dnss.StaticPath: {{"name": "www.example.com", "address": "2001:db8::7", "type": "AAAA", "add-ptr": true, "ttl": "5m"},
			{"name": "ads.example.com", "type": "nxdomain", "match-subdomain": true},
			{"name": "t.example.com", "type": "TXT", "text": `say "hi"`},
			{"name": "_x._tcp.example.com", "type": "SRV", "srv-priority": 1, "srv-weight": 2, "srv-port": 443, "srv-target": "www.example.com"}},
		dnss.ForwardPath: {{"zone": "corp.test", "servers": []string{"192.0.2.54"}, "use-tcp": true}, {"zone": "10.0.0.0/8", "servers": []string{"192.0.2.55"}}, {"zone": "1.10.in-addr.arpa", "servers": []string{"192.0.2.56"}}},
		dnss.AccessPath:  {{"src-type": "prefix", "prefix": "2001:db8:1::/48", "action": "allow-snoop"}},
	})
	r := Render(c, Paths{Dir: "/run/u", User: "unbound", CertBundle: "/etc/ca.crt"}, now, Inputs{})
	for _, want := range []string{
		"\tinterface: 192.0.2.1\n", "\tinterface: lan0\n", "\tchroot: \"/run/u\"\n", "\ttls-cert-bundle: \"/run/u/tls/ca.crt\"\n", "\t# bundle from /etc/ca.crt\n",
		"\tforward-addr: 192.0.2.53@853#dns.example.net\n", "\tforward-addr: 2001:db8::53@8853#dns.example.net\n", "\tforward-tls-upstream: yes\n",
		"\tdomain-insecure: \"now.example.\"\n", "\tdomain-insecure: \"always.example.\"\n", "\tcache-max-ttl: 7200\n", "\tserve-expired-client-timeout: 1500\n",
		"\tlocal-data: \"www.example.com. 300 IN AAAA 2001:db8::7\"\n", "\tlocal-data-ptr: \"2001:db8::7 300 www.example.com.\"\n",
		"\tlocal-zone: \"ads.example.com.\" always_nxdomain\n", "\tlocal-data: 't.example.com. 86400 IN TXT \"say \\\"hi\\\"\"'\n",
		"\tlocal-data: \"_x._tcp.example.com. 86400 IN SRV 1 2 443 www.example.com.\"\n",
		"\tlocal-zone: \"corp.test.\" transparent\n", "\tlocal-zone: \"10.in-addr.arpa.\" nodefault\n", "\tlocal-zone: \"1.10.in-addr.arpa.\" transparent\n",
		"\tname: \"corp.test.\"\n", "\tforward-tcp-upstream: yes\n", "\tdomain-insecure: \"corp.test.\"\n",
		"\taccess-control: 2001:db8:1::/48 allow_snoop\n", "\tmodule-config: \"validator iterator\"\n",
	} {
		if !strings.Contains(r.Text, want) {
			t.Errorf("missing %q in:\n%s", want, r.Text)
		}
	}
	if strings.Contains(r.Text, "old.example") {
		t.Error("an expired exception is in the config")
	}
	if !strings.Contains(r.StartKey, "interface: lan0") || strings.Contains(r.StartKey, "forward-addr") {
		t.Errorf("the start key: %s", r.StartKey)
	}
	// What changes the start key, and what doesn't.
	c2 := cfg(t, map[string][]map[string]any{dnss.Path: {{"servers": []string{"192.0.2.53#dns.example.net"}, "use-tls": true, "listen-address": []string{"192.0.2.1", "lan0"}}}})
	if Render(c2, Paths{Dir: "/run/u", User: "unbound", CertBundle: "/etc/ca.crt"}, now, Inputs{}).StartKey != r.StartKey {
		t.Error("servers and exceptions changed the start key")
	}
	c3 := cfg(t, map[string][]map[string]any{dnss.Path: {{"servers": []string{"192.0.2.53"}, "port": 5353}}})
	if Render(c3, Paths{Dir: "/run/u"}, now, Inputs{}).StartKey == r.StartKey {
		t.Error("a port change didn't change the start key")
	}
	// No servers, mode=forward: unbound waits rather than recursing.
	if r := Render(schema.EmptyConfig(), Paths{Dir: "/run/u"}, now, Inputs{}); r.Enabled || r.Waiting == "" {
		t.Errorf("a fresh box: %+v", r.Waiting)
	}
}

func TestParseInfra(t *testing.T) {
	got := ParseInfra("192.0.2.99 . ttl 894 ping 0 var 94 rtt 376 rto 6016 tA 0 tAAAA 1 tother 3 ednsknown 0 edns 0 delay 0 lame dnssec 0 rec 1 A 0 other 0\nsomething odd\n")
	if len(got) != 2 || got[0] != "192.0.2.99 for .: rtt 376ms, rto 6016ms, 4 timeouts, edns not known, lame for rec" || got[1] != "something odd" {
		t.Errorf("%q", got)
	}
}

// privateAddressLines is the list of ranges the resolver strips from an upstream's answer, written out
// here from the ranges' own definitions (RFC 1918, 6598, 1122, 3927, 4193, 4291) and not from the code.
var privateAddressLines = []string{
	"private-address: 0.0.0.0/8",
	"private-address: 10.0.0.0/8",
	"private-address: 100.64.0.0/10",
	"private-address: 127.0.0.0/8",
	"private-address: 169.254.0.0/16",
	"private-address: 172.16.0.0/12",
	"private-address: 192.168.0.0/16",
	"private-address: ::/128",
	"private-address: ::1/128",
	"private-address: ::ffff:0:0/96",
	"private-address: fc00::/7",
	"private-address: fe80::/10",
}

func rebindLines(text string) []string {
	var out []string
	for _, l := range lines(text) {
		if strings.HasPrefix(l, "private-address:") || strings.HasPrefix(l, "private-domain:") {
			out = append(out, l)
		}
	}
	return out
}

// By default the resolver strips private, loopback, link-local, ULA and mapped-IPv4 addresses
// from an upstream's answers, on both families. The documentation ranges are not stripped (the control:
// a public answer passes), and turning the setting off emits nothing.
func TestRenderRebindProtectionDefaultsOn(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	c := cfg(t, map[string][]map[string]any{dnss.Path: {{"servers": []string{"192.0.2.53"}}}})
	r := Render(c, Paths{Dir: "/run/u", User: "unbound"}, now, Inputs{})
	got := rebindLines(r.Text)
	for _, want := range privateAddressLines {
		if !slices.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, r.Text)
		}
	}
	if len(got) != len(privateAddressLines) {
		t.Errorf("more than the list: %v", got)
	}
	// Positive controls: addresses an upstream may rightly answer with are not in the list.
	for _, public := range []string{"192.0.2.", "198.51.100.", "203.0.113.", "2001:db8:", "8.8.", "2606:"} {
		for _, l := range got {
			if strings.Contains(l, " "+public) {
				t.Errorf("%q strips a public or documentation range", l)
			}
		}
	}
	// The block is in the server clause, ahead of the first top-level clause.
	if i, j := strings.Index(r.Text, "private-address:"), strings.Index(r.Text, "remote-control:"); i < 0 || j < i {
		t.Errorf("private-address is not in the server clause:\n%s", r.Text)
	}
	// A change to it is a live reload, not a restart: the start key is the same with it off.
	off := cfg(t, map[string][]map[string]any{dnss.Path: {{"servers": []string{"192.0.2.53"}, "rebind-protection": false}}})
	ro := Render(off, Paths{Dir: "/run/u", User: "unbound"}, now, Inputs{})
	if l := rebindLines(ro.Text); len(l) != 0 {
		t.Errorf("rebind-protection=no still emits %v", l)
	}
	if ro.StartKey != r.StartKey {
		t.Error("rebind-protection changed the start key, so it would restart unbound")
	}
}

// Extra prefixes join the list once each, exceptions come out as private-domain, and a forward with
// allow-private=yes (the default) is an exception too while allow-private=no is not.
func TestRenderRebindExtrasAndExceptions(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	c := cfg(t, map[string][]map[string]any{
		dnss.Path: {{"servers": []string{"192.0.2.53"}, "rebind-extra-prefixes": []string{"203.0.113.0/24", "2001:db8:77::/48", "10.0.0.0/8"},
			"rebind-allow-domains": []string{"Intranet.Example.org", "corp.example.org"}}},
		dnss.ForwardPath: {{"zone": "corp.example.org", "servers": []string{"192.0.2.54"}}, {"zone": "partner.example.net", "servers": []string{"192.0.2.55"}, "allow-private": false},
			{"zone": "lab.example.net", "servers": []string{"192.0.2.56"}}},
	})
	got := rebindLines(Render(c, Paths{Dir: "/run/u", User: "unbound"}, now, Inputs{}).Text)
	for _, want := range append([]string{"private-address: 203.0.113.0/24", "private-address: 2001:db8:77::/48",
		`private-domain: "intranet.example.org."`, `private-domain: "corp.example.org."`, `private-domain: "lab.example.net."`}, privateAddressLines...) {
		if !slices.Contains(got, want) {
			t.Errorf("no %q in %v", want, got)
		}
	}
	if slices.Contains(got, `private-domain: "partner.example.net."`) {
		t.Error("a forward with allow-private=no is excepted")
	}
	seen := map[string]bool{}
	for _, l := range got {
		if seen[l] {
			t.Errorf("%q is written twice", l)
		}
		seen[l] = true
	}
}

// A view's unbound strips them too, from the same settings: a tunnel's resolver is as able to answer
// with a private address as any other. The exception applies there as well.
func TestViewStripsPrivateAnswers(t *testing.T) {
	e := viewEff(t, map[string]any{"name": "vpn", "zone": "VPN", "outgoing-interface": "wg0", "servers": []string{"198.51.100.53"}},
		map[string][]map[string]any{dnss.Path: {{"rebind-allow-domains": []string{"intranet.example.org"}}}}, tunnelAddr("203.0.113.7/32"))
	v := renderOne(t, e)
	got := rebindLines(v.Text)
	for _, want := range append([]string{`private-domain: "intranet.example.org."`}, privateAddressLines...) {
		if !slices.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, v.Text)
		}
	}
}

// The forwarder's cap and back-off reach its config, with the defaults when unset (the
// control) and the row's values when set.
func TestDoHForwarderLimits(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	row := map[string]any{"doh-upstream": []string{"https://192.0.2.9/dns-query"}}
	r := Render(cfg(t, map[string][]map[string]any{dnss.Path: {row}}), Paths{Dir: "/run/u", User: "unbound"}, now, Inputs{})
	if !strings.Contains(r.DoH, `"max-queries":256`) || !strings.Contains(r.DoH, `"backoff":"30s"`) {
		t.Errorf("defaults: %s", r.DoH)
	}
	row["doh-upstream-max-queries"], row["doh-upstream-backoff"] = 40, "2m"
	r = Render(cfg(t, map[string][]map[string]any{dnss.Path: {row}}), Paths{Dir: "/run/u", User: "unbound"}, now, Inputs{})
	if !strings.Contains(r.DoH, `"max-queries":40`) || !strings.Contains(r.DoH, `"backoff":"2m0s"`) {
		t.Errorf("set: %s", r.DoH)
	}
}

// Unbound's hardening options are written as set, with unbound's own defaults when not.
// The expected lines are unbound.conf(5)'s names and defaults, written by hand.
func TestRenderHardeningOptions(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	render := func(f map[string]any) string {
		f["servers"] = []string{"192.0.2.53"}
		return Render(cfg(t, map[string][]map[string]any{dnss.Path: {f}}), Paths{Dir: "/run/u", User: "unbound"}, now, Inputs{}).Text
	}
	def := render(map[string]any{})
	for _, want := range []string{"\tharden-glue: yes\n", "\tharden-dnssec-stripped: yes\n", "\tharden-below-nxdomain: yes\n", "\tharden-referral-path: no\n",
		"\tharden-algo-downgrade: no\n", "\tuse-caps-for-id: no\n", "\taggressive-nsec: yes\n", "\tdeny-any: no\n", "\tunwanted-reply-threshold: 0\n"} {
		if !strings.Contains(def, want) {
			t.Errorf("default: no %q", want)
		}
	}
	set := render(map[string]any{"harden-glue": false, "harden-dnssec-stripped": false, "harden-below-nxdomain": false, "harden-referral-path": true,
		"harden-algo-downgrade": true, "use-caps-for-id": true, "aggressive-nsec": false, "deny-any": true, "unwanted-reply-threshold": 10000})
	for _, want := range []string{"\tharden-glue: no\n", "\tharden-dnssec-stripped: no\n", "\tharden-below-nxdomain: no\n", "\tharden-referral-path: yes\n",
		"\tharden-algo-downgrade: yes\n", "\tuse-caps-for-id: yes\n", "\taggressive-nsec: no\n", "\tdeny-any: yes\n", "\tunwanted-reply-threshold: 10000\n"} {
		if !strings.Contains(set, want) {
			t.Errorf("set: no %q", want)
		}
	}
}

// A-1356: every enabled /ipv6/address prefix joins the strip list, masked and once, on both families,
// and one published by a client (the managed layer here) counts too. Disabled rows, a host part waiting
// for a pool, and the setting off are the controls; the neighbour of the network is not stripped.
func TestRenderRebindOwnNetworks(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	rows := map[string][]map[string]any{
		dnss.Path: {{"servers": []string{"192.0.2.53"}}},
		"/ip/address": {
			{"address": "203.0.113.1/24", "interface": "lan0"},
			{"address": "198.51.100.9/24", "interface": "lan0", "disabled": true},
			{"address": "10.0.0.1/8", "interface": "lan1"},
		},
		"/ipv6/address": {{"address": "2001:db8:77::1/64", "interface": "lan0"}},
	}
	e := viewEffLike(t, rows, tunnelAddr("192.0.2.77/26"))
	got := OwnPrefixes(e)
	want := []string{"10.0.0.0/8", "192.0.2.64/26", "2001:db8:77::/64", "203.0.113.0/24"}
	if !slices.Equal(got, want) {
		t.Fatalf("OwnPrefixes = %v, want %v", got, want)
	}
	r := Render(e.Config, Paths{Dir: "/run/u", User: "unbound"}, now, Inputs{Own: got})
	l := rebindLines(r.Text)
	for _, p := range []string{"203.0.113.0/24", "2001:db8:77::/64", "192.0.2.64/26"} {
		if !slices.Contains(l, "private-address: "+p) {
			t.Errorf("no private-address for own network %s in %v", p, l)
		}
	}
	if slices.Contains(l, "private-address: 198.51.100.0/24") {
		t.Error("a disabled address's network is stripped")
	}
	n := 0
	for _, x := range l {
		if x == "private-address: 10.0.0.0/8" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("10.0.0.0/8 written %d times", n)
	}
	if ro := Render(e.Config, Paths{Dir: "/run/u", User: "unbound"}, now, Inputs{Own: got}); ro.StartKey != r.StartKey {
		t.Error("start key differs")
	}
	rows[dnss.Path][0]["rebind-protect-own-networks"] = false
	off := Render(cfg(t, rows), Paths{Dir: "/run/u", User: "unbound"}, now, Inputs{Own: got})
	if g := rebindLines(off.Text); len(g) != len(privateAddressLines) {
		t.Errorf("setting off still adds own networks: %v", g)
	}
	if off.StartKey != r.StartKey {
		t.Error("the setting changed the start key, so it would restart unbound")
	}
}

func viewEffLike(t *testing.T, rows map[string][]map[string]any, pub ...pubRow) *schema.Effective {
	t.Helper()
	e := effOf(t, rows)
	reg, _ := all.Registry()
	e.Managed = schema.Layer{Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}
	for i, p := range pub {
		o := reg.Object(p.path)
		r := schema.NewRow("01JPUB0000000000000000000"+string(rune('A'+i)), "")
		for k, v := range p.fields {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", p.path, k, err)
			}
			r = r.With(k, val)
		}
		key := schema.RowKey{Path: p.path, ID: r.ID}
		e.Managed.Rows[key] = r
		e.Managed.RowOwners[key] = "addon:vpn-manager"
	}
	return e
}

// The resolver options of the service-options round: each appears as written, with a near-miss, and
// the module order puts dns64 ahead of the validator.
func TestRenderServiceOptions(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	render := func(f map[string]any) string {
		return Render(cfg(t, map[string][]map[string]any{dnss.Path: {f}}), Paths{Dir: "/run/u", User: "unbound"}, now, Inputs{}).Text
	}
	txt := render(map[string]any{"servers": []string{"192.0.2.53"}, "key-cache-size": "8M", "neg-cache-size": "2M", "prefetch-key": true, "serve-expired-ttl": "6h",
		"qname-minimisation-strict": true, "ratelimit-size": "1M", "ip-ratelimit-size": "2M", "ip-ratelimit-factor": 4,
		"ratelimit-for-domain": []string{"example.com 100"}, "ratelimit-below-domain": []string{"example.net 7"},
		"do-ip6": false, "do-udp": false, "num-threads": 2, "max-concurrent-queries": 512, "outgoing-range": 256,
		"log-replies": true, "log-local-actions": true, "verbosity": 2, "dns64-prefix": "2001:db8:64::/96",
		"custom-server": "do-ip6: yes\nrrset-roundrobin: yes", "custom-toplevel": "stub-zone:\n\tname: \"x.example.\"\n\tstub-addr: 192.0.2.9"})
	for _, want := range []string{"\tkey-cache-size: 8388608\n", "\tneg-cache-size: 2097152\n", "\tprefetch-key: yes\n", "\tserve-expired-ttl: 21600\n",
		"\tqname-minimisation-strict: yes\n", "\tratelimit-size: 1048576\n", "\tip-ratelimit-size: 2097152\n", "\tip-ratelimit-factor: 4\n",
		"\tratelimit-for-domain: \"example.com.\" 100\n", "\tratelimit-below-domain: \"example.net.\" 7\n",
		"\tdo-ip4: yes\n", "\tdo-ip6: no\n", "\tdo-udp: no\n", "\tdo-tcp: yes\n", "\tnum-threads: 2\n", "\tnum-queries-per-thread: 512\n", "\toutgoing-range: 256\n",
		"\tlog-replies: yes\n", "\tlog-local-actions: yes\n", "\tverbosity: 2\n", "\tdns64-prefix: 2001:db8:64::/96\n", "module-config: \"dns64 validator iterator\"",
		"\tdo-ip6: yes\n\trrset-roundrobin: yes\nremote-control:", "\nstub-zone:\n\tname: \"x.example.\""} {
		if !strings.Contains(txt, want) {
			t.Errorf("missing %q in\n%s", want, txt)
		}
	}
	// custom-server is inside server:, ahead of remote-control:, and custom-toplevel is last.
	if i, j := strings.Index(txt, "rrset-roundrobin"), strings.Index(txt, "remote-control:"); i < 0 || i > j {
		t.Error("custom-server isn't inside server:")
	}
	if !strings.HasSuffix(strings.TrimSpace(txt), "stub-addr: 192.0.2.9") {
		t.Error("custom-toplevel isn't last")
	}
	// The defaults: nothing synthesised, no custom text, verbosity 1, the whole transport on.
	d := render(map[string]any{"servers": []string{"192.0.2.53"}})
	for _, no := range []string{"dns64", "custom-", "stub-zone", "ratelimit-for-domain"} {
		if strings.Contains(d, no) {
			t.Errorf("default config has %q:\n%s", no, d)
		}
	}
	for _, want := range []string{"\tverbosity: 1\n", "\tdo-ip4: yes\n", "\tdo-ip6: yes\n", "\tdo-udp: yes\n", "\tdo-tcp: yes\n", "\tnum-threads: 1\n", "module-config: \"validator iterator\""} {
		if !strings.Contains(d, want) {
			t.Errorf("default config lacks %q", want)
		}
	}
	// The transport lines are start-only: they change StartKey, and a cache size doesn't.
	key := func(f map[string]any) string {
		return Render(cfg(t, map[string][]map[string]any{dnss.Path: {f}}), Paths{Dir: "/run/u"}, now, Inputs{}).StartKey
	}
	base := map[string]any{"servers": []string{"192.0.2.53"}}
	if key(base) == key(map[string]any{"servers": []string{"192.0.2.53"}, "do-udp": false}) || key(base) != key(map[string]any{"servers": []string{"192.0.2.53"}, "key-cache-size": "8M"}) {
		t.Error("do-udp must change what only a restart applies, and key-cache-size must not")
	}
}
