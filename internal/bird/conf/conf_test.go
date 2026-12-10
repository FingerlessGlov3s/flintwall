package conf

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/routing"
)

var update = flag.Bool("update", false, "rewrite the golden files")

type row struct {
	path   string
	fields map[string]any
}

func m(kv ...any) map[string]any {
	out := map[string]any{}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

func rid(i int) string { return fmt.Sprintf("01J00000000000000000000%03d", i) }

// effective builds an effective config, row i getting id rid(i), so references can name rows.
func effective(t *testing.T, rows ...row) *schema.Effective { return effectiveV(t, true, rows...) }

// effectiveV builds the effective config, refusing an invalid one when validate is set. A test of what
// the generator does with a config the validators would refuse turns it off.
func effectiveV(t *testing.T, validate bool, rows ...row) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	ids := map[schema.PoolName]map[string]uint32{schema.PoolTable: {}}
	for i, r := range rows {
		o := reg.Object(r.path)
		id := rid(i)
		if o.Kind == schema.Singleton {
			id = schema.SingletonID
		}
		rw := schema.NewRow(id, "")
		if o.Kind == schema.Ordered {
			rw = schema.NewRow(id, fmt.Sprintf("a%03d", i))
		}
		for k, v := range r.fields {
			f := o.Field(k)
			if f == nil {
				t.Fatalf("%s has no %s", r.path, k)
			}
			val, err := f.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", r.path, k, err)
			}
			rw = rw.With(k, val)
		}
		b.Put(r.path, rw)
		if r.path == routing.Table.Path {
			ids[schema.PoolTable][id] = uint32(1000 + i)
		}
	}
	cfg := b.Done()
	if errs := schema.Errors(schema.ValidateRows(reg, cfg)); validate && len(errs) > 0 {
		t.Fatalf("the test's config isn't valid: %v", errs)
	}
	return &schema.Effective{Registry: reg, Config: cfg, IDs: ids}
}

const sec = "secret:01J0000000000000000000SECR"

// reference is the catalogue's reference topology, on both families.
func reference() []row {
	return []row{
		{"/ip/address", m("address", "192.0.2.1/32", "interface", "lo")},
		{"/ipv6/address", m("address", "2001:db8:1::1/128", "interface", "lo")},
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.FilterPath, m("chain", "from-primary", "match-prefix", []any{"0.0.0.0/0"}, "set-pref-src", "192.0.2.1", "set-local-pref", 200, "action", "accept")},
		{routing.FilterPath, m("chain", "from-primary", "match-prefix", []any{"::/0"}, "set-pref-src", "2001:db8:1::1", "set-local-pref", 200, "action", "accept")},
		{routing.FilterPath, m("chain", "from-backup", "match-prefix", []any{"0.0.0.0/0"}, "set-pref-src", "192.0.2.1", "set-local-pref", 100, "action", "accept")},
		{routing.FilterPath, m("chain", "from-backup", "match-prefix", []any{"::/0"}, "set-pref-src", "2001:db8:1::1", "set-local-pref", 100, "action", "accept")},
		{routing.BGPTemplatePath, m("name", "transit", "instance", rid(2), "address-families", []any{"ipv4", "ipv6"}, "use-bfd", "yes",
			"keepalive-time", 3, "hold-time", 9, "network", []any{"198.51.100.8/29", "2001:db8:1000::/48"}, "network-blackhole", true)},
		{routing.BGPPeerPath, m("name", "primary", "template", rid(7), "remote-address", "203.0.113.1", "remote-as", 64500, "source-interface", "ppp0", "in-filter", "from-primary")},
		{routing.BGPPeerPath, m("name", "backup", "template", rid(7), "remote-address", "203.0.113.5", "remote-as", 64501, "source-interface", "l2tp0", "in-filter", "from-backup", "output-prepend", 3)},
	}
}

func generate(t *testing.T, in Input) Output {
	t.Helper()
	in.ROSocket = "/run/flintwall/bird-ro.ctl"
	out := Generate(in)
	for _, err := range out.Errors {
		t.Errorf("generate: %v", err)
	}
	return out
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		os.MkdirAll("testdata", 0o755)
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to write it)", err)
	}
	if string(want) != got {
		t.Errorf("%s differs from what's generated. Run with -update, and read the diff", path)
	}
}

func TestReferenceTopology(t *testing.T) {
	out := generate(t, Input{E: effective(t, reference()...)})
	if !out.Needed {
		t.Fatal("BGP is configured, and BIRD isn't needed")
	}
	golden(t, "reference.conf", out.Text())
	text := out.Text()
	for _, want := range []string{
		"router id 192.0.2.1;",                          // a loopback's /32, A-621
		"protocol bgp bgp_01j00000000000000000000008 {", // names from ids, A-620
		"neighbor 203.0.113.1 as 64500;", "neighbor 203.0.113.5 as 64501;",
		"interface \"ppp0\";", "hold time 9;", "keepalive time 3;", "bfd on;",
		"long lived graceful restart no;",    // RFC 9494 section 5
		"receive limit 1000 action disable;", // A-356: the chain takes only defaults
		"bgp_path.prepend(64512);",
		"krt_prefsrc = 2001:db8:1::1;", "krt_prefsrc = 192.0.2.1;",
		"krt_metric = 20006;", "preference = 984;",
		"if net ~ [ 0.0.0.0/8+, 10.0.0.0/8+", "if net.len > 24 then reject;", "if net.len > 48 then reject;",
		"if (65535,0) ~ bgp_community then bgp_local_pref = 0;",
		"protocol kernel kernel4_254 {", "protocol kernel kernel6_254 {", "learn yes;", "persist yes;", "metric 0;",
		"if krt_metric = 4294967295 then reject;", "if krt_source = 242 then reject;",
		"protocol bfd bfd_main {", "min rx interval 300 ms;",
		"cli \"/run/flintwall/bird-ro.ctl\" { restrict; };",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in the generated config", want)
		}
	}
	// The backup prepends three times, the primary never.
	if n := strings.Count(text, "bgp_path.prepend(64512);"); n != 6 {
		t.Errorf("prepends: %d, want 3 per family on the backup alone", n)
	}
}

func TestNothingNeedsBIRD(t *testing.T) {
	out := generate(t, Input{E: effective(t, row{routing.BGPInstancePath, m("name", "edge", "as", 64512)})})
	if out.Needed || out.Text() != "" {
		t.Errorf("an instance with no peer started BIRD: %q", out.Text())
	}
}

// R-01: the same config gives the same bytes, rows shuffled or renamed.
func TestDeterministic(t *testing.T) {
	a := generate(t, Input{E: effective(t, reference()...)}).Text()
	b := generate(t, Input{E: effective(t, reference()...)}).Text()
	if a != b {
		t.Fatal("two runs differ")
	}
	rows := reference()
	rows[8].fields["name"] = "renamed"
	c := generate(t, Input{E: effective(t, rows...)}).Text()
	if strings.Replace(a, `description "primary";`, `description "renamed";`, 1) != c {
		t.Error("a rename changed more than the description")
	}
}

// A disabled template shuts the peers that name it, and no others (TEMPLATE-1).
func TestDisabledTemplateDisablesItsPeers(t *testing.T) {
	rows := reference()
	up := generate(t, Input{E: effective(t, rows...)})
	rows[7].fields["disabled"] = true
	down := generate(t, Input{E: effective(t, rows...)})
	for _, i := range []int{8, 9} {
		n := Name("bgp", rid(i))
		if strings.Contains(up.Sessions[n], "disabled yes;") || !strings.Contains(down.Sessions[n], "disabled yes;") {
			t.Errorf("peer %d: the disabled template must disable it, and only then", i)
		}
	}
	// Control: a peer that names no template is not disabled by it.
	rows = reference()
	rows[9].fields["template"] = nil
	delete(rows[9].fields, "template")
	rows[9].fields["instance"] = rid(2)
	rows[7].fields["disabled"] = true
	n := Name("bgp", rid(9))
	if got := generate(t, Input{E: effective(t, rows...)}).Sessions[n]; strings.Contains(got, "disabled yes;") {
		t.Error("a peer with no template is disabled by someone else's template")
	}
}

func TestCheckDownDisablesOnlyItsPeer(t *testing.T) {
	rows := append(reference(), row{"/routing/check", m("name", "up", "target", "192.0.2.99")})
	rows[8].fields["check"] = rid(len(rows) - 1)
	e := effective(t, rows...)
	up := generate(t, Input{E: e})
	down := generate(t, Input{E: e, ChecksDown: map[string]bool{rid(len(rows) - 1): true}})
	if strings.Contains(up.Text(), "disabled yes;") {
		t.Error("a peer whose check is up is disabled")
	}
	p, b := Name("bgp", rid(8)), Name("bgp", rid(9))
	if !strings.Contains(down.Sessions[p], "disabled yes;") {
		t.Error("the peer whose check is down isn't written disabled (A-624)")
	}
	if down.Sessions[b] != up.Sessions[b] {
		t.Error("another peer's block changed")
	}
	if down.Filters != up.Filters {
		t.Error("filters changed with a check")
	}
}

func TestFilterOnlyChangeTouchesOnlyFilters(t *testing.T) {
	a := generate(t, Input{E: effective(t, reference()...)})
	rows := reference()
	rows[3].fields["set-local-pref"] = 300
	b := generate(t, Input{E: effective(t, rows...)})
	if a.Global != b.Global || a.Protocols != b.Protocols {
		t.Error("a change to a chain changed more than the filters")
	}
	if a.Filters == b.Filters {
		t.Error("the change isn't in the filters")
	}
}

func TestSecretsStayReferences(t *testing.T) {
	rows := reference()
	rows[8].fields["password"] = sec
	out := generate(t, Input{E: effective(t, rows...)})
	if !strings.Contains(out.Text(), `password "{{`+sec+`}}";`) {
		t.Error("the password isn't a reference")
	}
}

func TestGracefulShutdown(t *testing.T) {
	out := generate(t, Input{E: effective(t, reference()...), GracefulShutdown: true})
	if !strings.Contains(out.Filters, "define fw_gshut = 1;") {
		t.Error("graceful shutdown isn't on")
	}
	if !strings.Contains(out.Filters, "if fw_gshut = 1 then bgp_community.add((65535,0));") {
		t.Error("eBGP export doesn't add GRACEFUL_SHUTDOWN")
	}
	// Turning it on changes the filters and the OSPF blocks, never the daemon-wide part, which
	// would restart BIRD and close the sessions it's meant to drain. The control is a change that
	// does touch it.
	off := generate(t, Input{E: effective(t, reference()...)})
	if off.Global != out.Global || off.Filters == out.Filters || !strings.Contains(off.Filters, "define fw_gshut = 0;") {
		t.Error("graceful shutdown changes the daemon-wide part, or not the filters")
	}
	rows := reference()
	rows = append(rows, row{routing.BirdPath, m("threads", 2)})
	if generate(t, Input{E: effective(t, rows...)}).Global == off.Global {
		t.Error("the control: threads didn't change the daemon-wide part")
	}
}

// A-397: an HA standby's OSPF is a stub router with every interface at the most cost, on OSPFv2
// for IPv4 and OSPFv3 for IPv6; BGP and the filters are as on the active. The active is the
// control, with the configured cost and stub router.
func TestStandbyOSPF(t *testing.T) {
	rows := []row{
		{routing.OSPFInstancePath, m("name", "v2", "version", "2")}, // 0
		{routing.OSPFInstancePath, m("name", "v3", "version", "3")}, // 1
		{routing.OSPFAreaPath, m("name", "b4", "instance", rid(0), "area-id", "0")},
		{routing.OSPFAreaPath, m("name", "b6", "instance", rid(1), "area-id", "0")},
		{routing.OSPFInterfacePath, m("area", rid(2), "interfaces", []any{"lan0"}, "cost", 20, "passive", "yes")},
		{routing.OSPFInterfacePath, m("area", rid(3), "interfaces", []any{"lan0"}, "cost", 30, "passive", "yes")},
	}
	e := effective(t, rows...)
	act, stby := generate(t, Input{E: e}), generate(t, Input{E: e, Standby: true})
	for _, c := range []struct {
		name, out string
		want      []string
		not       []string
	}{
		{"active", act.Protocols, []string{"protocol ospf v2", "protocol ospf v3", "\tstub router no;", "cost 20;", "cost 30;"}, []string{"stub router yes;", "cost 65535;"}},
		{"standby", stby.Protocols, []string{"protocol ospf v2", "protocol ospf v3", "\tstub router yes;"}, []string{"stub router no;", "cost 20;", "cost 30;"}},
	} {
		for _, w := range c.want {
			if !strings.Contains(c.out, w) {
				t.Errorf("%s: no %q", c.name, w)
			}
		}
		for _, w := range c.not {
			if strings.Contains(c.out, w) {
				t.Errorf("%s: has %q", c.name, w)
			}
		}
	}
	if n := strings.Count(stby.Protocols, "cost 65535;"); n != 2 {
		t.Errorf("standby: %d interfaces at the most cost, want both families' 2", n)
	}
	if act.Global != stby.Global || act.Filters != stby.Filters {
		t.Error("the standby's daemon-wide part or filters differ: a role change would restart BIRD or reload filters")
	}
}

func TestPeerLinkLocalOverPPP(t *testing.T) {
	rows := []row{
		{"/interface/pppoe-client", m("name", "ppp0", "interface", "eth1", "user", "u")},
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.FilterPath, m("chain", "in", "action", "accept", "match-prefix", []any{"::/0"})},
		{routing.BGPPeerPath, m("name", "isp", "instance", rid(1), "remote-address", "peer%ppp0", "remote-as", 64500, "in-filter", "in")},
		{"/interface/ethernet", m("name", "eth1", "default-name", "eth1")},
	}
	e := effective(t, rows...)
	waiting := generate(t, Input{E: e}).Sessions[Name("bgp", rid(3))]
	if !strings.Contains(waiting, "disabled yes;") {
		t.Error("a link-local peer with no address yet isn't disabled")
	}
	got := generate(t, Input{E: e, PeerLinkLocal: map[string]string{"ppp0": "fe80::2"}}).Sessions[Name("bgp", rid(3))]
	if !strings.Contains(got, "neighbor fe80::2 as 64500;") || strings.Contains(got, "disabled yes;") {
		t.Errorf("the far end's link-local isn't used:\n%s", got)
	}
	if !strings.Contains(got, "ipv6 {") || strings.Contains(got, "ipv4 {") {
		t.Error("a link-local peer's family isn't IPv6")
	}
}

func TestChainCompile(t *testing.T) {
	rows := []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.PrefixListPath, m("name", "cust", "prefixes", []any{"198.51.100.0/24{24,28}", "2001:db8:2000::/36+"})},
		{routing.FilterPath, m("chain", "c", "match-prefix-list", []any{"cust"}, "match-community", []any{"64500:100", "no-export"}, "match-community-mode", "all", "action", "jump", "jump-target", "d")},
		{routing.FilterPath, m("chain", "c", "match-as-path", "_64501$", "action", "reject")},
		{routing.FilterPath, m("chain", "c", "match-rpki", "invalid", "match-invert", true, "set-prepend", 2, "add-community", []any{"64512:1"}, "action", "accept")},
		{routing.FilterPath, m("chain", "d", "set-tag", 7, "action", "return")},
		{routing.RPKIPath, m("name", "cache", "remote", "192.0.2.50")},
		// A peer using the chain, so the golden is a whole config bird -p can parse (round 1).
		{routing.BGPPeerPath, m("name", "p", "instance", rid(0), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "c",
			"address-families", []any{"ipv4", "ipv6"})},
	}
	out := generate(t, Input{E: effective(t, rows...)})
	got := out.Text()
	golden(t, "chain.conf", got)
	for _, want := range []string{
		"define pl_01j00000000000000000000001_4 = [ 198.51.100.0/24{24,28} ];",
		"define pl_01j00000000000000000000001_6 = [ 2001:db8:2000::/36+ ];",
		"(64500,100) ~ bgp_community && (65535,65281) ~ bgp_community",
		"case fc_d_4(fw_localas, fw_ownas, fw_out) { 1: return 1; 2: return 2; }",
		"bgp_path ~ [= * 64501 =]",
		"if !(((bgp_path.len = 0 && roa_check(fw_roa4, net, fw_ownas) = ROA_INVALID) || (bgp_path.len > 0 && roa_check(fw_roa4, net, bgp_path.last) = ROA_INVALID))) then {",
		"if !(((bgp_path.len = 0 && roa_check(fw_roa6, net, fw_ownas) = ROA_INVALID) || (bgp_path.len > 0 && roa_check(fw_roa6, net, bgp_path.last) = ROA_INVALID))) then {",
		"function fc_d_4(int fw_localas; int fw_ownas; bool fw_out) -> int {",
		"fw_tag = 7;", "return 0;",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Count(got, "bgp_path.prepend(fw_localas);") != 4 {
		t.Error("set-prepend=2 should prepend twice per family")
	}
}

// TestEverything is one config with every kind of block and statement the generator writes, so the
// lab's bird -p on its golden file (TestBIRDParsesGeneratedConfig) proves all of them at once.
func TestEverything(t *testing.T) {
	rows := []row{
		{routing.BirdPath, m("threads", 2, "thread-max-latency", "500ms", "debug", []any{"states", "routes"}, "bfd-accept", []any{"ipv4", "ipv6", "direct", "multihop"},
			"bfd-strict-bind", true)},
		{routing.Table.Path, m("name", "isp", "multipath", true, "multipath-limit", 4, "scan-time", 30)},                                   // 1
		{routing.BGPInstancePath, m("name", "edge", "as", 64512, "router-id", "192.0.2.1", "confederation", 65000, "med-metric", true)},    // 2
		{routing.PrefixListPath, m("name", "cust", "prefixes", []any{"198.51.100.0/24{24,28}", "2001:db8:2000::/36+", "203.0.113.0/24-"})}, // 3
		{routing.CommunityListPath, m("name", "cl", "communities", []any{"64500:*", "no-export"}, "large-communities", []any{"64500:1:*"}, // 4
			"ext-communities", []any{"rt:64500:10"})},
		{routing.ASPathListPath, m("name", "al", "patterns", []any{"_64501$", "[= 64500 * =]"})}, // 5
		{routing.FilterPath, m("chain", "in", "match-prefix", []any{"0.0.0.0/0", "::/0"}, "match-as-path-length", "1-10", "match-first-as", []any{64500},
			"match-origin-as", []any{64500, 64501}, "match-community", []any{"64500:1"}, "match-large-community", []any{"64500:1:2"},
			"match-ext-community", []any{"rt:64500:10"}, "match-next-hop", []any{"203.0.113.1"}, "match-gateway", []any{"203.0.113.0/24"},
			"match-origin", "igp", "match-local-pref", "100-200", "match-med", "0", "match-protocol", []any{"bgp"}, "match-route-type", "unicast",
			"match-interface", []any{"wan0"}, "match-peer", []any{"isp"}, "match-tag", 0, "set-local-pref", 200, "set-med", 5,
			"set-path-delete", []any{64999}, "set-prepend-as", []any{64512}, "set-community", []any{"64512:1"}, "remove-community", []any{"64500:*"},
			"add-community", []any{"64512:2"}, "set-large-community", []any{"64512:1:1"}, "remove-large-community", []any{"64500:*:*"},
			"add-ext-community", []any{"rt:64512:1"}, "remove-community-list", []any{"cl"}, "set-pref-src", "192.0.2.1", "set-distance", 30,
			"set-origin", "igp", "set-weight", 2, "set-tag", 5, "set-mtu", 1400, "set-advmss", 1360, "set-window", 65535, "set-rtt", "10ms",
			"set-rttvar", "5ms", "set-ssthresh", 10, "set-cwnd", 10, "set-reordering", 3, "set-hoplimit", 64, "set-rto-min", "200ms",
			"set-initcwnd", 10, "set-initrwnd", 10, "set-quickack", true, "set-fastopen-no-cookie", true, "set-congctl", "cubic", "set-ecn", true,
			"set-realm", 3, "set-kernel-scope", "global", "set-lock", []any{"mtu", "cwnd"}, "action", "accept")}, // 6
		{routing.FilterPath, m("chain", "in", "match-prefix-list", []any{"cust"}, "match-community-list", []any{"cl"}, "match-as-path-list", []any{"al"},
			"match-as-path", "^64500_", "match-as-path-mask", "[= * 64501 =]", "match-prefix-length", "24", "match-rpki", "valid",
			"match-kernel-origin", []any{"static", "ppp"}, "match-invert", true, "set-route-type", "blackhole", "action", "jump", "jump-target", "help")},
		{routing.FilterPath, m("chain", "in", "action", "raw", "raw", "if net.len > 30 then reject;")},
		{routing.FilterPath, m("chain", "in", "set-next-hop", "203.0.113.9", "action", "continue")},
		{routing.FilterPath, m("chain", "help", "set-ospf-metric1", 10, "set-ospf-metric2", 20, "set-ospf-tag", 3, "match-ospf-metric", "1-100",
			"match-ospf-tag", 3, "action", "return")}, // 10
		{routing.FilterPath, m("chain", "out", "default-action", "accept", "set-prepend", 1, "set-ext-community", []any{"rt:64512:9"}, "action", "continue")},
		{routing.BGPTemplatePath, m("name", "transit", "instance", rid(2), "address-families", []any{"ipv4", "ipv6"}, "use-bfd", "yes", "bfd-min-rx", "200ms",
			"bfd-min-tx", "200ms", "bfd-idle-tx", "1s", "bfd-multiplier", 4, "bfd-passive", true, "hold-time", 9, "keepalive-time", 3,
			"graceful-restart", "yes", "long-lived-graceful-restart", "aware", "min-graceful-restart-time", 10, "max-long-lived-stale-time", 60,
			"receive-limit", 5000, "receive-limit-action", "restart", "input-limit", 4000, "export-limit", 100, "export-limit-action", "warn",
			"role", "provider", "require-role", true, "allow-as-in", 2, "extended-messages", true, "next-hop-self", "ebgp", "next-hop-prefer", "local",
			"link-local-next-hop-format", "double", "add-paths", "rx", "require-add-paths", true,
			"family-mandatory", []any{"ipv4"}, "disable-after-cease", []any{"admin-shutdown", "prefix-limit"}, "disable-after-error", true,
			"error-wait-time", "30,120", "send-hold-time", 18, "min-hold-time", 3, "min-keepalive-time", 1, "free-bind", true, "strict-bind", true,
			"ttl-security", true, "check-link", "yes", "out-filter", "out", "output-med", 10, "output-communities", []any{"64512:100"},
			"output-large-communities", []any{"64512:1:1"}, "output-ext-communities", []any{"rt:64512:1"}, "remove-private-as", true,
			"blackhole-communities", []any{"64500:666"}, "redistribute", []any{"connected", "static", "ospf"}, "accept-blackhole", true,
			"keep-own-communities", []any{"64512:100"}, "keep-own-large-communities", []any{"64512:1:1"}, "debug", []any{"states", "events"})}, // 12
		{routing.BGPPeerPath, m("name", "isp", "template", rid(12), "remote-address", "203.0.113.1", "remote-as", 64500, "in-filter", "in",
			"source-interface", "wan0", "password", sec, "network", []any{"198.51.100.8/29", "2001:db8:1000::/48"}, "network-require-route", false,
			"default-originate", "always", "routing-table", rid(1), "local-address", "203.0.113.2", "local-port", 1179, "remote-port", 1179)}, // 13
		{routing.BGPPeerPath, m("name", "ibgp", "instance", rid(2), "remote-address", "2001:db8::9", "remote-as", "internal", "multihop", "yes", "ttl", 3,
			"route-reflector-client", true, "cluster-id", "192.0.2.1", "next-hop-keep", "yes", "gateway-mode", "recursive", "igp-table", "main",
			"next-hop-address", []any{"2001:db8::1"}, "extended-next-hop", true, "passive", true, "confederation-member", true,
			"default-local-pref", 50, "allow-local-pref", true, "default-med", 1, "allow-med", true, "allow-as-sets", true, "enforce-first-as", false,
			"route-refresh", false, "enhanced-route-refresh", false, "enable-as4", true, "capabilities", true, "interpret-communities", false,
			"advertise-hostname", true, "require-graceful-restart", true, "long-lived-graceful-restart", "aware", "require-long-lived-graceful-restart", true, "import-table", false,
			"export-table", false, "keep-filtered", false, "tx-size-warning", "32M", "rov", "yes")},
		{routing.RPKIPath, m("name", "c1", "remote", "192.0.2.50", "port", 8282, "refresh", 600, "refresh-keep", true, "retry-keep", true, "expire-keep", true,
			"min-version", 1, "max-version", 2, "ignore-max-length", true, "authentication", "md5", "password", sec, "local-address", "192.0.2.1")},
		{routing.RPKIPath, m("name", "c2", "remote", "rpki.example.test")},
		{routing.ROAPath, m("prefix", "198.51.100.0/24", "max-length", 29, "as", 64512)},
		{routing.ROAPath, m("prefix", "2001:db8:1000::/48", "as", 64512)},
		{routing.BFDPath, m("name", "wan", "interfaces", []any{"wan*", "ppp0"}, "authentication", "meticulous-keyed-sha1", "password", sec, "password-id", 2)},
		{routing.BFDPath, m("name", "mh", "scope", "multihop", "min-rx", "500ms", "passive", true)},
		{routing.BFDPath, m("name", "nb", "scope", "neighbor", "neighbor-address", "192.0.2.77", "neighbor-interface", "eth1")},
		{routing.BFDPath, m("name", "nbm", "scope", "neighbor", "neighbor-address", "2001:db8::77", "neighbor-local-address", "2001:db8::1", "neighbor-multihop", true)},
		{routing.OSPFInstancePath, m("name", "v2", "router-id", "192.0.2.1", "redistribute", []any{"static", "bgp"}, "out-filter", "out",
			"redistribute-metric-type", "1", "redistribute-tag", 7, "originate-default", "if-installed", "rfc1583-compat", true, "stub-router", true,
			"tick", 2, "ecmp-limit", 8, "merge-external", true, "graceful-restart", "yes", "graceful-restart-time", 60, "in-filter", "help",
			"instance-id", 1, "passive-default", true, "debug", []any{"states"})}, // 23
		{routing.OSPFAreaPath, m("name", "bb", "instance", rid(23), "area-id", "0", "ranges", []any{"192.0.2.0/24", "10.0.0.0/8 hidden"},
			"stubnets", []any{"192.0.2.128/25 hidden summary cost 10", "198.51.100.0/24"})}, // 24
		{routing.OSPFAreaPath, m("name", "n1", "instance", rid(23), "area-id", "0.0.0.1", "type", "nssa", "default-cost", 10,
			"default-cost2", 20, "default-nssa", true, "nssa-translator", "yes", "nssa-translator-stability", 30,
			"external-ranges", []any{"172.16.0.0/12 tag 5", "10.1.0.0/16 hidden"})}, // 25
		{routing.OSPFAreaPath, m("name", "s1", "instance", rid(23), "area-id", "2", "type", "stub", "default-cost", 5)}, // 26
		{routing.OSPFInterfacePath, m("area", rid(24), "interfaces", []any{"eth1", "gre*", "-gre9"}, "networks", []any{"192.0.2.0/26"}, "type", "broadcast",
			"cost", 20, "priority", 5, "hello-interval", 5, "dead-interval", 20, "retransmit-interval", 3, "transmit-delay", 2, "wait-interval", 20,
			"passive", "no", "auth", "hmac-sha256", "auth-key", sec, "auth-id", 3, "use-bfd", true, "ecmp-weight", 2, "check-link", false,
			"ttl-security", "tx-only", "rx-buffer", "large", "tx-length", 1400, "strict-nonbroadcast", true,
			"real-broadcast", true, "ptp-netmask", "yes", "ptp-address", "no", "tx-class", 46, "instance-id", 2)}, // 27
		{routing.OSPFAuthKeyPath, m("interface", rid(27), "key-id", 4, "key", sec, "algorithm", "hmac-sha512", "generate-from", "2027-01-01 00:00:00",
			"accept-to", "2028-01-01 00:00:00")},
		{routing.OSPFInterfacePath, m("area", rid(25), "interfaces", []any{"eth2"}, "type", "nbma", "neighbors", []any{"192.0.2.66 eligible", "192.0.2.67"},
			"poll-interval", 30, "auth", "keyed-md5", "auth-key", sec, "rx-buffer", 2048)},
		{routing.OSPFInterfacePath, m("area", rid(24), "vlink-neighbor-id", "192.0.2.200", "vlink-transit-area", rid(25), "auth", "hmac-sha1", "auth-key", sec)},
		{routing.OSPFInstancePath, m("name", "v3", "version", "3", "router-id", "192.0.2.1", "rfc5838", false)}, // 31
		{routing.OSPFAreaPath, m("name", "bb6", "instance", rid(31), "area-id", "0")},
		{routing.OSPFInterfacePath, m("area", rid(32), "interfaces", []any{"eth1"}, "type", "ptmp", "neighbors", []any{"fe80::2"}, "auth", "hmac-sha384", "auth-key", sec)},
	}
	out := generate(t, Input{E: effective(t, rows...), GracefulShutdown: true})
	golden(t, "everything.conf", out.Text())
	for _, want := range []string{"thread group fw_express {", "default yes;", "accept ipv4 ipv6 direct multihop;", "nssa;", "virtual link 192.0.2.200",
		"disable after cease { administrative shutdown, prefix limit hit };", "krt_feature_ecn = true;", "krt_scope = 0;", "protocol rpki", "roa_static6"} {
		if !strings.Contains(out.Text(), want) {
			t.Errorf("no %q", want)
		}
	}
}

// What round 1's bird -p refused, and what 3.4.0's grammar files say, checked on every golden, so a
// regression shows here before the lab: a default thread group and express (sysdep/unix/config.Y,
// proto/bfd/config.Y), no filter symbol named after a keyword (nest/config.Y has OUT), no %iface on
// an address (conf/confbase.Y's ipa_scope takes a symbol), bare nssa (proto/ospf/config.Y), and
// space-separated BFD accept items (proto/bfd/config.Y).
func TestGoldensMatchBIRDGrammar(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("testdata", "*.conf"))
	if len(files) < 4 {
		t.Fatalf("%d goldens", len(files))
	}
	bad := []*regexp.Regexp{
		regexp.MustCompile(`\bbool out\b|\bint localas\b`), regexp.MustCompile(`neighbor \S+%\S+`),
		regexp.MustCompile(`
	+nssa yes`), regexp.MustCompile(`accept [a-z]+, `), regexp.MustCompile(`\{\{secret:[^}]*\}\}[^";]`),
		// Rounds 2 and 3.
		regexp.MustCompile(`missing lladdr`), regexp.MustCompile(`\(\w+, \*\)`), regexp.MustCompile(`\n\t(?:[^a\t]|a[^u])[^\n]*\n\tpassword "`),
		regexp.MustCompile(`protocol bfd bfd_main \{\n\tvrf default;\n\t[^e]`), regexp.MustCompile(`neighbor \S+ as (in|ex)ternal`),
		regexp.MustCompile(`\btx class\b.*\n.*\bprotocol bgp`), regexp.MustCompile(`krt_scope = SCOPE_`), regexp.MustCompile(`thread group express`), regexp.MustCompile(`table roa[46];`),
	}
	for _, f := range files {
		data, _ := os.ReadFile(f)
		s := string(data)
		if !strings.Contains(s, "thread group worker {\n\tthreads ") || !strings.Contains(s, "\tdefault yes;\n") || !strings.Contains(s, "thread group fw_express {") {
			t.Errorf("%s: no default worker group and express group", f)
		}
		for _, re := range bad {
			if m := re.FindString(s); m != "" {
				t.Errorf("%s: %q", f, m)
			}
		}
	}
}

// bgpPostconfigProblems reads each protocol bgp block of a generated file for what BIRD 3.4.0's
// bgp_postconfig (proto/bgp/bgp.c) refuses or warns about across options, which bird -p reports
// and the grammar test can't see: enforce first as on iBGP (internal is local AS equal to remote
// AS, or the internal keyword), long-lived graceful restart with graceful restart off, and a
// require line whose capability is off. Round 4 found the first two in the lab.
func bgpPostconfigProblems(text string) []string {
	var out []string
	for _, blk := range regexp.MustCompile(`(?ms)^protocol bgp (\S+) \{\n(.*?)^\}`).FindAllStringSubmatch(text, -1) {
		name, body := blk[1], blk[2]
		line := func(re string) string {
			if m := regexp.MustCompile(`(?m)^\t` + re + `;$`).FindStringSubmatch(body); m != nil {
				return m[1]
			}
			return ""
		}
		local := line(`local(?: \S+)*? as (\d+)`)
		remote := line(`neighbor \S+(?: port \d+)? as (\d+)`)
		internal := line(`neighbor \S+(?: port \d+)? (internal)`) != "" || remote != "" && remote == local
		if internal && line(`enforce first as (yes)`) != "" {
			out = append(out, name+": enforce first as yes on iBGP")
		}
		gr, llgr := line(`graceful restart (yes|no|aware)`), line(`long lived graceful restart (yes|no|aware)`)
		if gr == "no" && llgr != "" && llgr != "no" {
			out = append(out, name+": long lived graceful restart with graceful restart no")
		}
		if line(`require graceful restart (yes)`) != "" && gr == "no" {
			out = append(out, name+": require graceful restart with graceful restart no")
		}
		if line(`require long lived graceful restart (yes)`) != "" && (llgr == "no" || llgr == "" && gr == "no") {
			out = append(out, name+": require long lived graceful restart with it not enabled")
		}
		if line(`require extended messages (yes)`) != "" && line(`enable extended messages (yes)`) == "" {
			out = append(out, name+": require extended messages with them not enabled")
		}
	}
	return out
}

// TestBGPPostconfig holds bgpPostconfigProblems on every golden file and every probe.
func TestBGPPostconfig(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("testdata", "*.conf"))
	probes, _ := filepath.Glob(filepath.Join(probeDir, "probe-*.conf"))
	if len(files) < 4 || len(probes) < 100 {
		t.Fatalf("%d goldens and %d probes", len(files), len(probes))
	}
	blocks := 0
	for _, f := range append(files, probes...) {
		data, _ := os.ReadFile(f)
		blocks += strings.Count(string(data), "\nprotocol bgp ")
		for _, p := range bgpPostconfigProblems(string(data)) {
			t.Errorf("%s: %s", filepath.Base(f), p)
		}
	}
	if blocks < 100 {
		t.Errorf("only %d protocol bgp blocks read", blocks)
	}
	// The check can fail: each problem written by hand is found.
	for _, bad := range []string{
		"protocol bgp b {\n\tlocal as 64512;\n\tneighbor 192.0.2.2 internal;\n\tenforce first as yes;\n}\n",
		"protocol bgp b {\n\tlocal as 64512;\n\tneighbor 192.0.2.2 as 64512;\n\tenforce first as yes;\n}\n",
		"protocol bgp b {\n\tgraceful restart aware;\n\tlong lived graceful restart no;\n\trequire long lived graceful restart yes;\n}\n",
		"protocol bgp b {\n\tgraceful restart no;\n\tlong lived graceful restart aware;\n}\n",
	} {
		if len(bgpPostconfigProblems(bad)) == 0 {
			t.Errorf("not caught:\n%s", bad)
		}
	}
	if p := bgpPostconfigProblems("protocol bgp b {\n\tlocal as 64512;\n\tneighbor 192.0.2.2 as 64500;\n\tenforce first as yes;\n}\n"); len(p) > 0 {
		t.Errorf("eBGP with enforce first as: %v", p)
	}
}

// TestEnforceFirstASOnlyOnEBGP: BIRD refuses it on iBGP, so it's written on eBGP alone.
func TestEnforceFirstASOnlyOnEBGP(t *testing.T) {
	for _, c := range []struct {
		remote any
		want   bool
	}{{64500, true}, {"external", true}, {64512, false}, {"internal", false}} {
		out := generate(t, Input{E: effective(t,
			row{routing.BGPInstancePath, m("name", "edge", "as", 64512, "router-id", "192.0.2.1")},
			row{routing.FilterPath, m("chain", "in", "action", "accept")},
			row{routing.BGPPeerPath, m("name", "p", "instance", rid(0), "remote-address", "192.0.2.2", "remote-as", c.remote, "in-filter", "in")})})
		if got := strings.Contains(out.Text(), "enforce first as yes;"); got != c.want {
			t.Errorf("remote-as %v: enforce first as written %v, want %v", c.remote, got, c.want)
		}
	}
}

func TestOSPF(t *testing.T) {
	rows := []row{
		{routing.OSPFInstancePath, m("name", "site", "redistribute", []any{"static"})},
		{routing.OSPFAreaPath, m("name", "bb", "instance", rid(0), "area-id", "0")},
		{routing.OSPFAreaPath, m("name", "a1", "instance", rid(0), "area-id", "1", "type", "stub", "no-summaries", true)},
		{routing.OSPFInterfacePath, m("area", rid(1), "interfaces", []any{"eth1", "gre*"}, "type", "ptp", "auth", "hmac-sha256", "auth-key", sec, "use-bfd", true)},
		{routing.OSPFInterfacePath, m("area", rid(2), "interfaces", []any{"eth2"}, "passive", "yes")},
		{routing.OSPFInstancePath, m("name", "site6", "version", "3")},
		{routing.OSPFAreaPath, m("name", "bb6", "instance", rid(5), "area-id", "0")},
		{routing.OSPFInterfacePath, m("area", rid(6), "interfaces", []any{"eth1"}, "link-lsa-suppression", true)},
	}
	out := generate(t, Input{E: effective(t, rows...)})
	golden(t, "ospf.conf", out.Text())
	text := out.Text()
	for _, want := range []string{
		"protocol ospf v2 ospf_01j00000000000000000000000 {", "protocol ospf v3 ospf_01j00000000000000000000005 {",
		"area 0.0.0.0 {", "area 0.0.0.1 {", "stub yes;", "summary no;",
		"interface \"eth1\", \"gre*\" {", "type pointopoint;", "authentication cryptographic;", "algorithm hmac sha256;",
		"krt_metric = 110005;", "preference = 804;", "(source = RTS_INHERIT && krt_source = 4)",
		"stub yes;", "ipv6 {", "protocol bfd bfd_main {",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
}

func TestReceiveLimits(t *testing.T) {
	e := effective(t, append(reference(),
		row{routing.FilterPath, m("chain", "full", "action", "accept")},
		row{routing.BGPPeerPath, m("name", "full", "instance", rid(2), "remote-address", "203.0.113.9", "remote-as", 64502, "in-filter", "full", "address-families", []any{"ipv4", "ipv6"})},
		row{routing.BGPPeerPath, m("name", "set", "instance", rid(2), "remote-address", "203.0.113.13", "remote-as", 64503, "in-filter", "full", "receive-limit", 5000)},
		row{routing.BGPPeerPath, m("name", "ibgp", "instance", rid(2), "remote-address", "192.0.2.50", "remote-as", 64512)},
	)...)
	for _, c := range []struct {
		peer int
		fam  int
		want int64
	}{{8, 4, 1000}, {8, 6, 1000}, {11, 4, 1200000}, {11, 6, 300000}, {12, 4, 5000}, {13, 4, 0}} {
		p, _ := e.Config.Row(routing.BGPPeerPath, rid(c.peer))
		if got, src := ReceiveLimit(e, p, c.fam); got != c.want {
			t.Errorf("peer %d IPv%d: %d (%s), want %d", c.peer, c.fam, got, src, c.want)
		}
	}
}

func TestOwnCommunities(t *testing.T) {
	if got := ownCommunities(64512, nil); got != "(64512, 0..65535)" {
		t.Error(got)
	}
	if got := ownCommunities(64512, []string{"64512:100", "64500:1", "64512:0"}); got != "(64512, 1..99), (64512, 101..65535)" {
		t.Error(got)
	}
}

// An IPv6 next-hop-address is set in the export filter, so BIRD sends it with no link-local beside
// it: FRR forwards to a link-local when it has one, which on an HA pair was the standby's own (the
// lab's dual-session test). IPv4 has no link-local, so its filter sets nothing, and a kept next hop
// isn't overwritten: the controls.
func TestIPv6NextHopAlone(t *testing.T) {
	gen := func(keep string, network ...any) string {
		f := m("name", "p", "instance", rid(0), "remote-address", "2001:db8:2::10", "remote-as", 64500, "in-filter", "in",
			"address-families", []any{"ipv4", "ipv6"}, "network", network, "next-hop-address", []any{"198.51.100.1", "2001:db8:2::1"})
		if keep != "" {
			f["next-hop-keep"] = keep
		}
		return generate(t, Input{E: effective(t,
			row{routing.BGPInstancePath, m("name", "edge", "as", 64512, "router-id", "192.0.2.1")},
			row{routing.FilterPath, m("chain", "in", "action", "accept")},
			row{routing.BGPPeerPath, f})}).Text()
	}
	text := gen("", "192.0.2.0/24", "2001:db8:1::/64")
	out6 := text[strings.Index(text, "_out6 {"):]
	out6 = out6[:strings.Index(out6, "\n}\n")]
	if !strings.Contains(out6, "\tbgp_next_hop = 2001:db8:2::1;\n") {
		t.Errorf("IPv6 export filter:\n%s", out6)
	}
	out4 := text[strings.Index(text, "_out4 {"):]
	out4 = out4[:strings.Index(out4, "\n}\n")]
	if strings.Contains(out4, "bgp_next_hop =") {
		t.Errorf("IPv4 export filter sets a next hop:\n%s", out4)
	}
	if strings.Contains(gen("yes", "2001:db8:1::/64"), "bgp_next_hop = 2001:db8:2::1;") {
		t.Error("a kept next hop is overwritten")
	}
}

// haPreferredRows is a pair's box with IPv6 VIPs on lan0 and OSPFv3 there.
func haPreferredRows() []row {
	return []row{
		{routing.OSPFInstancePath, m("name", "v3", "version", "3")},                 // 0
		{routing.OSPFAreaPath, m("name", "b6", "instance", rid(0), "area-id", "0")}, // 1
		{routing.OSPFInterfacePath, m("area", rid(1), "interfaces", []any{"lan0"})}, // 2
		{"/system/ha", m("disabled", false, "config-role", "primary")},                // 3
		{"/system/ha/sync", m("interface", "sync0", "local-address", "198.51.100.1", "peer-address", "198.51.100.2")},
		{"/ip/address", m("interface", "sync0", "address", "198.51.100.1/30")},
		{"/ip/address", m("interface", "lan0", "address", "192.0.2.2/24")},
		{"/ipv6/address", m("interface", "lan0", "address", "2001:db8:1::2/64")},
		{"/system/ha/vrrp", m("name", "lan6", "interface", "lan0", "virtual-router-id", 1, "virtual-address", []any{"fe80::1/64", "2001:db8:1::1/64"})},
		{"/system/ha/vrrp", m("name", "lan4", "interface", "lan0", "virtual-router-id", 1, "virtual-address", []any{"192.0.2.1/24"})},
	}
}

// On an interface with IPv6 VIPs, BIRD's preferred addresses are the box's own: the global from its
// /ip/address row and the link-local from the kernel, never a VIP, though the kernel lists the VIP's
// link-local first. A BIRD that started on the active learned the VIPs first and spoke OSPFv3 from
// fe80::1 (the lab). The controls: HA off writes none, and an interface whose only link-local is
// the VIP gets the global alone.
func TestHAPreferredAddresses(t *testing.T) {
	rows := haPreferredRows()
	out := generate(t, Input{E: effective(t, rows...), LinkLocals: map[string][]string{"lan0": {"fe80::1", "fe80::200:ff:fe00:2"}}}).Text()
	want := "protocol device device_main {\n\tscan time 10;\n\tinterface \"lan0\" {\n\t\tpreferred 2001:db8:1::2;\n\t\tpreferred fe80::200:ff:fe00:2;\n\t};\n}\n"
	if !strings.Contains(out, want) {
		t.Errorf("no preferred addresses:\n%s", out)
	}
	off := append([]row{}, rows...)
	off[3] = row{"/system/ha", m("disabled", true, "config-role", "primary")}
	if out := generate(t, Input{E: effective(t, off...), LinkLocals: map[string][]string{"lan0": {"fe80::200:ff:fe00:2"}}}).Text(); strings.Contains(out, "preferred") {
		t.Errorf("HA off:\n%s", out)
	}
	out = generate(t, Input{E: effective(t, rows...), LinkLocals: map[string][]string{"lan0": {"fe80::1"}}}).Text()
	if !strings.Contains(out, "\t\tpreferred 2001:db8:1::2;\n\t};") || strings.Contains(out, "preferred fe80::1;") {
		t.Errorf("only the VIP's link-local:\n%s", out)
	}
}

// TestOSPFChainFilters: an instance naming a chain in in-filter and out-filter. The chain's function
// must come before the filters that call it, never inside one (BIRD: "unexpected FUNCTION"). Both
// families, as the chain compiles once for each.
func TestOSPFChainFilters(t *testing.T) {
	rows := []row{
		{routing.OSPFInstancePath, m("name", "site", "redistribute", []any{"static"}, "in-filter", "oin", "out-filter", "oout")},
		{routing.OSPFAreaPath, m("name", "bb", "instance", rid(0), "area-id", "0")},
		{routing.OSPFInstancePath, m("name", "site6", "version", "3", "in-filter", "oin", "out-filter", "oout")},
		{routing.OSPFAreaPath, m("name", "bb6", "instance", rid(2), "area-id", "0")},
		{routing.FilterPath, m("chain", "oin", "match-as-path", "_64501$", "action", "reject")},
		{routing.FilterPath, m("chain", "oout", "set-tag", 9, "action", "accept")},
	}
	got := generate(t, Input{E: effective(t, rows...)}).Text()
	golden(t, "ospf-filters.conf", got)
	// No function definition between "filter X {" and its closing brace.
	inFilter := false
	for _, l := range strings.Split(got, "\n") {
		switch {
		case strings.HasPrefix(l, "filter "):
			inFilter = true
		case l == "}":
			inFilter = false
		case inFilter && strings.HasPrefix(l, "function "):
			t.Fatalf("a function inside a filter: %q", l)
		}
	}
	for _, want := range []string{"fc_oin_4(0, 0, false)", "fc_oin_6(0, 0, false)", "fc_oout_4(0, 0, true)", "fc_oout_6(0, 0, true)"} {
		if !strings.Contains(got, want) {
			t.Errorf("no call %q", want)
		}
	}
}

// TestPrefixListAliasLengths: a URL alias's entries are only known after a fetch, so alias-lengths
// is held to each there, as it is to a network alias's at commit (E-PREFIX-LIST-ALIAS). An entry the
// lengths don't fit is left out with an error, not written for BIRD to refuse; the entries they fit
// are control, in both families.
func TestPrefixListAliasLengths(t *testing.T) {
	rows := func(l4, l6 string) []row {
		return []row{
			{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
			{"/firewall/alias-list", m("name", "bogons", "type", "url-import", "url", "https://192.0.2.9/list.txt")},
			{routing.PrefixListPath, m("name", "feed", "alias", "bogons", "alias-lengths", l4, "alias-lengths-ipv6", l6)},
			{routing.FilterPath, m("chain", "c", "match-prefix-list", []any{"feed"}, "action", "reject")},
			{routing.BGPPeerPath, m("name", "p", "instance", rid(0), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "c")},
		}
	}
	alias := func(string) []string { return []string{"192.0.2.0/24", "2001:db8::/48"} }
	out := Generate(Input{E: effective(t, rows("{24,28}", "{24,28}")...), AliasPrefixes: alias, ROSocket: "/run/flintwall/bird-ro.ctl"})
	if len(out.Errors) != 0 || len(out.Skipped) != 1 || !strings.Contains(out.Skipped[0], "2001:db8::/48") {
		// {24,28} is under the IPv6 entry's own length 48: only the IPv4 entry fits, and the other is left out with a word.
		t.Errorf("for {24,28}: errors %v, skipped %v", out.Errors, out.Skipped)
	}
	if !strings.Contains(out.Text(), "192.0.2.0/24{24,28}") || strings.Contains(out.Text(), "2001:db8::/48{24,28}") {
		t.Errorf("the entries written for {24,28}:\n%s", out.Text())
	}
	out = Generate(Input{E: effective(t, rows("{16,20}", "{48,64}")...), AliasPrefixes: alias, ROSocket: "/run/flintwall/bird-ro.ctl"})
	if len(out.Errors) != 0 || len(out.Skipped) != 1 || !strings.Contains(out.Skipped[0], "192.0.2.0/24") {
		// {16,20} is under the IPv4 entry's length, 24: only the IPv6 entry fits.
		t.Errorf("for {48,64}: errors %v, skipped %v", out.Errors, out.Skipped)
	}
	if !strings.Contains(out.Text(), "2001:db8::/48{48,64}") || strings.Contains(out.Text(), "192.0.2.0/24{") {
		t.Errorf("the entries written for {16,20} and {48,64}:\n%s", out.Text())
	}
}

// Each family has its own alias lengths (A-3058): a range for IPv4 is not applied to an IPv6 entry and the
// other way round. Both set to what fits their own family leaves nothing out; one family set and the other
// unset writes the other's entries at their own length, and an entry that fits neither is still named.
func TestPrefixListAliasLengthsPerFamily(t *testing.T) {
	gen := func(v4, v6 string) Output {
		f := m("name", "feed", "alias", "bogons")
		if v4 != "" {
			f["alias-lengths"] = v4
		}
		if v6 != "" {
			f["alias-lengths-ipv6"] = v6
		}
		rows := []row{
			{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
			{"/firewall/alias-list", m("name", "bogons", "type", "url-import", "url", "https://192.0.2.9/list.txt")},
			{routing.PrefixListPath, f},
			{routing.FilterPath, m("chain", "c", "match-prefix-list", []any{"feed"}, "action", "reject")},
			{routing.BGPPeerPath, m("name", "p", "instance", rid(0), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "c")},
		}
		return Generate(Input{E: effective(t, rows...), AliasPrefixes: func(string) []string { return []string{"192.0.2.0/24", "2001:db8::/48"} }, ROSocket: "/run/flintwall/bird-ro.ctl"})
	}
	out := gen("{24,28}", "{48,64}")
	if len(out.Errors) != 0 || len(out.Skipped) != 0 || !strings.Contains(out.Text(), "192.0.2.0/24{24,28}") || !strings.Contains(out.Text(), "2001:db8::/48{48,64}") {
		t.Errorf("each family at its own range: errors %v, skipped %v\n%s", out.Errors, out.Skipped, out.Text())
	}
	out = gen("{24,28}", "")
	if len(out.Skipped) != 0 || !strings.Contains(out.Text(), "192.0.2.0/24{24,28}") || !strings.Contains(out.Text(), "2001:db8::/48") || strings.Contains(out.Text(), "2001:db8::/48{") {
		t.Errorf("IPv6 unset: skipped %v\n%s", out.Skipped, out.Text())
	}
	out = gen("", "{48,64}")
	if len(out.Skipped) != 0 || !strings.Contains(out.Text(), "2001:db8::/48{48,64}") || !strings.Contains(out.Text(), "192.0.2.0/24") || strings.Contains(out.Text(), "192.0.2.0/24{") {
		t.Errorf("IPv4 unset: skipped %v\n%s", out.Skipped, out.Text())
	}
	// A range that fits one family's entry and not the other's is named for the entry it doesn't fit.
	out = gen("{24,28}", "{24,28}")
	if len(out.Skipped) != 1 || !strings.Contains(out.Skipped[0], "2001:db8::/48") || strings.Contains(out.Text(), "2001:db8::/48{") {
		t.Errorf("IPv6 range under the entry's length: skipped %v\n%s", out.Skipped, out.Text())
	}
}

// A-3057: the guard removes the box's own communities, standard and large, on a peer whose role is not
// customer or rs-client when scrub-own-communities is auto, always for yes and never for no. Each case
// reads the generated guard; the kept communities stay out of the delete, and a four-octet AS has only
// the large form.
func TestScrubOwnCommunities(t *testing.T) {
	gen := func(as int, role, scrub string, extra ...any) string {
		f := m("name", "p", "instance", rid(0), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "in")
		if role != "" {
			f["role"] = role
		}
		if scrub != "" {
			f["scrub-own-communities"] = scrub
		}
		for i := 0; i+1 < len(extra); i += 2 {
			f[extra[i].(string)] = extra[i+1]
		}
		return generate(t, Input{E: effective(t,
			row{routing.BGPInstancePath, m("name", "edge", "as", as, "router-id", "192.0.2.1")},
			row{routing.FilterPath, m("chain", "in", "action", "accept")},
			row{routing.BGPPeerPath, f})}).Text()
	}
	has := func(text, s string) bool { return strings.Contains(text, s) }
	for _, c := range []struct {
		role, scrub string
		want        bool
	}{{"", "", true}, {"peer", "", true}, {"provider", "", true}, {"customer", "", false}, {"rs-client", "", false},
		{"customer", "auto", false}, {"customer", "yes", true}, {"rs-client", "yes", true}, {"peer", "no", false}, {"", "no", false}} {
		text := gen(64512, c.role, c.scrub)
		if got := has(text, "bgp_community.delete([ (64512, 0..65535) ]);") && has(text, "bgp_large_community.delete([ (64512, *, *) ]);"); got != c.want {
			t.Errorf("role %q scrub %q: both deletes %v, want %v", c.role, c.scrub, got, c.want)
		}
		if one := has(text, "bgp_community.delete") != has(text, "bgp_large_community.delete"); one {
			t.Errorf("role %q scrub %q: only one of the two deletes is there", c.role, c.scrub)
		}
	}
	// A four-octet AS: no standard community can hold it, so only the large form is written.
	text := gen(4200000001, "", "")
	if has(text, "bgp_community.delete") || !has(text, "bgp_large_community.delete([ (4200000001, *, *) ]);") {
		t.Errorf("a four-octet AS:\n%s", text)
	}
	if text = gen(4200000001, "customer", ""); has(text, "bgp_large_community.delete") {
		t.Errorf("a four-octet AS on a customer, scrub auto:\n%s", text)
	}
	// A kept large community is left out of the delete.
	text = gen(4200000001, "", "", "keep-own-large-communities", []any{"4200000001:7:9"})
	if !has(text, "(4200000001, 0..6, *), (4200000001, 8..4294967295, *), (4200000001, 7, 0..8), (4200000001, 7, 10..4294967295)") {
		t.Errorf("a kept large community:\n%s", text)
	}
}

func TestOwnLargeCommunities(t *testing.T) {
	if got := ownLargeCommunities(64512, nil); got != "(64512, *, *)" {
		t.Error(got)
	}
	if got := ownLargeCommunities(64512, []string{"64512:0:0", "64500:1:1", "64512:*:1", "64512:5:6", "64512:5:2"}); got != "(64512, 1..4, *), (64512, 6..4294967295, *), (64512, 0, 1..4294967295), (64512, 5, 0..1), (64512, 5, 3..5), (64512, 5, 7..4294967295)" {
		t.Error(got)
	}
}

// A disabled list is an empty list (LIST-DISABLED-1): a row naming it matches nothing, so the
// condition is false, not dropped (which would match every route) and not a stand-in range (which
// BIRD 3.2.4 refuses). A row naming an enabled list beside it is the positive control.
func TestDisabledListsMatchNothing(t *testing.T) {
	rows := []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.PrefixListPath, m("name", "off", "prefixes", []any{"198.51.100.0/24", "2001:db8:2000::/36"}, "disabled", true)},
		{routing.PrefixListPath, m("name", "on", "prefixes", []any{"198.51.100.0/24", "2001:db8:2000::/36"})},
		{routing.PrefixListPath, m("name", "v4only", "prefixes", []any{"203.0.113.0/24"})},
		{routing.ASPathListPath, m("name", "pathoff", "patterns", []any{"^64500$"}, "disabled", true)},
		{routing.CommunityListPath, m("name", "commoff", "communities", []any{"64500:1"}, "large-communities", []any{"64500:1:2"}, "ext-communities", []any{"rt:64500:5"}, "disabled", true)},
		{routing.CommunityListPath, m("name", "common", "communities", []any{"64500:1"})},
		{routing.FilterPath, m("chain", "c", "match-prefix-list", []any{"off"}, "set-local-pref", 1, "action", "accept")},
		{routing.FilterPath, m("chain", "c", "match-prefix-list", []any{"on"}, "set-local-pref", 2, "action", "accept")},
		{routing.FilterPath, m("chain", "c", "match-prefix-list", []any{"off", "on"}, "set-local-pref", 3, "action", "accept")},
		{routing.FilterPath, m("chain", "c", "match-prefix-list", []any{"v4only"}, "set-local-pref", 4, "action", "accept")},
		{routing.FilterPath, m("chain", "c", "match-as-path-list", []any{"pathoff"}, "set-local-pref", 5, "action", "accept")},
		{routing.FilterPath, m("chain", "c", "match-community-list", []any{"commoff"}, "set-local-pref", 6, "action", "accept")},
		{routing.FilterPath, m("chain", "c", "match-community-list", []any{"commoff", "common"}, "set-local-pref", 7, "action", "accept")},
		{routing.FilterPath, m("chain", "c", "remove-community-list", []any{"commoff"}, "action", "continue")},
		{routing.BGPPeerPath, m("name", "p", "instance", rid(0), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "c",
			"address-families", []any{"ipv4", "ipv6"})},
	}
	out := generate(t, Input{E: effective(t, rows...)})
	got := out.Text()
	golden(t, "disabled-lists.conf", got)
	if len(out.Errors) > 0 {
		t.Fatalf("errors: %v", out.Errors)
	}
	for _, bad := range []string{"33,33", "129,129", "(0,0)", "pl_01j00000000000000000000001_", "cl_01j00000000000000000000005"} {
		if strings.Contains(got, bad) {
			t.Errorf("a disabled list leaves %q in the config", bad)
		}
	}
	for _, want := range []string{
		"if false then {", // a row naming only a disabled list
		"if net ~ pl_01j00000000000000000000002_4 then {", // the enabled control keeps its condition
		"if (false) then {", // a disabled community list
		"if (bgp_community ~ cl_01j00000000000000000000006) then {",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q:\n%s", want, got)
		}
	}
	// v4only has nothing in IPv6: the IPv6 chain's row for it matches nothing, the IPv4 one does.
	if !strings.Contains(got, "net ~ pl_01j00000000000000000000003_4") || strings.Contains(got, "pl_01j00000000000000000000003_6") {
		t.Errorf("an IPv4-only list isn't empty on IPv6:\n%s", got)
	}
	// No row of this chain may lose its condition: every "if" has one.
	if regexp.MustCompile(`(?m)^\t(?:if (?:\(\)|) ?then \{|\{)`).MatchString(got) {
		t.Errorf("a row lost its condition:\n%s", got)
	}
}

// BIRD 3.4.0 takes an explicit "passive no" for passive, so a session at the default never sent (BFD-PASSIVE-1): the
// word is written for yes only, in a block and in a peer's request.
func TestBFDPassiveIsWrittenForYesOnly(t *testing.T) {
	bfdOf := func(passive any) string {
		rows := append(reference(), row{routing.BFDPath, m("name", "wan", "scope", "interface", "interfaces", []any{"wan0"})})
		if passive != nil {
			rows[len(rows)-1].fields["passive"] = passive
		}
		return generate(t, Input{E: effective(t, rows...)}).Sessions["bfd_main"]
	}
	if got := bfdOf(nil); strings.Contains(got, "passive") {
		t.Errorf("a block at the default writes passive:\n%s", got)
	}
	if got := bfdOf(false); strings.Contains(got, "passive") {
		t.Errorf("a block with passive off writes passive:\n%s", got)
	}
	if got := bfdOf(true); !strings.Contains(got, "passive yes;") {
		t.Errorf("a passive block does not say so:\n%s", got)
	}
	peerOf := func(passive bool) string {
		rows := reference()
		rows[8].fields["bfd-passive"] = passive
		return generate(t, Input{E: effective(t, rows...)}).Sessions[Name("bgp", rid(8))]
	}
	if got := peerOf(false); strings.Contains(got, "passive") {
		t.Errorf("bfd-passive off writes passive:\n%s", got)
	}
	if got := peerOf(true); !strings.Contains(got, "passive yes;") {
		t.Errorf("bfd-passive on does not say so:\n%s", got)
	}
}

// A local-address given as an interface is written as the interface's address, and what
// can't be resolved is a generation error, never a setting left out. Both families. The controls are
// the literal addresses, which were always written.
func TestLocalAddressAsInterface(t *testing.T) {
	addrs := []row{
		{"/ip/address", m("interface", "eth0", "address", "192.0.2.10/24")},
		{"/ipv6/address", m("interface", "eth0", "address", "2001:db8::10/64")},
		{"/ip/address", m("interface", "eth2", "address", "192.0.2.20/24")},
		{"/ip/address", m("interface", "eth2", "address", "192.0.2.21/24")},
	}
	for _, fam := range []struct{ remote, want string }{{"192.0.2.2", "local 192.0.2.10 as 64512;"}, {"2001:db8::2", "local 2001:db8::10 as 64512;"}} {
		try := func(la string) Output {
			rows := append([]row{
				{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
				{routing.FilterPath, m("chain", "in", "action", "accept")},
				{routing.BGPPeerPath, m("name", "isp", "instance", rid(0), "remote-address", fam.remote, "remote-as", 64500, "in-filter", "in", "local-address", la)},
			}, addrs...)
			return Generate(Input{E: effectiveV(t, false, rows...)})
		}
		for _, la := range []string{"eth0", fam.want[len("local "):strings.Index(fam.want, " as")]} {
			out := try(la)
			if len(out.Errors) != 0 || !strings.Contains(out.Text(), fam.want) {
				t.Errorf("%s with local-address %s: %v\n%s", fam.remote, la, out.Errors, out.Text())
			}
		}
		for _, la := range []string{"eth0@pool1", "eth1", "eth2"} {
			if out := try(la); len(out.Errors) == 0 {
				t.Errorf("%s with local-address %s generated with no error", fam.remote, la)
			}
		}
	}
}

// BGP-AUTOSRC-1: a peer whose local-address is auto is written with the source address the kernel gives for its
// neighbour, so the session leaves from the address the status shows. IPv4 and IPv6. Controls: an address of the
// peer's own is its `local` and no source line, no answer from the kernel writes none, a link-local neighbour has none.
func TestAutoLocalAddressWritesTheKernelsSource(t *testing.T) {
	for _, c := range []struct{ name, remote, src string }{
		{"IPv4", "192.0.2.2", "192.0.2.11"},
		{"IPv6", "2001:db8::2", "2001:db8::11"},
	} {
		fam := "0.0.0.0/0"
		if strings.Contains(c.remote, ":") {
			fam = "::/0"
		}
		rows := func(extra ...any) []row {
			return []row{
				{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
				{routing.FilterPath, m("chain", "in", "action", "accept", "match-prefix", []any{fam})},
				{routing.BGPPeerPath, m(append([]any{"name", "isp", "instance", rid(0), "remote-address", c.remote, "remote-as", 64500, "in-filter", "in"}, extra...)...)},
			}
		}
		src := netip.MustParseAddr(c.src)
		asked := []netip.Addr{}
		in := func(e *schema.Effective, a netip.Addr) Input {
			return Input{E: e, AutoSource: func(n netip.Addr) netip.Addr { asked = append(asked, n); return a }}
		}
		out := generate(t, in(effective(t, rows()...), src))
		got := out.Sessions[Name("bgp", rid(2))]
		if !strings.Contains(got, "source address "+c.src+";") {
			t.Errorf("%s: auto has no source address:\n%s", c.name, got)
		}
		if out.AutoSrc[c.remote] != c.src || len(asked) != 1 || asked[0].String() != c.remote {
			t.Errorf("%s: recorded %v, asked %v", c.name, out.AutoSrc, asked)
		}
		if g := generate(t, in(effective(t, rows()...), netip.Addr{})).Sessions[Name("bgp", rid(2))]; strings.Contains(g, "source address") {
			t.Errorf("%s: no answer from the kernel still wrote a source:\n%s", c.name, g)
		}
		if g := generate(t, Input{E: effective(t, rows()...)}).Sessions[Name("bgp", rid(2))]; strings.Contains(g, "source address") {
			t.Errorf("%s: no lookup still wrote a source", c.name)
		}
		if g := generate(t, in(effective(t, rows("local-address", c.src)...), netip.MustParseAddr(c.src))).Sessions[Name("bgp", rid(2))]; strings.Contains(g, "source address") || !strings.Contains(g, "local "+c.src+" as") {
			t.Errorf("%s: an address of the peer's own:\n%s", c.name, g)
		}
	}
	ll := []row{
		{"/interface/pppoe-client", m("name", "ppp0", "interface", "eth1", "user", "u")},
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.FilterPath, m("chain", "in", "action", "accept", "match-prefix", []any{"::/0"})},
		{routing.BGPPeerPath, m("name", "isp", "instance", rid(1), "remote-address", "peer%ppp0", "remote-as", 64500, "in-filter", "in")},
		{"/interface/ethernet", m("name", "eth1", "default-name", "eth1")},
	}
	got := generate(t, Input{E: effective(t, ll...), PeerLinkLocal: map[string]string{"ppp0": "fe80::2"},
		AutoSource: func(netip.Addr) netip.Addr { return netip.MustParseAddr("2001:db8::11") }}).Sessions[Name("bgp", rid(3))]
	if strings.Contains(got, "source address") {
		t.Errorf("a link-local neighbour has a source address:\n%s", got)
	}
	onif := []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.FilterPath, m("chain", "in", "action", "accept", "match-prefix", []any{"::/0"})},
		{routing.BGPPeerPath, m("name", "isp", "instance", rid(0), "remote-address", "fe80::2%eth1", "remote-as", 64500, "in-filter", "in")},
		{"/interface/ethernet", m("name", "eth1", "default-name", "eth1")},
	}
	if g := generate(t, Input{E: effective(t, onif...), AutoSource: func(netip.Addr) netip.Addr { return netip.MustParseAddr("2001:db8::11") }}).Sessions[Name("bgp", rid(2))]; strings.Contains(g, "source address") || !strings.Contains(g, "neighbor fe80::2 as") {
		t.Errorf("a neighbour on an interface:\n%s", g)
	}
}

// funcBody returns the text of the generated function whose name ends in suffix.
func funcBody(t *testing.T, text, suffix string) string {
	t.Helper()
	re := regexp.MustCompile(`(?s)function fc_[a-z0-9_]*` + suffix + `\(.*?\n}\n`)
	m := re.FindString(text)
	if m == "" {
		t.Fatalf("no function ending in %s in\n%s", suffix, text)
	}
	return m
}

// A row that matches only one family's prefixes or gateways and is inverted matches every route of the
// other family: "reject all but these IPv4 prefixes" has to reject IPv6 as well.
func TestInvertedMatchOfOtherFamilyStaysAsFalse(t *testing.T) {
	for name, match := range map[string]row{
		"prefix":  {routing.FilterPath, m("chain", "c", "match-prefix", []any{"198.51.100.0/24"}, "match-invert", true, "action", "reject")},
		"gateway": {routing.FilterPath, m("chain", "c", "match-gateway", []any{"198.51.100.1"}, "match-invert", true, "action", "reject")},
	} {
		rows := []row{
			{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
			match,
			{routing.FilterPath, m("chain", "c", "action", "accept")},
			{routing.BGPPeerPath, m("name", "p", "instance", rid(0), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "c",
				"address-families", []any{"ipv4", "ipv6"})},
		}
		text := generate(t, Input{E: effective(t, rows...)}).Text()
		v6 := funcBody(t, text, "_6")
		// The IPv6 function must reject: the inverted row fires for every IPv6 route.
		if !strings.Contains(v6, "if !(false) then {") || !strings.Contains(v6, "return 2;") {
			t.Errorf("%s: the IPv6 function lost the inverted row:\n%s", name, v6)
		}
		// Positive control: the IPv4 function keeps the real test, and a plain row (not inverted) of the
		// other family still never fires there.
		v4 := funcBody(t, text, "_4")
		if strings.Contains(v4, "!(false)") {
			t.Errorf("%s: IPv4 function got the false test:\n%s", name, v4)
		}
	}
	plain := []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.FilterPath, m("chain", "c", "match-prefix", []any{"198.51.100.0/24"}, "action", "reject")},
		{routing.FilterPath, m("chain", "c", "action", "accept")},
		{routing.BGPPeerPath, m("name", "p", "instance", rid(0), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "c",
			"address-families", []any{"ipv4", "ipv6"})},
	}
	if v6 := funcBody(t, generate(t, Input{E: effective(t, plain...)}).Text(), "_6"); strings.Contains(v6, "return 2;") {
		t.Errorf("a plain IPv4-only row fires on IPv6:\n%s", v6)
	}
}

// RPKI rejection is its own setting: guard=no leaves it on, rov=yes works on iBGP, auto is no on iBGP, and
// rov=no turns it off.
func TestROVIsNotPartOfTheGuard(t *testing.T) {
	peer := func(name, addr string, extra ...any) row {
		kv := append([]any{"name", name, "instance", rid(0), "remote-address", addr, "in-filter", "c", "address-families", []any{"ipv4", "ipv6"}}, extra...)
		return row{routing.BGPPeerPath, m(kv...)}
	}
	rows := []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.FilterPath, m("chain", "c", "action", "accept")},
		{routing.RPKIPath, m("name", "cache", "remote", "192.0.2.50")},
		peer("guarded", "192.0.2.2", "remote-as", 64500),                               // 3
		peer("noguard", "192.0.2.3", "remote-as", 64501, "guard", false, "rov", "yes"), // 4
		peer("ibgp-yes", "192.0.2.4", "remote-as", "internal", "rov", "yes"),           // 5
		peer("ibgp-auto", "192.0.2.5", "remote-as", "internal"),                        // 6
		peer("ebgp-no", "192.0.2.6", "remote-as", 64502, "rov", "no"),                  // 7
		peer("noguard-auto", "192.0.2.7", "remote-as", 64503, "guard", false),          // 8
	}
	e := effectiveV(t, false, rows...)
	out := generate(t, Input{E: e})
	text := out.Text()
	count := func(id int) int {
		n := 0
		for _, f := range regexp.MustCompile(`(?s)filter [^\n]*\{\n.*?\n}\n`).FindAllString(text, -1) {
			if strings.Contains(f, "roa_check") && strings.Contains(strings.SplitN(f, "\n", 2)[0], rid(id)[len(rid(id))-3:]) {
				n++
			}
		}
		return n
	}
	for _, c := range []struct {
		id   int
		want int
	}{{3, 2}, {4, 2}, {5, 2}, {6, 0}, {7, 0}, {8, 2}} {
		if got := count(c.id); got != c.want {
			t.Errorf("peer row %d: %d filters with roa_check, want %d", c.id, got, c.want)
		}
	}
}

// Rov=yes with static ROAs and no cache checks against them; with neither, nothing is written (the control).
func TestROVWithStaticROAsAlone(t *testing.T) {
	base := []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.FilterPath, m("chain", "c", "action", "accept")},
		{routing.BGPPeerPath, m("name", "e", "instance", rid(0), "remote-address", "192.0.2.5", "remote-as", 64500, "rov", "yes", "in-filter", "c", "address-families", []any{"ipv4", "ipv6"})},
	}
	with := append(slices.Clone(base), row{routing.ROAPath, m("prefix", "198.51.100.0/24", "as", 64512)}, row{routing.ROAPath, m("prefix", "2001:db8:1000::/48", "as", 64512)})
	text := generate(t, Input{E: effective(t, with...)}).Text()
	for _, fam := range []string{"4", "6"} {
		if !strings.Contains(text, "roa_check(fw_roa"+fam+", net, bgp_path.last)") {
			t.Errorf("family %s: rov=yes with static ROAs wrote no roa_check", fam)
		}
	}
	if strings.Contains(generate(t, Input{E: effective(t, base...)}).Text(), "roa_check") {
		t.Error("a roa_check with nothing to check against")
	}
}

// On iBGP an empty path is the AS's own route, and BIRD's last AS of it is 0, which is never valid.
// The check there uses the local AS for an empty path; eBGP's line is as it was (the control).
func TestROVOnIBGPChecksEmptyPathAgainstLocalAS(t *testing.T) {
	rows := []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.FilterPath, m("chain", "c", "action", "accept")},
		{routing.RPKIPath, m("name", "cache", "remote", "192.0.2.50")},
		{routing.BGPPeerPath, m("name", "i", "instance", rid(0), "remote-address", "192.0.2.4", "remote-as", "internal", "rov", "yes", "in-filter", "c", "address-families", []any{"ipv4", "ipv6"})},
		{routing.BGPPeerPath, m("name", "e", "instance", rid(0), "remote-address", "192.0.2.5", "remote-as", 64500, "in-filter", "c", "address-families", []any{"ipv4", "ipv6"})},
	}
	text := generate(t, Input{E: effective(t, rows...)}).Text()
	for fam := 4; fam <= 6; fam += 2 {
		i := funcOrFilter(t, text, fmt.Sprintf("bgp_%s_in%d", strings.ToLower(rid(3)), fam))
		for _, want := range []string{"if bgp_path.len = 0 then {", fmt.Sprintf("roa_check(fw_roa%d, net, 64512) = ROA_INVALID", fam), fmt.Sprintf("else if roa_check(fw_roa%d, net, bgp_path.last)", fam)} {
			if !strings.Contains(i, want) {
				t.Errorf("iBGP family %d: missing %q:\n%s", fam, want, i)
			}
		}
		e := funcOrFilter(t, text, fmt.Sprintf("bgp_%s_in%d", strings.ToLower(rid(4)), fam))
		if strings.Contains(e, "bgp_path.len = 0") || !strings.Contains(e, fmt.Sprintf("if roa_check(fw_roa%d, net, bgp_path.last) = ROA_INVALID then reject;", fam)) {
			t.Errorf("eBGP family %d changed:\n%s", fam, e)
		}
	}
}

// guardAllows says a filter's placeholder guard lets through a prefix from the named static: the guard
// line names the static and lists the prefix in its own set.
func guardAllows(filter, static, prefix string) bool {
	for _, ln := range strings.Split(filter, "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "if source = RTS_STATIC") {
			continue
		}
		for _, part := range strings.Split(ln, ") || (") {
			_, set, ok := strings.Cut(part, "net ~ [ ")
			set, _, _ = strings.Cut(set, " ]")
			if ok && strings.Contains(part, `proto = "`+static+`"`) && slices.Contains(strings.Split(set, ", "), prefix) {
				return true
			}
		}
		return false
	}
	return false
}

// In a confederation, a member peer in another sub-AS is interior to the AS. Its
// import has no external guard (whose private-AS mask would read the private sub-AS in a confederation
// segment) and the internal distance, and the AS's own routes, whose path has no ordinary AS, are
// checked against the confederation's AS, not the sub-AS: on the member's and an internal peer's rov
// line, and in a chain's match-rpki (which reads it from fw_ownas). Control: a peer outside the
// confederation keeps the guard, the external distance and the plain rov line.
func TestConfederationMemberIsInterior(t *testing.T) {
	rows := []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 65001, "confederation", 64512)},
		{routing.FilterPath, m("chain", "c", "match-rpki", "invalid", "action", "reject")},
		{routing.FilterPath, m("chain", "c", "action", "accept")},
		{routing.RPKIPath, m("name", "cache", "remote", "192.0.2.50")},
		{routing.BGPPeerPath, m("name", "member", "instance", rid(0), "remote-address", "192.0.2.4", "remote-as", 65002, "confederation-member", true, "rov", "yes", "in-filter", "c", "out-filter", "c", "address-families", []any{"ipv4", "ipv6"})}, // 4
		{routing.BGPPeerPath, m("name", "inside", "instance", rid(0), "remote-address", "192.0.2.5", "remote-as", "internal", "rov", "yes", "in-filter", "c", "address-families", []any{"ipv4", "ipv6"})},                                             // 5
		{routing.BGPPeerPath, m("name", "outside", "instance", rid(0), "remote-address", "192.0.2.6", "remote-as", 64500, "in-filter", "c", "address-families", []any{"ipv4", "ipv6"})},                                                               // 6
	}
	text := generate(t, Input{E: effective(t, rows...)}).Text()
	for fam := 4; fam <= 6; fam += 2 {
		in := func(id int) string {
			return funcOrFilter(t, text, fmt.Sprintf("bgp_%s_in%d", strings.ToLower(rid(id)), fam))
		}
		empty := fmt.Sprintf("\tif roa_check(fw_roa%d, net, 64512) = ROA_INVALID then reject;", fam)
		for _, id := range []int{4, 5} {
			f := in(id)
			if strings.Contains(f, "64512..65534") || strings.Contains(f, "# guard") {
				t.Errorf("family %d: peer %d (interior) has the external guard:\n%s", fam, id, f)
			}
			if !strings.Contains(f, "if bgp_path.len = 0 then {") || !strings.Contains(f, empty) || strings.Contains(f, "net, 65001)") {
				t.Errorf("family %d: peer %d does not check a path with no ordinary AS against the confederation's AS:\n%s", fam, id, f)
			}
			if !strings.Contains(f, "krt_metric = 200006;") {
				t.Errorf("family %d: peer %d does not have the internal distance:\n%s", fam, id, f)
			}
			if !strings.Contains(f, fmt.Sprintf("fc_c_%d(65001, 64512, false)", fam)) {
				t.Errorf("family %d: peer %d's chain is not given the confederation's AS as the origin:\n%s", fam, id, f)
			}
		}
		o := in(6)
		for _, want := range []string{"# guard", "64512..65534", "krt_metric = 20006;", fmt.Sprintf("if roa_check(fw_roa%d, net, bgp_path.last) = ROA_INVALID then reject;", fam)} {
			if !strings.Contains(o, want) {
				t.Errorf("family %d: the peer outside the confederation lost %q:\n%s", fam, want, o)
			}
		}
		// The chain's match-rpki reads an empty path's origin from fw_ownas, on import and on export.
		c := text[strings.Index(text, fmt.Sprintf("function fc_c_%d(", fam)):]
		c = c[:strings.Index(c, "\n}\n")]
		if !strings.Contains(c, fmt.Sprintf("(bgp_path.len = 0 && roa_check(fw_roa%d, net, fw_ownas) = ROA_INVALID)", fam)) {
			t.Errorf("family %d: match-rpki does not take an empty path's origin from fw_ownas:\n%s", fam, c)
		}
		out := funcOrFilter(t, text, fmt.Sprintf("bgp_%s_out%d", strings.ToLower(rid(4)), fam))
		if !strings.Contains(out, fmt.Sprintf("fc_c_%d(65001, 64512, true)", fam)) {
			t.Errorf("family %d: the export chain is not given the confederation's AS:\n%s", fam, out)
		}
	}
}

// A peer's `always` placeholder default is for that peer alone: other peers' export filters reject BIRD's
// statics that are not their own, and `if-installed` never selects one.
func TestPlaceholdersStayWithTheirProtocol(t *testing.T) {
	peer := func(name, addr string, extra ...any) row {
		kv := append([]any{"name", name, "instance", rid(0), "remote-address", addr, "remote-as", 64500, "in-filter", "wide", "address-families", []any{"ipv4", "ipv6"}}, extra...)
		return row{routing.BGPPeerPath, m(kv...)}
	}
	rows := []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.FilterPath, m("chain", "wide", "default-action", "accept", "action", "continue")},
		peer("a", "192.0.2.2", "default-originate", "always"),       // 2
		peer("b", "192.0.2.3", "default-originate", "if-installed"), // 3
		peer("c", "192.0.2.4", "out-filter", "wide"),                // 4
	}
	out := generate(t, Input{E: effective(t, rows...)})
	text := out.Text()
	for fam := 4; fam <= 6; fam += 2 {
		own := fmt.Sprintf(`fw_placeholder_def_master%d`, fam)
		for id, wantOwn := range map[int]bool{2: true, 3: false, 4: false} {
			f := funcOrFilter(t, text, fmt.Sprintf("bgp_%s_out%d", strings.ToLower(rid(id)), fam))
			guard := "if source = RTS_STATIC"
			if !strings.Contains(f, guard) {
				t.Errorf("peer %d family %d: no guard against foreign placeholders:\n%s", id, fam, f)
				continue
			}
			if got := guardAllows(f, own, map[int]string{4: "0.0.0.0/0", 6: "::/0"}[fam]); got != wantOwn {
				t.Errorf("peer %d family %d: own placeholder exempt = %v, want %v:\n%s", id, fam, got, wantOwn, f)
			}
		}
		b := funcOrFilter(t, text, fmt.Sprintf("bgp_%s_out%d", strings.ToLower(rid(3)), fam))
		if !strings.Contains(b, "source != RTS_STATIC") {
			t.Errorf("if-installed (family %d) can select a placeholder:\n%s", fam, b)
		}
	}
	// Control: with no placeholder anywhere the filters carry no guard.
	rows = []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.FilterPath, m("chain", "wide", "default-action", "accept", "action", "continue")},
		peer("c", "192.0.2.4", "out-filter", "wide"),
	}
	if strings.Contains(generate(t, Input{E: effective(t, rows...)}).Text(), "RTS_STATIC") {
		t.Error("a config with no placeholder got a guard")
	}
}

// The network static is shared by the table, so a guard that let the static through let
// another peer's network prefix reach the other branch of a wide out chain. The guard is by prefix: a
// peer's filter passes a placeholder only for a prefix it asked for. Controls: each peer still passes its
// own prefix, and the peer with no out chain is unchanged in what it selects.
func TestPlaceholderGuardIsByPrefix(t *testing.T) {
	peer := func(name, addr string, extra ...any) row {
		kv := append([]any{"name", name, "instance", rid(0), "remote-address", addr, "remote-as", 64500, "in-filter", "wide", "address-families", []any{"ipv4", "ipv6"}, "network-require-route", false}, extra...)
		return row{routing.BGPPeerPath, m(kv...)}
	}
	rows := []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.FilterPath, m("chain", "wide", "default-action", "accept", "action", "continue")},
		peer("a", "192.0.2.2", "network", []any{"203.0.113.0/24", "2001:db8:1::/48"}, "out-filter", "wide"), // 2
		peer("b", "192.0.2.3", "network", []any{"198.51.100.0/24", "2001:db8:2::/48"}),                      // 3
	}
	text := generate(t, Input{E: effective(t, rows...)}).Text()
	for fam := 4; fam <= 6; fam += 2 {
		net := fmt.Sprintf("fw_placeholder_net_master%d", fam)
		aNet, bNet := map[int]string{4: "203.0.113.0/24", 6: "2001:db8:1::/48"}[fam], map[int]string{4: "198.51.100.0/24", 6: "2001:db8:2::/48"}[fam]
		if !strings.Contains(text, "route "+aNet+" blackhole;") || !strings.Contains(text, "route "+bNet+" blackhole;") {
			t.Fatalf("family %d: the shared static does not hold both prefixes:\n%s", fam, text)
		}
		a := funcOrFilter(t, text, fmt.Sprintf("bgp_%s_out%d", strings.ToLower(rid(2)), fam))
		b := funcOrFilter(t, text, fmt.Sprintf("bgp_%s_out%d", strings.ToLower(rid(3)), fam))
		for _, c := range []struct {
			who, f, prefix string
			want           bool
		}{{"a", a, aNet, true}, {"a", a, bNet, false}, {"b", b, bNet, true}, {"b", b, aNet, false}} {
			if got := guardAllows(c.f, net, c.prefix); got != c.want {
				t.Errorf("family %d: peer %s's guard passes %s from the shared static = %v, want %v:\n%s", fam, c.who, c.prefix, got, c.want, c.f)
			}
		}
	}
}

// BIRD offers each export filter the one best route for a prefix, so two protocols that each need a
// placeholder for it must share one. Every peer or instance that asked may send the shared static, the one
// that did not may not, and the static holds the union of the prefixes asked for.
func TestPlaceholdersAreSharedByTable(t *testing.T) {
	peer := func(name, addr string, extra ...any) row {
		kv := append([]any{"name", name, "instance", rid(0), "remote-address", addr, "remote-as", 64500, "in-filter", "wide", "address-families", []any{"ipv4", "ipv6"}}, extra...)
		return row{routing.BGPPeerPath, m(kv...)}
	}
	rows := []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.FilterPath, m("chain", "wide", "default-action", "accept", "action", "continue")},
		peer("a", "192.0.2.2", "default-originate", "always", "network", []any{"203.0.113.0/24", "2001:db8:1::/48"}, "network-require-route", false),                    // 2
		peer("b", "192.0.2.3", "default-originate", "always", "network", []any{"203.0.113.0/24", "2001:db8:1::/48", "198.51.100.0/24"}, "network-require-route", false), // 3
		peer("c", "192.0.2.4", "out-filter", "wide"),                                                                                                                    // 4
		{routing.OSPFInstancePath, m("name", "site", "router-id", "192.0.2.1", "originate-default", "always")},                                                          // 5
		{routing.OSPFAreaPath, m("name", "bb", "instance", rid(5), "area-id", "0")},
	}
	text := generate(t, Input{E: effective(t, rows...)}).Text()
	for fam := 4; fam <= 6; fam += 2 {
		def := fmt.Sprintf("fw_placeholder_def_master%d", fam)
		net := fmt.Sprintf("fw_placeholder_net_master%d", fam)
		for _, name := range []string{def, net} {
			if n := strings.Count(text, "protocol static "+name+" {"); n != 1 {
				t.Errorf("family %d: %d protocols named %s, want one", fam, n, name)
			}
		}
		for id, want := range map[int]bool{2: true, 3: true, 4: false} {
			f := funcOrFilter(t, text, fmt.Sprintf("bgp_%s_out%d", strings.ToLower(rid(id)), fam))
			// Each static is let through for the peer's own prefix of it (the guard is by prefix).
			for name, prefix := range map[string]string{def: map[int]string{4: "0.0.0.0/0", 6: "::/0"}[fam], net: map[int]string{4: "203.0.113.0/24", 6: "2001:db8:1::/48"}[fam]} {
				if got := guardAllows(f, name, prefix); got != want {
					t.Errorf("peer %d family %d: may send %s from %s = %v, want %v:\n%s", id, fam, prefix, name, got, want, f)
				}
			}
		}
	}
	// The union of what the peers asked for is held, once.
	for _, want := range []string{"route 203.0.113.0/24 blackhole;", "route 198.51.100.0/24 blackhole;", "route 2001:db8:1::/48 blackhole;", "route 0.0.0.0/0 unreachable;", "route ::/0 unreachable;"} {
		if n := strings.Count(text, want); n != 1 {
			t.Errorf("%q appears %d times, want 1", want, n)
		}
	}
	if !guardAllows(funcOrFilter(t, text, "ospf_"+strings.ToLower(rid(5))+"_out"), "fw_placeholder_def_master4", "0.0.0.0/0") {
		t.Errorf("the OSPF instance may not send the shared default:\n%s", text)
	}
	if strings.Contains(text, "static_"+strings.ToLower(rid(2))) {
		t.Error("a per-peer placeholder static is still written")
	}
}

func funcOrFilter(t *testing.T, text, name string) string {
	t.Helper()
	i := strings.Index(text, "filter "+name+" {")
	if i < 0 {
		t.Fatalf("no filter %s in\n%s", name, text)
	}
	j := strings.Index(text[i:], "\n}\n")
	return text[i : i+j]
}

// Control: a list whose entries all fit has nothing skipped, and no error either way.
func TestAliasEntriesThatFitAreNotSkipped(t *testing.T) {
	rows := []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{"/firewall/alias-list", m("name", "bogons", "type", "url-import", "url", "https://192.0.2.9/list.txt")},
		{routing.PrefixListPath, m("name", "feed", "alias", "bogons", "alias-lengths", "+", "alias-lengths-ipv6", "+")},
		{routing.FilterPath, m("chain", "c", "match-prefix-list", []any{"feed"}, "action", "reject")},
		{routing.BGPPeerPath, m("name", "p", "instance", rid(0), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "c")},
	}
	out := Generate(Input{E: effective(t, rows...), AliasPrefixes: func(string) []string { return []string{"192.0.2.0/24", "2001:db8::/48"} }, ROSocket: "/run/flintwall/bird-ro.ctl"})
	if len(out.Errors) != 0 || len(out.Skipped) != 0 {
		t.Errorf("errors %v, skipped %v", out.Errors, out.Skipped)
	}
}

// Once an interface block exists, what it doesn't match, and multihop sessions with no multihop
// block, still get /routing/bfd's defaults after the operator's blocks, not BIRD's own timers. The controls are
// a catch-all block and a multihop block of the operator's, which are not followed by a second one.
func TestBFDDefaultsCoverWhatNoBlockMatches(t *testing.T) {
	bfdOf := func(extra ...row) string {
		rows := append(reference(), extra...)
		return generate(t, Input{E: effective(t, rows...)}).Sessions["bfd_main"]
	}
	wan := row{routing.BFDPath, m("name", "wan", "scope", "interface", "interfaces", []any{"wan0"}, "min-rx", "100ms")}
	got := bfdOf(wan)
	i, j := strings.Index(got, `interface "wan0"`), strings.Index(got, `interface "*"`)
	if i < 0 || j < 0 || i > j {
		t.Errorf("the operator's block must come first and a default one after it:\n%s", got)
	}
	if !strings.Contains(got, "multihop {") || strings.Count(got, "min rx interval 300 ms;") != 2 {
		t.Errorf("a default for multihop, and the default for the rest:\n%s", got)
	}
	all := row{routing.BFDPath, m("name", "all", "scope", "interface", "interfaces", []any{"*"})}
	mh := row{routing.BFDPath, m("name", "mh", "scope", "multihop", "min-rx", "500ms")}
	got = bfdOf(all, mh)
	if strings.Count(got, `interface "*"`) != 1 || strings.Count(got, "multihop {") != 1 || strings.Contains(got, "# implicit") {
		t.Errorf("the operator's catch-all and multihop blocks got a second one:\n%s", got)
	}
	// A block of * with an exclusion leaves the excluded interface to BIRD's own values, so the
	// implicit block follows it.
	excl := row{routing.BFDPath, m("name", "most", "scope", "interface", "interfaces", []any{"*", "-ppp0"})}
	got = bfdOf(excl, mh)
	if !strings.Contains(got, "# implicit") || !strings.Contains(got, `interface "*" {`) || !strings.Contains(got, `"-ppp0"`) {
		t.Errorf("a block of * with an exclusion got no implicit block after it:\n%s", got)
	}
}

// An HA interface's preferred global address is a row's real address: a pool's row that has no
// piece yet holds only its host part (::1/64) and is not one. Control: with it left out the static row is
// taken, as before; the waiting row comes first in the config so a first-row pick would take ::1.
func TestHAPreferredSkipsAWaitingPoolRow(t *testing.T) {
	rows := haPreferredRows()
	withPool := append([]row{}, rows[:7]...)
	withPool = append(withPool, row{"/ipv6/address", m("interface", "lan0", "address", "::1/64", "from-pool", "isp")})
	withPool = append(withPool, rows[7:]...)
	e := effectiveV(t, false, withPool...)
	out := generate(t, Input{E: e, LinkLocals: map[string][]string{"lan0": {"fe80::200:ff:fe00:2"}}}).Text()
	if strings.Contains(out, "preferred ::1;") || !strings.Contains(out, "preferred 2001:db8:1::2;") {
		t.Errorf("a waiting pool row is a preferred address:\n%s", out)
	}
}

// The times the core reads back (a protocol's since, the last reboot) are printed with their offset, so a BIRD
// and a core in different zones agree; the route time, which nothing parses, and the log keep BIRD's long form. Control: the
// layout is one strftime string that carries %z, and the golden says the same.
func TestTimeFormatsCarryTheOffset(t *testing.T) {
	out := generate(t, Input{E: effective(t, reference()...)})
	for _, want := range []string{`timeformat protocol "` + TimeLayout + `";`, `timeformat base "` + TimeLayout + `";`, "timeformat route iso long;", "timeformat log iso long;"} {
		if !strings.Contains(out.Text(), want) {
			t.Errorf("the config has no %q", want)
		}
	}
	if !strings.Contains(TimeLayout, "%z") {
		t.Errorf("the layout %q has no offset", TimeLayout)
	}
}
