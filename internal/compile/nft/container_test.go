package nft

import (
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	ct "flintwall.org/flintwall/internal/schema/container"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

func ctRows(probe map[string]any) map[string][]map[string]any {
	c := map[string]any{"name": "web", "image": "registry.example.org/apps/web:1@" + ct.SampleDigest}
	for k, v := range probe {
		c[k] = v
	}
	return map[string][]map[string]any{
		fw.ZonePath:   append(zones(), map[string]any{"name": "APPS", "interfaces": []string{"ctnet-apps"}}),
		fw.PolicyPath: {{"from": "self", "to": "APPS"}, {"from": "self", "to": "WAN"}, {"from": "APPS", "to": "WAN", "default-action": "accept"}},
		ct.Path:       {c},
	}
}

// ends gives the input the one container's host end, with its row's id.
func ends(v4, v6 []string, mac string) func(*Input) {
	return func(in *Input) {
		r := in.E.Config.Rows(ct.Path)[0]
		e := ContainerEnd{ID: r.ID, Dev: "ct3", MAC: mac, Zone: "APPS"}
		for _, a := range v4 {
			e.V4 = append(e.V4, netip.MustParseAddr(a))
		}
		for _, a := range v6 {
			e.V6 = append(e.V6, netip.MustParseAddr(a))
		}
		in.ContainerEnds = []ContainerEnd{e}
	}
}

// T-CT-7's ruleset: the host end's chain takes only the container's own sources, on both families.
func TestContainerSourceBothFamilies(t *testing.T) {
	o := compile(t, ctRows(nil), ends([]string{"192.0.2.10"}, []string{"2001:db8:1::10"}, "02:00:00:00:00:03"))
	c := o.Chain(ContainerSourceChain("ct3"))
	if c == nil {
		t.Fatal("no container-source chain")
	}
	if c.Base != `type filter hook ingress device "ct3" priority -500; policy accept;` {
		t.Errorf("base %s", c.Base)
	}
	got := chain(t, o, ContainerSourceChain("ct3"))
	for _, want := range []string{
		"meta nfproto ipv4 ip saddr 192.0.2.10 accept",
		`meta nfproto ipv4 counter name "ctsrc_ct3" drop`,
		"meta nfproto ipv6 ip6 saddr { 2001:db8:1::10, ::, fe80::ff:fe00:3 } accept",
		`meta nfproto ipv6 counter name "ctsrc_ct3" drop`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	// Each accept comes before its family's drop, or the container couldn't send at all.
	if strings.Index(got, "ip saddr 192.0.2.10 accept") > strings.Index(got, "ipv4 counter") {
		t.Error("the IPv4 drop is first")
	}
}

// With no address6, only its link-local and :: pass on IPv6, and every global source is dropped.
func TestContainerSourceIPv4Only(t *testing.T) {
	o := compile(t, ctRows(nil), ends([]string{"192.0.2.10"}, nil, "02:00:00:00:00:03"))
	got := chain(t, o, ContainerSourceChain("ct3"))
	if !strings.Contains(got, "ip6 saddr { ::, fe80::ff:fe00:3 } accept") || strings.Contains(got, "2001:db8") {
		t.Errorf("%s", got)
	}
}

func TestNoChainWithoutAHostEnd(t *testing.T) {
	o := compile(t, ctRows(nil))
	for _, c := range o.Chains {
		if strings.HasPrefix(c.Name, "ctsrc_") {
			t.Errorf("chain %s with no host end", c.Name)
		}
	}
	if strings.Contains(o.Text(), "ingress device") {
		t.Error("an ingress hook with no container")
	}
}

// A following address6 is resolved against the bridge's prefix as the kernel has it, so the chain
// moves with a delegated prefix. A literal doesn't move, which is the control.
func TestEndsFollowTheKernelsPrefix(t *testing.T) {
	for addr6, want := range map[string]string{"::10": "2001:db8:77::10", "2001:db8:1::10": "2001:db8:1::10"} {
		rows := ctRows(nil)
		rows["/container/network"] = []map[string]any{{"name": "apps", "interface": "ctnet-apps"}}
		rows["/ipv6/address"] = []map[string]any{{"address": "2001:db8:1::1/64", "interface": "ctnet-apps"}}
		var got []ContainerEnd
		compile(t, rows, func(in *Input) {
			cfg := in.E.Config
			net := cfg.Rows("/container/network")[0]
			r := cfg.Rows(ct.Path)[0]
			b := cfg.Edit()
			b.Put(ct.Path, r.With("network", schema.Value{}).With("network", mustNorm(t, in, "network", net.ID)).With("address6", mustNorm(t, in, "address6", addr6)))
			in.E.Config = b.Done()
			in.E.IDs[schema.PoolCTVeth] = map[string]uint32{r.ID: 3}
			got = Ends(in.E, func(d string) bool { return d == "ct3" }, func(string) []netip.Prefix {
				return []netip.Prefix{netip.MustParsePrefix("2001:db8:77::1/64"), netip.MustParsePrefix("fe80::1/64")}
			})
			if none := Ends(in.E, func(string) bool { return false }, nil); len(none) != 0 || none == nil {
				t.Errorf("an end that doesn't exist: %v", none)
			}
		})
		if len(got) != 1 || len(got[0].V6) != 1 || got[0].V6[0].String() != want || got[0].Dev != "ct3" {
			t.Errorf("%s: %+v", addr6, got)
		}
	}
}

func mustNorm(t *testing.T, in *Input, field string, v any) schema.Value {
	t.Helper()
	val, err := in.E.Registry.Object(ct.Path).Field(field).Type.Normalize(v)
	if err != nil {
		t.Fatal(err)
	}
	return val
}

// M13-1: ARP and neighbour advertisements are held to the container's own addresses, on each host
// end, and a box with none has no table at all.
func TestNeighbourTable(t *testing.T) {
	end := ContainerEnd{ID: "X", Dev: "ct3", MAC: "02:00:00:00:00:03", V4: []netip.Addr{netip.MustParseAddr("192.0.2.10")}, V6: []netip.Addr{netip.MustParseAddr("2001:db8:1::10")}}
	got := NeighbourTable([]ContainerEnd{end})
	for _, want := range []string{
		`add chain netdev flintwall-ct ct3 { type filter hook ingress device "ct3" priority -500; policy accept; }`,
		"add rule netdev flintwall-ct ct3 ether saddr != 02:00:00:00:00:03 counter drop",
		"add rule netdev flintwall-ct ct3 ether type vlan counter drop",
		"add rule netdev flintwall-ct ct3 meta protocol != { ip, ip6, arp } counter drop",
		"meta protocol arp arp saddr ip != { 0.0.0.0, 192.0.2.10 } counter drop",
		"icmpv6 type nd-neighbor-advert @th,64,128 != { 0x20010db8000100000000000000000010, 0xfe80000000000000000000fffe000003 } counter drop",
		"icmpv6 type nd-router-advert counter drop",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	// The MAC rule comes before every other, so nothing from another source MAC is looked at further (A-1650).
	if i, j := strings.Index(got, "ether saddr !="), strings.Index(got, "meta protocol arp"); i < 0 || j < 0 || i > j {
		t.Errorf("the source MAC rule isn't first:\n%s", got)
	}
	// The tag and frame type rules are ahead of the ARP rule too: a tagged or odd frame never reaches it.
	if v, k, j := strings.Index(got, "ether type vlan"), strings.Index(got, "meta protocol != "), strings.Index(got, "meta protocol arp"); v < 0 || k < 0 || v > j || k > j {
		t.Errorf("the tag and frame type rules aren't ahead of the ARP rule:\n%s", got)
	}
	// An end with no usable MAC drops everything.
	bad := end
	bad.MAC = ""
	if got := NeighbourTable([]ContainerEnd{bad}); !strings.Contains(got, "add rule netdev flintwall-ct ct3 counter drop") || strings.Contains(got, "ether saddr") {
		t.Errorf("an end with no MAC doesn't fail closed:\n%s", got)
	}
	end.V4 = nil
	if got := NeighbourTable([]ContainerEnd{end}); !strings.Contains(got, "meta protocol arp counter drop") {
		t.Errorf("IPv6 only takes ARP:\n%s", got)
	}
	if got := NeighbourTable(nil); strings.Contains(got, "chain") || !strings.Contains(got, "delete table netdev flintwall-ct") {
		t.Errorf("no ends: %s", got)
	}
}

func TestLinkLocal(t *testing.T) {
	for mac, want := range map[string]string{"02:00:00:00:00:03": "fe80::ff:fe00:3", "52:54:00:12:34:56": "fe80::5054:ff:fe12:3456"} {
		if a, ok := LinkLocal(mac); !ok || a.String() != want {
			t.Errorf("%s: %s", mac, a)
		}
	}
}

// check-probe: a tcp health check gets its row in self -> the container's zone, and an exec check
// gets none, which is the control.
func TestContainerProbe(t *testing.T) {
	o := compile(t, ctRows(map[string]any{"health-probe": "tcp", "health-port": 8080}), ends([]string{"192.0.2.10"}, nil, "02:00:00:00:00:03"))
	got := chain(t, o, PairChain(fw.Pair{From: "self", To: "APPS"}))
	if !strings.Contains(got, "ip daddr 192.0.2.10 tcp dport 8080") {
		t.Errorf("no probe row:\n%s", got)
	}
	for _, p := range []fw.Pair{{From: "self", To: "WAN"}, {From: "APPS", To: "WAN"}} {
		if strings.Contains(chain(t, o, PairChain(p)), "8080") {
			t.Errorf("the probe row is in %s too", p)
		}
	}
	o = compile(t, ctRows(map[string]any{"health-probe": "exec", "health-command": []string{"/bin/true"}}), ends([]string{"192.0.2.10"}, nil, "02:00:00:00:00:03"))
	if strings.Contains(chain(t, o, PairChain(fw.Pair{From: "self", To: "APPS"})), "check-probe") {
		t.Error("an exec check has a probe row")
	}
	// IPv6 only: the probe goes to address6.
	o = compile(t, ctRows(map[string]any{"health-probe": "tcp", "health-port": 8080}), ends(nil, []string{"2001:db8:1::10"}, "02:00:00:00:00:03"))
	if !strings.Contains(chain(t, o, PairChain(fw.Pair{From: "self", To: "APPS"})), "ip6 daddr 2001:db8:1::10 tcp dport 8080") {
		t.Error("no IPv6 probe row")
	}
}

// T-CT-9: a container a pair's standby holds disabled through the managed layer has no host end from
// config; without the hold it has one, which is the control.
func TestHeldContainerHasNoEnd(t *testing.T) {
	rows := ctRows(nil)
	rows["/container/network"] = []map[string]any{{"name": "apps", "interface": "ctnet-apps"}}
	compile(t, rows, func(in *Input) {
		cfg := in.E.Config
		net := cfg.Rows("/container/network")[0]
		r := cfg.Rows(ct.Path)[0]
		b := cfg.Edit()
		b.Put(ct.Path, r.With("network", mustNorm(t, in, "network", net.ID)))
		in.E.Config = b.Done()
		in.E.IDs[schema.PoolCTVeth] = map[string]uint32{r.ID: 3}
		if got := ConfigEnds(in.E); len(got) != 1 {
			t.Fatalf("the control: %+v", got)
		}
		held := *in.E
		held.Managed = schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{
			{Path: ct.Path, ID: r.ID}: {"disabled": {Value: mustNorm(t, in, "disabled", true), Owner: "ha"}}}}
		if got := ConfigEnds(&held); len(got) != 0 {
			t.Errorf("a held container has an end: %+v", got)
		}
	})
}

// A container that is disabled keeps its host end's chains while the end is in the kernel, so
// the firewall applying ahead of the container's stop does not leave it unchecked for its stop-timeout. A
// preview with no kernel has none for it, and an enabled row has one either way, which are the controls.
// A host end no row holds is closed: it drops everything, in both tables, both families.
func TestDisabledContainerKeepsItsHostEndWhileItExists(t *testing.T) {
	for _, disabled := range []bool{true, false} {
		rows := ctRows(map[string]any{"disabled": disabled, "address": "192.0.2.10", "address6": "2001:db8:1::10"})
		rows["/container/network"] = []map[string]any{{"name": "apps", "interface": "ctnet-apps"}}
		var kernel, preview, gone []ContainerEnd
		compile(t, rows, func(in *Input) {
			cfg := in.E.Config
			b := cfg.Edit()
			r := cfg.Rows(ct.Path)[0]
			b.Put(ct.Path, r.With("network", mustNorm(t, in, "network", cfg.Rows("/container/network")[0].ID)))
			in.E.Config = b.Done()
			in.E.IDs[schema.PoolCTVeth] = map[string]uint32{r.ID: 3}
			kernel = Ends(in.E, func(d string) bool { return d == "ct3" }, nil)
			preview = Ends(in.E, nil, nil)
			gone = Ends(in.E, func(string) bool { return false }, nil)
		})
		if disabled {
			if len(kernel) != 1 || kernel[0].Dev != "ct3" || len(kernel[0].V4) != 1 || len(kernel[0].V6) != 1 {
				t.Errorf("disabled, end in the kernel: %+v", kernel)
			}
			if len(preview) != 0 || len(gone) != 0 {
				t.Errorf("disabled: preview %v, end gone %v", preview, gone)
			}
		} else if len(kernel) != 1 || len(preview) != 1 || len(gone) != 0 {
			t.Errorf("control, enabled: kernel %v preview %v gone %v", kernel, preview, gone)
		}
	}
	// A host end no row holds.
	closed := ClosedEnds([]ContainerEnd{{Dev: "ct3"}}, []string{"ct3", "ct7", "eth0", "ct7x"}, func(d string) bool { return true })
	if len(closed) != 1 || closed[0].Dev != "ct7" || !closed[0].Closed {
		t.Fatalf("closed ends %+v", closed)
	}
	if got := ClosedEnds(nil, []string{"ct7"}, func(string) bool { return false }); len(got) != 0 {
		t.Errorf("a ct7 that is not a veth was closed: %v", got)
	}
	o := compile(t, ctRows(nil), func(in *Input) { in.ContainerEnds = closed })
	got := chain(t, o, ContainerSourceChain("ct7"))
	if !strings.Contains(got, `counter name "ctsrc_ct7" drop`) || strings.Contains(got, "accept") {
		t.Errorf("a closed end's chain:\n%s", got)
	}
	neigh := NeighbourTable(closed)
	if !strings.Contains(neigh, "add rule netdev flintwall-ct ct7 counter drop") || strings.Count(neigh, "add rule") != 1 {
		t.Errorf("a closed end's neighbour chain:\n%s", neigh)
	}
}
