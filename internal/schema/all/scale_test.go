package all_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/kea"
	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// Scale is the size of a generated config. The sizes are a large site's, not a limit: a few
// hundred VLANs, a zone per twenty of them, thousands of rules, alias entries and static leases,
// and a road-warrior tunnel with a thousand peers.
type scale struct {
	VLANs, Zones, Rules, Aliases, Entries, Leases, Peers, Filters int
}

var (
	small = scale{VLANs: 20, Zones: 4, Rules: 300, Aliases: 10, Entries: 500, Leases: 500, Peers: 100, Filters: 40}
	large = scale{VLANs: 200, Zones: 20, Rules: 3000, Aliases: 100, Entries: 5000, Leases: 5000, Peers: 1000, Filters: 400}
)

// gen builds a config of the given size. Ids and positions come from a counter, so two runs make
// the same config, and a digest of what validation and compile say about it can be compared
// across a change to how rows are read.
type gen struct {
	tb  testing.TB
	reg *schema.Registry
	b   *schema.Builder
	n   int
}

func (g *gen) id() string {
	g.n++
	return fmt.Sprintf("01J%023d", g.n)
}

// pos is an ordered row's position: fixed width base 36 with a non-zero last digit.
func pos(i int) string {
	s := strconv.FormatInt(int64(i), 36)
	return strings.Repeat("0", 6-len(s)) + s + "h"
}

func (g *gen) put(path string, p string, f map[string]any) string {
	g.tb.Helper()
	o := g.reg.Object(path)
	if o == nil {
		g.tb.Fatalf("no object %s", path)
	}
	id := g.id()
	if o.Kind == schema.Singleton {
		id = schema.SingletonID
	}
	r := schema.NewRow(id, p)
	for k, v := range f {
		fd := o.Field(k)
		if fd == nil {
			g.tb.Fatalf("%s has no field %s", path, k)
		}
		if ss, ok := v.([]string); ok {
			as := make([]any, len(ss))
			for i, s := range ss {
				as[i] = s
			}
			v = as
		}
		val, err := fd.Type.Normalize(v)
		if err != nil {
			g.tb.Fatalf("%s %s=%v: %v", path, k, v, err)
		}
		r = r.With(k, val)
	}
	g.b.Put(path, r)
	return id
}

// key is a WireGuard public key: 32 bytes, base64.
func key(i int) string {
	s := sha256.Sum256([]byte("peer" + strconv.Itoa(i)))
	return base64.StdEncoding.EncodeToString(s[:])
}

func mac(i int) string {
	return fmt.Sprintf("02:00:00:%02x:%02x:%02x", i>>16&0xff, i>>8&0xff, i&0xff)
}

// v4net is VLAN i's IPv4 /24, v6net its IPv6 /64.
func v4net(i int) string { return fmt.Sprintf("10.%d.%d", 1+i/256, i%256) }
func v6net(i int) string { return fmt.Sprintf("2001:db8:%x:%x", 1+i/256, i%256) }

func build(tb testing.TB, s scale) (*schema.Registry, *schema.Config, map[schema.PoolName]map[string]uint32) {
	tb.Helper()
	reg, err := all.Registry()
	if err != nil {
		tb.Fatal(err)
	}
	g := &gen{tb: tb, reg: reg, b: schema.EmptyConfig().Edit()}
	ids := map[schema.PoolName]map[string]uint32{schema.PoolZone: {}, schema.PoolRoutingMark: {}, schema.PoolPacketMark: {}, schema.PoolConnMark: {}, schema.PoolDHCPSubnet: {}}

	g.put("/interface/ethernet", "", map[string]any{"default-name": "ether1"})
	g.put("/interface/ethernet", "", map[string]any{"default-name": "ether2"})
	g.put("/ip/address", "", map[string]any{"address": "203.0.113.2/24", "interface": "ether2"})
	g.put("/ipv6/address", "", map[string]any{"address": "2001:db8:ffff::2/64", "interface": "ether2"})
	zoneIfs := make([][]string, s.Zones)
	for i := 0; i < s.VLANs; i++ {
		name := fmt.Sprintf("vlan%d", 10+i)
		g.put("/interface/vlan", "", map[string]any{"name": name, "vlan-id": 10 + i, "parent": "ether1"})
		g.put("/ip/address", "", map[string]any{"address": v4net(i) + ".1/24", "interface": name})
		g.put("/ipv6/address", "", map[string]any{"address": v6net(i) + "::1/64", "interface": name})
		zoneIfs[i%s.Zones] = append(zoneIfs[i%s.Zones], name)
	}

	// Zones, then a policy for every pair, self included, so the compiler has the whole matrix.
	zoneID := map[string]string{}
	zones := []string{"WAN"}
	zid := g.put("/firewall/zone", "", map[string]any{"name": "WAN", "interfaces": []string{"ether2"}})
	zoneID["WAN"] = zid
	for z := 0; z < s.Zones; z++ {
		name := fmt.Sprintf("Z%d", z)
		zones = append(zones, name)
		zoneID[name] = g.put("/firewall/zone", "", map[string]any{"name": name, "interfaces": zoneIfs[z]})
	}
	for i, z := range zones {
		ids[schema.PoolZone][zoneID[z]] = uint32(i + 1)
	}
	ends := append([]string{"self"}, zones...)
	ref := func(z string) string {
		if id, ok := zoneID[z]; ok {
			return id
		}
		return z
	}
	for i, a := range ends {
		for j, b := range ends {
			if a == "self" && b == "self" {
				continue
			}
			f := map[string]any{"from": ref(a), "to": ref(b), "default-action": "drop"}
			if (i+j)%7 == 0 && a != "self" && b != "self" {
				f["tracking"] = "stateless"
			}
			if a != "WAN" && b == "WAN" {
				f["default-action"] = "accept"
			}
			g.put("/firewall/policy", "", f)
		}
	}

	// Alias lists, half hosts and half networks, with their entries as rows.
	aliases := make([]string, s.Aliases)
	for a := 0; a < s.Aliases; a++ {
		typ := "host"
		if a%2 == 1 {
			typ = "network"
		}
		aliases[a] = fmt.Sprintf("list%d", a)
		g.put("/firewall/alias-list", "", map[string]any{"name": aliases[a], "type": typ})
	}
	for e := 0; e < s.Entries; e++ {
		a := e % s.Aliases
		var addr string
		switch {
		case a%2 == 0 && e%3 == 0:
			addr = fmt.Sprintf("2001:db8:1:%x::%x", e/256, e%256+1)
		case a%2 == 0:
			addr = fmt.Sprintf("198.51.%d.%d", e/250%256, e%250+1)
		case e%3 == 0:
			addr = fmt.Sprintf("2001:db8:%x::/48", 0x100+e)
		default:
			addr = fmt.Sprintf("100.%d.%d.0/24", 64+e/256%64, e%256)
		}
		g.put("/firewall/alias-list/entry", "", map[string]any{"alias": aliases[a], "address": addr})
	}

	// Rules across zone pairs, with ports and alias matches, some any-to-any.
	for r := 0; r < s.Rules; r++ {
		from, to := zones[1+r%s.Zones], zones[1+(r/s.Zones)%s.Zones]
		if r%5 == 0 {
			to = "WAN"
		}
		if r%97 == 0 {
			from, to = "any", "any"
		}
		f := map[string]any{"from": ref(from), "to": ref(to), "action": "accept", "protocol": []string{"tcp"},
			"dst-port": []string{strconv.Itoa(1000 + r%5000)}, "name": fmt.Sprintf("rule%d", r)}
		if r%3 == 0 {
			f["dst-alias"] = aliases[r%s.Aliases]
		}
		g.put("/firewall/rule", pos(r+1), f)
	}

	// A DHCP server per VLAN, each with its network, its pool, and its share of static leases.
	for i := 0; i < s.VLANs; i++ {
		pool := fmt.Sprintf("pool%d", i)
		g.put("/ip/pool", "", map[string]any{"name": pool, "ranges": []string{v4net(i) + ".100-" + v4net(i) + ".200"}})
		nid := g.put("/ip/dhcp-server/network", "", map[string]any{"address": v4net(i) + ".0/24", "gateway": []string{v4net(i) + ".1"}})
		ids[schema.PoolDHCPSubnet][nid] = uint32(i + 1)
		g.put("/ip/dhcp-server", "", map[string]any{"name": fmt.Sprintf("dhcp%d", i), "interface": fmt.Sprintf("vlan%d", 10+i), "address-pool": pool})
	}
	for l := 0; l < s.Leases; l++ {
		i := l % s.VLANs
		host := 2 + l/s.VLANs
		g.put("/ip/dhcp-server/lease", "", map[string]any{"server": fmt.Sprintf("dhcp%d", i), "address": fmt.Sprintf("%s.%d", v4net(i), host),
			"mac-address": mac(l), "host-name": fmt.Sprintf("host%d", l)})
	}
	// DHCPv6 on every other VLAN, with a static lease for each of its hosts that has one on IPv4.
	for i := 0; i < s.VLANs; i += 2 {
		sid := g.put("/ipv6/dhcp-server", "", map[string]any{"name": fmt.Sprintf("dhcp6-%d", i), "interface": fmt.Sprintf("vlan%d", 10+i), "addresses": true})
		ids[schema.PoolDHCPSubnet][sid] = uint32(1000 + 16*i)
	}
	for l := 0; l < s.Leases; l++ {
		if i := l % s.VLANs; i%2 == 0 {
			g.put("/ipv6/dhcp-server/lease", "", map[string]any{"server": fmt.Sprintf("dhcp6-%d", i), "address": fmt.Sprintf("::%x", 0x10+l/s.VLANs),
				"mac-address": mac(l), "host-name": fmt.Sprintf("host%d", l)})
		}
	}

	// A road-warrior WireGuard server: one tunnel, many peers, each with an IPv4 and an IPv6 address.
	wg := g.put("/interface/wireguard", "", map[string]any{"name": "wg0", "listen-port": 51820})
	for p := 0; p < s.Peers; p++ {
		g.put("/interface/wireguard/peer", "", map[string]any{"interface": wg, "public-key": key(p),
			"allowed-address": []string{fmt.Sprintf("10.200.%d.%d/32", p/250, p%250+1), fmt.Sprintf("2001:db8:ffee::%x/128", p+1)}})
	}

	// Route filters: chains of a few rows each, all agreeing on their default action.
	for f := 0; f < s.Filters; f++ {
		g.put("/routing/filter", pos(f+1), map[string]any{"chain": fmt.Sprintf("chain%d", f/4), "default-action": "reject",
			"match-prefix": []string{fmt.Sprintf("198.51.100.0/24")}, "action": "accept"})
	}
	return reg, g.b.Done(), ids
}

// outcome is everything validation and compile say about a config, as text: the problems,
// the nft ruleset, and both Kea configs. A change to how rows are read must leave it the same.
func outcome(tb testing.TB, reg *schema.Registry, c *schema.Config, ids map[schema.PoolName]map[string]uint32) string {
	tb.Helper()
	var sb strings.Builder
	for _, p := range schema.ValidateRows(reg, c) {
		fmt.Fprintf(&sb, "%v %s %s %s %s %s %s\n", p.Severity, p.Code, p.Path, p.ID, p.Field, p.Rule, p.Message)
	}
	for _, p := range schema.ValidateConfig(reg, c, c, "") {
		fmt.Fprintf(&sb, "%v %s %s %s %s %s %s\n", p.Severity, p.Code, p.Path, p.ID, p.Field, p.Rule, p.Message)
	}
	e := &schema.Effective{Registry: reg, Config: c, IDs: ids}
	o, err := nft.Compile(nft.Input{E: e})
	if err != nil {
		fmt.Fprintf(&sb, "nft: %v\n", err)
	} else {
		sb.WriteString(o.Text())
	}
	k, err := kea.Compile(kea.Input{Eff: e})
	if err != nil {
		fmt.Fprintf(&sb, "kea: %v\n", err)
	} else {
		sb.Write(k.Config4)
		sb.Write(k.Config6)
	}
	return sb.String()
}

func digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:8])
}

// TestScaleOutcome logs a digest of what validation and compile say about the generated config,
// so a change to how rows are read or to a validator's indexing can be shown to
// leave every result the same: the digests before and after must match.
// FLINTWALL_SCALE=large checks the large config.
func TestScaleOutcome(t *testing.T) {
	s := small
	if os.Getenv("FLINTWALL_SCALE") == "large" {
		s = large
	}
	reg, c, ids := build(t, s)
	out := outcome(t, reg, c, ids)
	// The digest is only worth comparing if the config got through to both compilers.
	for _, want := range []string{"chain inet flintwall pair_Z1.WAN", "dport 1001", "\"subnet4\"", "10.1.0.0/24", "\"subnet6\"", "2001:db8:1::/64", "W-FW-"} {
		if !strings.Contains(out, want) {
			t.Errorf("the outcome has no %q", want)
		}
	}
	t.Logf("problems and output: %d bytes, digest %s", len(out), digest(out))
}

func sizes() []struct {
	name string
	s    scale
} {
	return []struct {
		name string
		s    scale
	}{{"small", small}, {"large", large}}
}

// The benchmarks time each stage of a commit that reads rows: per-row validation, whole-config
// rules, and the two compilers that read the most. Run the large ones with -benchtime=1x before
// the fix: one op took minutes.
func BenchmarkValidateRows(b *testing.B) {
	for _, z := range sizes() {
		reg, c, _ := build(b, z.s)
		b.Run(z.name, func(b *testing.B) {
			for b.Loop() {
				schema.ValidateRows(reg, c)
			}
		})
	}
}

func BenchmarkValidateConfig(b *testing.B) {
	for _, z := range sizes() {
		reg, c, _ := build(b, z.s)
		b.Run(z.name, func(b *testing.B) {
			for b.Loop() {
				schema.ValidateConfig(reg, c, c, "")
			}
		})
	}
}

func BenchmarkCompileNFT(b *testing.B) {
	for _, z := range sizes() {
		reg, c, ids := build(b, z.s)
		b.Run(z.name, func(b *testing.B) {
			for b.Loop() {
				if _, err := nft.Compile(nft.Input{E: &schema.Effective{Registry: reg, Config: c, IDs: ids}}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkCompileKea(b *testing.B) {
	for _, z := range sizes() {
		reg, c, ids := build(b, z.s)
		b.Run(z.name, func(b *testing.B) {
			for b.Loop() {
				if _, err := kea.Compile(kea.Input{Eff: &schema.Effective{Registry: reg, Config: c, IDs: ids}}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkValidateRouteFilters is ValidateRows of route filter chains alone, long ones: 20 chains
// of 100 rows, IPv4 and IPv6 prefixes, every row giving its chain's default action.
func BenchmarkValidateRouteFilters(b *testing.B) {
	reg, err := all.Registry()
	if err != nil {
		b.Fatal(err)
	}
	g := &gen{tb: b, reg: reg, b: schema.EmptyConfig().Edit()}
	for f := 0; f < 2000; f++ {
		p := fmt.Sprintf("198.51.%d.0/24", f%256)
		if f%2 == 1 {
			p = fmt.Sprintf("2001:db8:%x::/48", f)
		}
		g.put("/routing/filter", pos(f+1), map[string]any{"chain": fmt.Sprintf("chain%d", f/100), "default-action": "reject",
			"match-prefix": []string{p}, "action": "accept"})
	}
	c := g.b.Done()
	for b.Loop() {
		schema.ValidateRows(reg, c)
	}
}
