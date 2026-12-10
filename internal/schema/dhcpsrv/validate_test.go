package dhcpsrv

import (
	"fmt"
	"maps"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

func validate(t *testing.T, path string, fields map[string]any) []schema.Problem {
	t.Helper()
	reg, err := schema.NewRegistry(Objects())
	if err != nil {
		t.Fatal(err)
	}
	o := reg.Object(path)
	r := schema.NewRow("01HZZZZZZZZZZZZZZZZZZZZ001", "")
	for k, v := range fields {
		nv, err := o.Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		r = r.With(k, nv)
	}
	b := schema.EmptyConfig().Edit()
	b.Put(path, r)
	return schema.Errors(schema.ValidateRows(reg, b.Done()))
}

// A relay with option 82 on by default takes its sub-option settings, and refuses them with it off.
func TestRelayAgentInfoSettings(t *testing.T) {
	ok := map[string]any{"name": "r", "interface": "lan0", "servers": []any{"198.51.100.2"}, "giaddr": "192.0.2.2", "circuit-id": "port7"}
	if ps := validate(t, RelayPath, ok); len(ps) != 0 {
		t.Errorf("with add-agent-info on by default: %v", ps)
	}
	ok["add-agent-info"] = false
	if ps := validate(t, RelayPath, ok); len(ps) != 1 || !strings.Contains(ps[0].Message, "add-agent-info=yes") {
		t.Errorf("with add-agent-info off: %v", ps)
	}
}

// E-RELAY-7: a DHCPv6 relay's shortest delegated length can't be longer than its longest, as then
// no delegation could have a route. The control is the defaults, and the two equal.
func TestRelayDelegationLengths(t *testing.T) {
	row := func(min, max int) map[string]any {
		f := map[string]any{"name": "r", "interface": "lan0", "servers": []any{"2001:db8:ff::2"}}
		if min > 0 {
			f["delegation-min-length"], f["delegation-max-length"] = min, max
		}
		return f
	}
	if ps := validate(t, Relay6Path, row(0, 0)); len(ps) != 0 {
		t.Errorf("the defaults: %v", ps)
	}
	if ps := validate(t, Relay6Path, row(56, 56)); len(ps) != 0 {
		t.Errorf("56 to 56: %v", ps)
	}
	if ps := validate(t, Relay6Path, row(60, 56)); len(ps) != 1 || ps[0].Code != "E-RELAY-7" {
		t.Errorf("60 to 56: %v", ps)
	}
}

// The DHCPv4 option rules: a code Kea knows takes its own type, one it doesn't needs a type, and a
// value has to parse as its type.
func TestOptionTypes(t *testing.T) {
	for _, c := range []struct {
		fields map[string]any
		code   string
	}{
		{map[string]any{"name": "a", "code": 66, "value": "x"}, ""},
		{map[string]any{"name": "a", "code": 66, "type": "string", "value": "x"}, "E-DHCP-17"},
		{map[string]any{"name": "a", "code": 252, "value": "x"}, "E-DHCP-17"},
		{map[string]any{"name": "a", "code": 252, "type": "uint8", "value": "300"}, "E-DHCP-18"},
		{map[string]any{"name": "a", "code": 252, "type": "ipv4-address", "array": true, "value": "192.0.2.1, 192.0.2.2"}, ""},
		{map[string]any{"name": "a", "code": 51, "type": "uint32", "value": "1"}, "E-DHCP-16"},
		{map[string]any{"name": "a", "code": 2, "type": "string", "value": "x", "space": "vivso"}, "E-DHCP-19"},
	} {
		ps := validate(t, OptionPath, c.fields)
		got := ""
		for _, p := range ps {
			got += p.Code + " "
		}
		if c.code == "" && len(ps) != 0 || c.code != "" && !strings.Contains(got, c.code) {
			t.Errorf("%v: %s, want %q", c.fields, got, c.code)
		}
	}
}

// Duplicate static leases: each lease gets one problem for each other enabled lease of its
// server with the same value, now counted from an index rather than by comparing every pair. The
// expected problems come from comparing every pair here. The controls are a disabled lease and a
// lease of another server with the same values, which count for nothing, and leases inside and
// outside the networks a server serves, IPv4 and IPv6.
func TestStaticLeaseDuplicatesAndServed(t *testing.T) {
	reg, err := schema.NewRegistry(Objects())
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	n := 0
	put := func(path string, f map[string]any) schema.Row {
		n++
		r := schema.NewRow(fmt.Sprintf("01HZZZZZZZZZZZZZZZZZZZZ%03d", n), "")
		for k, v := range f {
			nv, err := reg.Object(path).Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", path, k, err)
			}
			r = r.With(k, nv)
		}
		b.Put(path, r)
		return r
	}
	put(PoolPath, map[string]any{"name": "p1", "ranges": []any{"192.0.2.100-192.0.2.200"}})
	put(PoolPath, map[string]any{"name": "p2", "ranges": []any{"198.51.100.100-198.51.100.200"}})
	put(NetworkPath, map[string]any{"address": "192.0.2.0/24"})
	put(NetworkPath, map[string]any{"address": "198.51.100.0/24"})
	put(ServerPath, map[string]any{"name": "s1", "interface": "lan0", "address-pool": "p1"})
	put(ServerPath, map[string]any{"name": "s2", "interface": "lan1", "address-pool": "p2"})
	put(Server6Path, map[string]any{"name": "v6", "interface": "lan0", "addresses": true})
	put(Server6Path, map[string]any{"name": "v6b", "interface": "lan1", "addresses": true})
	var leases, leases6 []schema.Row
	l4 := func(f map[string]any) { leases = append(leases, put(LeasePath, f)) }
	l6 := func(f map[string]any) { leases6 = append(leases6, put(Lease6Path, f)) }
	mac := "02:00:00:00:00:01"
	l4(map[string]any{"server": "s1", "mac-address": mac, "address": "192.0.2.10", "host-name": "a"})
	l4(map[string]any{"server": "s1", "mac-address": mac, "address": "192.0.2.10", "host-name": "a"})
	l4(map[string]any{"server": "s1", "mac-address": mac, "address": "192.0.2.11", "host-name": "b"})
	l4(map[string]any{"server": "s1", "mac-address": mac, "address": "192.0.2.10", "host-name": "a", "disabled": true})
	l4(map[string]any{"server": "s2", "mac-address": mac, "address": "198.51.100.10", "host-name": "a"})
	l4(map[string]any{"server": "s1", "client-id": "ff:01", "address": "203.0.113.11"}) // in no network: a lease's own address makes its network served
	l4(map[string]any{"server": "s1", "client-id": "ff:01"})
	l6(map[string]any{"server": "v6", "mac-address": mac, "address": "::10"})
	l6(map[string]any{"server": "v6", "mac-address": mac, "address": "::10"})
	l6(map[string]any{"server": "v6", "duid": "00:03:00:01:02:00:00:00:00:02", "address": "::11"})
	l6(map[string]any{"server": "v6b", "mac-address": mac, "address": "::10"})
	l6(map[string]any{"server": "v6", "mac-address": mac, "address": "::10", "disabled": true})
	c := b.Done()

	type got struct{ id, code, field string }
	want := map[got]int{}
	pairs := func(rows []schema.Row, fields []string, code func(string) string) {
		for _, r := range rows {
			if r.Get("disabled").Bool() {
				continue
			}
			for _, o := range rows {
				if o.ID == r.ID || o.Get("disabled").Bool() || o.Get("server") != r.Get("server") {
					continue
				}
				for _, f := range fields {
					if v := r.Get(f); !v.IsZero() && v == o.Get(f) {
						want[got{r.ID, code(f), f}]++
					}
				}
			}
		}
	}
	pairs(leases, []string{"mac-address", "client-id", "agent-circuit-id", "address", "host-name"}, func(f string) string {
		if f == "host-name" {
			return "W-DHCP-3"
		}
		return "E-DHCP-15"
	})
	pairs(leases6, []string{"duid", "mac-address", "address", "prefix-id"}, func(string) string { return "E-DHCP-15" })
	want[got{leases[5].ID, "E-DHCP-14", "address"}]++
	have := map[got]int{}
	for _, p := range schema.ValidateRows(reg, c) {
		if p.Code == "E-DHCP-15" || p.Code == "W-DHCP-3" || p.Code == "E-DHCP-14" {
			have[got{p.ID, p.Code, p.Field}]++
		}
	}
	if !maps.Equal(have, want) {
		t.Errorf("problems %v, want %v", have, want)
	}
	// The expectation isn't empty: three s1 leases share a MAC, so each has two others.
	if want[got{leases[0].ID, "E-DHCP-15", "mac-address"}] != 2 || want[got{leases6[0].ID, "E-DHCP-15", "address"}] != 1 {
		t.Fatalf("the expected problems are wrong: %v", want)
	}
}

// A static lease's address doesn't make its server serve another server's network (E-DHCP-14
// fires), and two enabled servers over one network are refused (E-DHCP-27), as Kea refuses two
// subnets with one id.
func TestSharedNetworkAndLeaseOutside(t *testing.T) {
	build := func(extra func(put func(string, map[string]any))) []schema.Problem {
		reg, err := schema.NewRegistry(Objects())
		if err != nil {
			t.Fatal(err)
		}
		b := schema.EmptyConfig().Edit()
		n := 0
		put := func(path string, f map[string]any) {
			n++
			r := schema.NewRow(fmt.Sprintf("01HZZZZZZZZZZZZZZZZZZZZ%03d", n), "")
			for k, v := range f {
				nv, err := reg.Object(path).Field(k).Type.Normalize(v)
				if err != nil {
					t.Fatalf("%s %s: %v", path, k, err)
				}
				r = r.With(k, nv)
			}
			b.Put(path, r)
		}
		put(PoolPath, map[string]any{"name": "p1", "ranges": []any{"192.0.2.100-192.0.2.200"}})
		put(PoolPath, map[string]any{"name": "p2", "ranges": []any{"198.51.100.100-198.51.100.200"}})
		put(NetworkPath, map[string]any{"address": "192.0.2.0/24"})
		put(NetworkPath, map[string]any{"address": "198.51.100.0/24"})
		put(ServerPath, map[string]any{"name": "s1", "interface": "lan0", "address-pool": "p1"})
		put(ServerPath, map[string]any{"name": "s2", "interface": "lan1", "address-pool": "p2"})
		extra(put)
		var out []schema.Problem
		for _, p := range schema.ValidateRows(reg, b.Done()) {
			if p.Code == "E-DHCP-14" || p.Code == "E-DHCP-27" {
				out = append(out, p)
			}
		}
		return out
	}
	mac := "02:00:00:00:00:01"
	// A lease for s1 in s2's network: refused as outside, and s1 doesn't start serving that network.
	got := build(func(put func(string, map[string]any)) {
		put(LeasePath, map[string]any{"server": "s1", "mac-address": mac, "address": "198.51.100.10"})
	})
	if len(got) != 1 || got[0].Code != "E-DHCP-14" {
		t.Errorf("lease in the other server's network: %v, want one E-DHCP-14", got)
	}
	// Control: a lease inside s1's own network is clean.
	if got := build(func(put func(string, map[string]any)) {
		put(LeasePath, map[string]any{"server": "s1", "mac-address": mac, "address": "192.0.2.10"})
	}); len(got) != 0 {
		t.Errorf("lease inside: %v, want none", got)
	}
	// Two servers whose pools are in one network.
	got = build(func(put func(string, map[string]any)) {
		put(PoolPath, map[string]any{"name": "p3", "ranges": []any{"192.0.2.10-192.0.2.20"}})
		put(ServerPath, map[string]any{"name": "s3", "interface": "lan2", "address-pool": "p3"})
	})
	if len(got) != 2 || got[0].Code != "E-DHCP-27" || got[1].Code != "E-DHCP-27" {
		t.Errorf("two servers over one network: %v, want E-DHCP-27 on both", got)
	}
	// The same, but one of them disabled: fine.
	got = build(func(put func(string, map[string]any)) {
		put(PoolPath, map[string]any{"name": "p3", "ranges": []any{"192.0.2.10-192.0.2.20"}})
		put(ServerPath, map[string]any{"name": "s3", "interface": "lan2", "address-pool": "p3", "disabled": true})
	})
	if len(got) != 0 {
		t.Errorf("disabled second server: %v, want none", got)
	}
}

// A delegate-exclude past the end of a literal delegate-pool is refused (E-DHCP-28). A /56
// holds 256 /64s, so ff is the last and 100 is outside.
func TestDelegateExcludeOutsidePool(t *testing.T) {
	base := func(excl string) map[string]any {
		return map[string]any{"name": "v6", "interface": "lan0", "delegate-pool": "2001:db8:0:200::/56", "delegate-length": 60, "delegate-exclude": []any{excl}}
	}
	has := func(excl string) bool {
		for _, p := range validate(t, Server6Path, base(excl)) {
			if p.Code == "E-DHCP-28" {
				return true
			}
		}
		return false
	}
	if !has("100") {
		t.Error("exclude 100 is the 257th /64 of a /56 and wasn't refused")
	}
	if has("ff") {
		t.Error("exclude ff is the last /64 of a /56 and was refused")
	}
	if has("0") {
		t.Error("exclude 0 was refused")
	}
}

// A static lease's prefix-id that covers a /64 in delegate-exclude is refused, where the pool
// is a literal prefix (E-DHCP-14, rule excluded). The controls: an id clear of the exclusions, an
// id past an exclusion in another /60, and the same lease with no delegate-exclude are accepted.
func TestLeasePrefixIDKeepsToExcludes(t *testing.T) {
	check := func(id string, excl []any) bool {
		t.Helper()
		reg, err := schema.NewRegistry(Objects())
		if err != nil {
			t.Fatal(err)
		}
		put := func(b *schema.Builder, path, rid string, fields map[string]any) {
			o := reg.Object(path)
			r := schema.NewRow(rid, "")
			for k, v := range fields {
				nv, err := o.Field(k).Type.Normalize(v)
				if err != nil {
					t.Fatalf("%s: %v", k, err)
				}
				r = r.With(k, nv)
			}
			b.Put(path, r)
		}
		b := schema.EmptyConfig().Edit()
		srv := map[string]any{"name": "v6", "interface": "lan0", "delegate-pool": "2001:db8:0:200::/56", "delegate-length": 60}
		if excl != nil {
			srv["delegate-exclude"] = excl
		}
		put(b, Server6Path, "01HZZZZZZZZZZZZZZZZZZZZ001", srv)
		put(b, Lease6Path, "01HZZZZZZZZZZZZZZZZZZZZ002", map[string]any{"server": "v6", "duid": "00:03:00:01:02:00:00:00:00:01", "prefix-id": id})
		for _, p := range schema.Errors(schema.ValidateRows(reg, b.Done())) {
			if p.Code == "E-DHCP-14" && p.Rule == "excluded" {
				return true
			}
		}
		return false
	}
	// A /60 holds 16 /64s: id 1 is /64s 0x10 to 0x1f.
	if !check("0", []any{"0"}) || !check("0", []any{"f"}) || !check("1", []any{"1f"}) {
		t.Error("a prefix covering an excluded /64 was accepted")
	}
	if check("1", []any{"0"}) || check("0", []any{"10"}) || check("2", nil) {
		t.Error("a prefix clear of every exclusion was refused")
	}
}
