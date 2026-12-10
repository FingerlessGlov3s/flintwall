package ipcfg

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

type rowSpec struct {
	path   string
	fields map[string]any
}

func problems(t *testing.T, rows ...rowSpec) []schema.Problem {
	t.Helper()
	// ra-default-check refers to a health check, which is another area's: a stand-in for it.
	check := schema.Object{Path: "/routing/check", Title: "Health checks", Help: "A stand-in.", Kind: schema.Collection, Key: "name",
		Fields: []schema.Field{{Name: "name", Type: schema.String(32), Required: true, Impact: schema.Live, Help: "Its name."}}}
	r, err := schema.NewRegistry(append(Objects(), &check))
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, s := range rows {
		o := r.Object(s.path)
		row := schema.NewRow("01J"+strings.Repeat("0", 22)+string(rune('A'+i)), "")
		for name, v := range s.fields {
			f := o.Field(name)
			if f == nil {
				t.Fatalf("%s has no field %s", s.path, name)
			}
			val, err := f.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", s.path, name, err)
			}
			row = row.With(name, val)
		}
		b.Put(s.path, row)
	}
	c := b.Done()
	return append(schema.ValidateRows(r, c), schema.ValidateConfig(r, c, nil, "")...)
}

func has(ps []schema.Problem, code string) bool {
	for _, p := range ps {
		if p.Code == code {
			return true
		}
	}
	return false
}

// The kernel drops an address's optimistic flag unless the interface has optimistic_dad on,
// measured on 6.18.60, so asking for one without the other is refused.
func TestOptimisticNeedsOptimisticDAD(t *testing.T) {
	addr := rowSpec{Address6.Path, map[string]any{"address": "2001:db8:a3::1/64", "interface": "ether1", "optimistic": true}}
	on := func(v bool) rowSpec {
		return rowSpec{SettingsInterface6.Path, map[string]any{"interface": "ether1", "optimistic-dad": v}}
	}
	if !has(problems(t, addr), "E-ADDR-OPTIMISTIC") {
		t.Error("optimistic with no interface settings should be refused")
	}
	if !has(problems(t, addr, on(false)), "E-ADDR-OPTIMISTIC") {
		t.Error("optimistic with optimistic-dad=no should be refused")
	}
	// The control: with it on, the same address is fine.
	if ps := problems(t, addr, on(true)); has(ps, "E-ADDR-OPTIMISTIC") {
		t.Errorf("optimistic with optimistic-dad=yes was refused: %v", ps)
	}
	// optimistic-dad on another interface doesn't count.
	other := rowSpec{SettingsInterface6.Path, map[string]any{"interface": "ether2", "optimistic-dad": true}}
	if !has(problems(t, addr, other), "E-ADDR-OPTIMISTIC") {
		t.Error("optimistic-dad on another interface shouldn't allow this one")
	}
}

// The kernel refuses a multicast address without IFA_F_MCAUTOJOIN, and the commit then reverts with
// no reason, so it is refused up front. Near misses: autojoin on, and a unicast address.
func TestMulticastAddressNeedsAutojoin(t *testing.T) {
	row := func(a string, aj bool) rowSpec {
		return rowSpec{Address6.Path, map[string]any{"address": a, "interface": "ether1", "autojoin": aj}}
	}
	if !has(problems(t, row("ff05::1:3/128", false)), "E-ADDR-MCAST") {
		t.Error("a multicast address without autojoin should be refused")
	}
	if !has(problems(t, row("ff02::1/128", false)), "E-ADDR-MCAST") {
		t.Error("a link-scope multicast address without autojoin should be refused")
	}
	if ps := problems(t, row("ff05::1:3/128", true)); has(ps, "E-ADDR-MCAST") {
		t.Errorf("a multicast address with autojoin was refused: %v", ps)
	}
	if ps := problems(t, row("2001:db8::1/64", false)); has(ps, "E-ADDR-MCAST") {
		t.Errorf("a unicast address was refused: %v", ps)
	}
}

// The kernel refuses a reassembly high threshold below the 3 MiB low one (the limit is the
// kernel's, not the validator's). IPv6's has the same handler (A-5270).
func TestFragHighThresh(t *testing.T) {
	for _, path := range []string{Settings.Path, Settings6.Path} {
		set := func(v any) rowSpec { return rowSpec{path, map[string]any{"frag-high-thresh": v}} }
		if !has(problems(t, set(3145727)), "E-SET-FRAG") {
			t.Errorf("%s: 3145727 is below the low threshold and should be refused", path)
		}
		for _, ok := range []int{3145728, 4194304} {
			if has(problems(t, set(ok)), "E-SET-FRAG") {
				t.Errorf("%s: %d was refused", path, ok)
			}
		}
	}
	if has(problems(t), "E-SET-FRAG") {
		t.Error("unset was refused")
	}
}

// A pinned IPv6 MTU and an MTU taken from advertisements are the same kernel file.
func TestIPv6MTUAndAcceptRAMTU(t *testing.T) {
	row := func(kv map[string]any) rowSpec {
		kv["interface"] = "ether1"
		return rowSpec{SettingsInterface6.Path, kv}
	}
	if !has(problems(t, row(map[string]any{"mtu": 1400, "accept-ra-mtu": true})), "E-SET-RAMTU") {
		t.Error("both set should be refused")
	}
	// Controls: either one alone, or the advertisements' off with a pinned value.
	for _, kv := range []map[string]any{{"mtu": 1400}, {"accept-ra-mtu": true}, {"mtu": 1400, "accept-ra-mtu": false}} {
		if ps := problems(t, row(kv)); has(ps, "E-SET-RAMTU") {
			t.Errorf("%v was refused: %v", kv, ps)
		}
	}
}

// T-IPSPLIT-FAMILY, A-5213: each address and neighbour table takes its own family only, refused by the field's type,
// and the other table takes the same value. N-IP-1 names a row the upgrade changed until its comment
// no longer says so (A-5219).
func TestEachTableTakesItsOwnFamily(t *testing.T) {
	for _, c := range []struct {
		path, addr string
		ok         bool
	}{
		{Address.Path, "192.0.2.1/24", true}, {Address.Path, "2001:db8::1/64", false},
		{Address6.Path, "2001:db8::1/64", true}, {Address6.Path, "192.0.2.1/24", false},
		{Neighbor.Path, "192.0.2.9", true}, {Neighbor.Path, "2001:db8::9", false},
		{Neighbor6.Path, "2001:db8::9", true}, {Neighbor6.Path, "192.0.2.9", false},
	} {
		row := map[string]any{"address": c.addr, "interface": "ether1"}
		if c.path == Neighbor.Path || c.path == Neighbor6.Path {
			row["mac-address"] = "02:00:5e:00:53:01"
		}
		var o *schema.Object
		for _, x := range Objects() {
			if x.Path == c.path {
				o = x
			}
		}
		_, err := o.Field("address").Type.Normalize(c.addr)
		if refused := err != nil; refused == c.ok {
			t.Errorf("%s %s: refused=%v, want %v (%v)", c.path, c.addr, refused, !c.ok, err)
		}
		if c.ok {
			for _, p := range problems(t, rowSpec{c.path, row}) {
				if p.Severity == schema.SevError {
					t.Errorf("%s %s: %v", c.path, c.addr, p)
				}
			}
		}
	}
	for _, c := range []struct {
		comment string
		want    bool
	}{{schema.FamilyNote + " broadcast was taken off, as IPv6 has none", true}, {"a comment of its own", false}} {
		for _, path := range []string{Address6.Path, Neighbor.Path} {
			row := map[string]any{"interface": "ether1", "comment": c.comment, "address": "2001:db8::1/64"}
			if path == Neighbor.Path {
				row["address"], row["mac-address"] = "192.0.2.9", "02:00:5e:00:53:01"
			}
			if got := has(problems(t, rowSpec{path, row}), "N-IP-1"); got != c.want {
				t.Errorf("%s comment %q: N-IP-1 %v, want %v", path, c.comment, got, c.want)
			}
		}
	}
}
