package mdns

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

type arow struct {
	path   string
	fields map[string]any
}

func aliasEff(t *testing.T, rows ...arow) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, r := range rows {
		o := reg.Object(r.path)
		rw := schema.NewRow("01J0000000000000000000"+string(rune('A'+i/26))+string(rune('A'+i%26))+"1", "")
		for k, v := range r.fields {
			if ss, ok := v.([]string); ok {
				as := make([]any, len(ss))
				for i, s := range ss {
					as[i] = s
				}
				v = as
			}
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", r.path, k, err)
			}
			rw = rw.With(k, val)
		}
		b.Put(r.path, rw)
	}
	return &schema.Effective{Registry: reg, Config: b.Done()}
}

func relayRow(from ...string) arow {
	return arow{"/ip/mdns-relay", map[string]any{"name": "cast", "from": []string{"iot"}, "to": []string{"lan"},
		"services": []string{"_googlecast._tcp"}, "from-address": from}}
}

// An alias that names itself, or two that name each other, once ended the core with a
// stack overflow. Each must return, and relay nothing from the loop.
func TestFromAddressAliasLoopsEnd(t *testing.T) {
	alias := func(n string) arow {
		return arow{"/firewall/alias-list", map[string]any{"name": n, "type": "host"}}
	}
	entry := func(a, addr string) arow {
		return arow{"/firewall/alias-list/entry", map[string]any{"alias": a, "address": addr}}
	}
	done := make(chan []Rule, 1)
	go func() {
		done <- RulesFrom(aliasEff(t, alias("printers"), entry("printers", "printers"), alias("a"), alias("b"),
			entry("a", "b"), entry("b", "a"), relayRow("printers")))
	}()
	select {
	case r := <-done:
		if len(r) != 1 || len(r[0].FromAddr) != 1 || r[0].FromAddr[0] != netip.MustParsePrefix("255.255.255.255/32") {
			t.Fatalf("a looping alias must relay nothing, got %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RulesFrom does not return")
	}
	both := RulesFrom(aliasEff(t, alias("a"), alias("b"), entry("a", "b"), entry("b", "a"), relayRow("a")))
	if len(both) != 1 || len(both[0].FromAddr) != 1 || both[0].FromAddr[0].Addr().String() != "255.255.255.255" {
		t.Fatalf("two aliases naming each other: %+v", both)
	}
}

// An alias's entries field, a range and an IPv6 address are read, not dropped.
func TestFromAddressAliasReadsEntriesAndRanges(t *testing.T) {
	eff := aliasEff(t,
		arow{"/firewall/alias-list", map[string]any{"name": "tvs", "type": "host",
			"entries": []string{"192.0.2.10-192.0.2.13", "2001:db8::7", "tv.example"}}},
		arow{"/firewall/alias-list/entry", map[string]any{"alias": "tvs", "address": "198.51.100.9"}},
		relayRow("tvs"))
	r := RulesFrom(eff)
	var got []string
	for _, p := range r[0].FromAddr {
		got = append(got, p.String())
	}
	slices.Sort(got)
	want := []string{"192.0.2.10/31", "192.0.2.12/31", "198.51.100.9/32", "2001:db8::7/128"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// A pattern with many stars against a label that nearly matches must end at once.
func TestGlobIsLinear(t *testing.T) {
	label := strings.Repeat("a", 63)
	start := time.Now()
	for _, p := range []string{"*a*a*a*a*a*a*a*b"} {
		if glob(p, label) {
			t.Fatalf("%q matched", p)
		}
	}
	if glob("*a*a*a*a*a*a*b", label+"b") != true {
		t.Fatal("positive control: a match is missed")
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Fatalf("took %v", d)
	}
	for _, c := range []struct {
		p, s string
		ok   bool
	}{{"a*b*c", "aXXbYYc", true}, {"a*b*c", "aXXbYY", false}, {"*", "", true}, {"**a", "ba", true}, {"a*", "a", true}, {"ab", "a", false}, {"*ab", "aab", true}, {"*ab*", "xaxab", true}} {
		if glob(c.p, c.s) != c.ok {
			t.Errorf("glob(%q,%q) want %v", c.p, c.s, c.ok)
		}
	}
}
