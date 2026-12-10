package netdev

import (
	"bytes"
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A dual-stack name answers AAAA first. What a tunnel gets has to be of its own family, or the
// kernel refuses the attribute (IPIP, SIT) or builds a tunnel of the wrong kind (GRE).
func TestTunnelHostnamesResolveInTheTunnelsFamily(t *testing.T) {
	const host = "peer.example.net"
	dual := []string{"2001:db8::1", "192.0.2.1"}
	v6only := []string{"2001:db8::2"}
	v4only := []string{"192.0.2.9"}

	build := func(t *testing.T, answers []string, path string, fields map[string]any) (LinksDesired, *Links) {
		t.Helper()
		c := newDNSCache(func(ctxT, string) ([]string, error) { return answers, nil }, func() timeT { return baseTime })
		fields["name"], fields["remote-address"] = "tn0", host
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			b.Put(path, row(t, o[path], "01J00000000000000000000031", fields))
		})
		s := &Links{k: &Kernel{dns: c}, res: c}
		s.Prepare(bg(), e)
		d, err := s.Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		return d.(LinksDesired), s
	}
	one := func(d LinksDesired) LinkSpec {
		if len(d.Links) != 1 {
			t.Fatalf("links: %+v", d.Links)
		}
		return d.Links[0]
	}
	attr := func(l LinkSpec, field string) []byte {
		for _, a := range l.Attrs {
			if a.Field == field {
				return a.Val
			}
		}
		t.Fatalf("no %s attribute on %s", field, l.Name)
		return nil
	}
	want4 := netip.MustParseAddr("192.0.2.1").AsSlice()

	for _, kind := range []struct{ path, name string }{{"/interface/ipip", "ipip"}, {"/interface/sit", "sit"}} {
		t.Run(kind.name, func(t *testing.T) {
			l := one(first(build(t, dual, kind.path, map[string]any{})))
			if l.Waiting != "" || !bytes.Equal(attr(l, "remote-address"), want4) {
				t.Errorf("dual-stack name: waiting %q, remote %v, want %v", l.Waiting, attr(l, "remote-address"), want4)
			}
			// A name with no A record can't be used, and says so.
			l = one(first(build(t, v6only, kind.path, map[string]any{})))
			if l.Waiting == "" {
				t.Errorf("an AAAA-only name was used for an IPv4 tunnel: %+v", l)
			}
		})
	}

	t.Run("gre follows the local address", func(t *testing.T) {
		l := one(first(build(t, dual, "/interface/gre", map[string]any{"local-address": "192.0.2.5"})))
		if l.Kind != "gre" || l.Waiting != "" {
			t.Errorf("IPv4 local: kind %q waiting %q", l.Kind, l.Waiting)
		}
		l = one(first(build(t, dual, "/interface/gre", map[string]any{"local-address": "2001:db8::5"})))
		if l.Kind != "ip6gre" || l.Waiting != "" {
			t.Errorf("IPv6 local: kind %q waiting %q", l.Kind, l.Waiting)
		}
		l = one(first(build(t, v4only, "/interface/gre", map[string]any{"local-address": "2001:db8::5"})))
		if l.Waiting == "" {
			t.Errorf("an A-only name was used for an IPv6 tunnel: %+v", l)
		}
		// No local address: IPv4 if the name has it. A name that only has AAAA waits, as an IPv6
		// tunnel with no local address sends nothing (A-1740); with one it's made, above.
		if l = one(first(build(t, dual, "/interface/gre", map[string]any{}))); l.Kind != "gre" || l.Waiting != "" {
			t.Errorf("no local, dual-stack: kind %q waiting %q", l.Kind, l.Waiting)
		}
		if l = one(first(build(t, v6only, "/interface/gre", map[string]any{}))); l.Waiting != "an IPv6 tunnel needs a local-address: "+host+" has only an IPv6 address" {
			t.Errorf("no local, AAAA only: kind %q waiting %q, wanted it to wait for a local-address", l.Kind, l.Waiting)
		}
		if l = one(first(build(t, v6only, "/interface/gre", map[string]any{"local-address": "2001:db8::5"}))); l.Kind != "ip6gre" || l.Waiting != "" {
			t.Errorf("AAAA only with a local address: kind %q waiting %q", l.Kind, l.Waiting)
		}
	})
}

func first(d LinksDesired, _ *Links) LinksDesired { return d }

func TestDNSCacheFamilies(t *testing.T) {
	answers := []string{"2001:db8::1", "192.0.2.1"}
	c := newDNSCache(func(ctxT, string) ([]string, error) { return answers, nil }, func() timeT { return baseTime })
	c.ResolveFamily(bg(), "h", fam4)
	c.ResolveFamily(bg(), "h", fam6)
	c.Resolve(bg(), "h")
	if a, _ := c.AddrFamily("h", fam4); a != "192.0.2.1" {
		t.Errorf("A: %q", a)
	}
	if a, _ := c.AddrFamily("h", fam6); a != "2001:db8::1" {
		t.Errorf("AAAA: %q", a)
	}
	if a, _ := c.Addr("h"); a != "2001:db8::1" {
		t.Errorf("any keeps the first answer: %q", a)
	}
	answers = []string{"2001:db8::1"}
	c.ResolveFamily(bg(), "h", fam4)
	if e := c.entryFamily("h", fam4); e.Err != "no IPv4 (A) answer" {
		t.Errorf("the missing family isn't named: %q", e.Err)
	}
	if a, _ := c.AddrFamily("h", fam4); a != "192.0.2.1" {
		t.Errorf("the last good address was dropped: %q", a)
	}
}
