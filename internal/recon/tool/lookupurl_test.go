package tool

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// The DoH URL's host is this box when it is loopback, unspecified, one of the box's own addresses, or
// a name that resolves to any of them, in either family (A-2027). Each is refused with no server and
// accepted past the check with one. The near misses are an address and names that are not the box's,
// which the check lets through (they then fail to connect, which is not E-LOOKUP-5): the same
// request, changed in one thing.
func TestLookupURLRefusesThisBox(t *testing.T) {
	names := map[string][]string{
		"fw.example.test":     {"192.0.2.1"},
		"fw6.example.test":    {"2001:db8::1"},
		"both.example.test":   {"203.0.113.7", "192.0.2.1"},
		"both6.example.test":  {"2001:db8:ffff::53", "2001:db8::1"},
		"local.example.test":  {"127.0.0.1"},
		"local6.example.test": {"::1"},
		"far.example.test":    {"203.0.113.7"},
		"far6.example.test":   {"2001:db8:ffff::53"},
		"dual.example.test":   {"203.0.113.7", "2001:db8:ffff::53"},
	}
	s := New(Options{
		OwnAddrs: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("fe80::1")}, nil
		},
		LookupHost: func(_ context.Context, host string) ([]netip.Addr, error) {
			l, ok := names[host]
			if !ok {
				return nil, fmt.Errorf("no such host %s", host)
			}
			var out []netip.Addr
			for _, a := range l {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		},
	})
	run := func(url string, server bool) error {
		args := map[string]any{"name": "example.test", "protocol": "https", "url": url, "timeout": "200ms"}
		if server {
			args["server"] = "203.0.113.200"
		}
		_, err := s.lookup(context.Background(), nil, args)
		return err
	}
	refused := []string{
		"https://127.0.0.1/dns-query", "https://127.5.5.5:8443/dns-query", "https://[::1]/dns-query", "https://[::ffff:127.0.0.1]/dns-query",
		"https://0.0.0.0/dns-query", "https://[::]/dns-query",
		"https://192.0.2.1/dns-query", "https://192.0.2.1:8443/dns-query", "https://[2001:db8::1]/dns-query", "https://[2001:db8::1]:8443/dns-query",
		"https://[::ffff:192.0.2.1]/dns-query", "https://[fe80::1%25eth0]/dns-query",
		"https://fw.example.test/dns-query", "https://fw6.example.test/dns-query", "https://both.example.test/dns-query", "https://both6.example.test/dns-query",
		"https://local.example.test/dns-query", "https://local6.example.test/dns-query",
	}
	for _, u := range refused {
		if err := run(u, false); err == nil || !strings.Contains(err.Error(), "E-LOOKUP-5") {
			t.Errorf("%s with no server: %v, want E-LOOKUP-5", u, err)
		}
		if err := run(u, true); err != nil && strings.Contains(err.Error(), "E-LOOKUP-5") {
			t.Errorf("%s with a server was still refused: %v", u, err)
		}
	}
	for _, u := range []string{
		"https://203.0.113.53/dns-query", "https://203.0.113.53:8443/dns-query", "https://[2001:db8:ffff::53]/dns-query",
		"https://far.example.test/dns-query", "https://far6.example.test/dns-query", "https://dual.example.test/dns-query",
	} {
		if err := run(u, false); err != nil && strings.Contains(err.Error(), "E-LOOKUP-5") {
			t.Errorf("control %s was refused as this box: %v", u, err)
		}
	}
	// A name that can't be resolved is refused as unresolvable, not let through.
	if err := run("https://nosuch.example.test/dns-query", false); err == nil || !strings.Contains(err.Error(), "can't be resolved") {
		t.Errorf("an unresolvable name: %v", err)
	}
}

// The request goes to an address that was checked, so a name that answers differently the second
// time cannot move it: the checked address is the one the spec carries, in the family asked for.
func TestLookupURLPinsTheCheckedAddress(t *testing.T) {
	s := New(Options{
		OwnAddrs: func() ([]netip.Addr, error) { return nil, nil },
		LookupHost: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8:ffff::53")}, nil
		},
	})
	for _, c := range []struct {
		v6   any
		want string
	}{{nil, "203.0.113.7"}, {false, "203.0.113.7"}, {true, "2001:db8:ffff::53"}} {
		sp := lookupSpec{Proto: "https", URL: "https://far.example.test/dns-query", Host: "far.example.test"}
		args := map[string]any{}
		if c.v6 != nil {
			args["ipv6"] = c.v6
		}
		if err := s.checkLookupURL(context.Background(), &sp, false, args); err != nil || sp.Addr.String() != c.want {
			t.Errorf("ipv6=%v: pinned %v, %v, want %s", c.v6, sp.Addr, err, c.want)
		}
	}
	// With a server given the spec is left as the caller made it.
	sp := lookupSpec{Proto: "https", URL: "https://far.example.test/dns-query", Host: "far.example.test"}
	if err := s.checkLookupURL(context.Background(), &sp, true, nil); err != nil || sp.Addr.IsValid() {
		t.Errorf("with a server: %v %v", sp.Addr, err)
	}
}

// A server given by name is resolved and asked, whatever the url says; before, the name was never
// looked at and the request went to the url's own host. A name that cannot be resolved is the proof it is
// looked at. Controls: a server given by address (either family) is not resolved.
func TestLookupServerNameIsResolvedForHTTPS(t *testing.T) {
	s := New(Options{OwnAddrs: func() ([]netip.Addr, error) { return nil, nil },
		LookupHost: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
		}})
	run := func(server string) error {
		args := map[string]any{"name": "example.test", "protocol": "https", "url": "https://far.example.test/dns-query", "server": server, "timeout": "200ms"}
		_, err := s.lookup(context.Background(), nil, args)
		return err
	}
	if err := run("nosuch-server.invalid"); err == nil || !strings.Contains(err.Error(), "can't be resolved") {
		t.Errorf("a server given by name was not resolved: %v", err)
	}
	for _, a := range []string{"203.0.113.200", "2001:db8:ffff::53"} {
		if err := run(a); err != nil && strings.Contains(err.Error(), "can't be resolved") {
			t.Errorf("control: a server given by address %s was resolved: %v", a, err)
		}
	}
}

// A-4067: the DoH URL's host is refused while the box's own addresses can't be read, in both
// families, where a failed read used to be no addresses and let one of the box's own through. Control:
// the same host with the addresses read and not the box's is let through.
func TestLookupURLFailsClosedWhenTheOwnAddressesCantBeRead(t *testing.T) {
	broken := true
	s := New(Options{
		OwnAddrs: func() ([]netip.Addr, error) {
			if broken {
				return nil, errors.New("netlink: interrupted")
			}
			return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}, nil
		},
		LookupHost: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8:ffff::53")}, nil
		},
	})
	for _, v6 := range []bool{false, true} {
		sp := lookupSpec{Proto: "https", URL: "https://far.example.test/dns-query", Host: "far.example.test"}
		err := s.checkLookupURL(context.Background(), &sp, false, map[string]any{"ipv6": v6})
		if err == nil || !strings.Contains(err.Error(), "E-LOOKUP-5") || !strings.Contains(err.Error(), "interrupted") {
			t.Errorf("ipv6=%v: with the box's addresses unreadable the host was let through: %v", v6, err)
		}
	}
	broken = false
	sp := lookupSpec{Proto: "https", URL: "https://far.example.test/dns-query", Host: "far.example.test"}
	if err := s.checkLookupURL(context.Background(), &sp, false, nil); err != nil {
		t.Errorf("control: a far host with the addresses read was refused: %v", err)
	}
}
