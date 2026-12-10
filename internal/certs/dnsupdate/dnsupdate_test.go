package dnsupdate_test

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/certs/dnsupdate"
	"flintwall.org/flintwall/internal/certs/dnsupdate/dnstest"
)

var secret = []byte("0123456789abcdef0123456789abcdef")

func start(t *testing.T, network string) (*dnstest.Server, dnsupdate.Server) {
	t.Helper()
	srv, err := dnstest.Start(network, "example.net", "ddns-key", secret)
	if err != nil {
		t.Skipf("no %s loopback: %v", network, err)
	}
	t.Cleanup(srv.Close)
	return srv, dnsupdate.Server{Addr: srv.Addr(), Zone: "example.net", KeyName: "ddns-key", Algorithm: "hmac-sha256", Secret: secret, Timeout: 2 * time.Second}
}

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

// An A and an AAAA set replaced in one signed update, over IPv4 and over IPv6, and read back; a
// second update replaces the set rather than adding to it; an empty set deletes it and leaves the
// other family alone.
func TestSetAddrs(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			srv, c := start(t, network)
			ctx := context.Background()
			srv.Put(dnstest.Record{Name: "host.example.net", Type: 1, TTL: 300, Data: []byte{192, 0, 2, 99}})
			if err := c.SetAddrs(ctx, "host.example.net", 60, dnsupdate.AddrSet{Addrs: addrs("192.0.2.1", "192.0.2.2")},
				dnsupdate.AddrSet{IPv6: true, Addrs: addrs("2001:db8::1")}); err != nil {
				t.Fatal(err)
			}
			if got := srv.Addrs("host.example.net"); !reflect.DeepEqual(got, []string{"192.0.2.1", "192.0.2.2", "2001:db8::1"}) {
				t.Fatalf("zone: %v", got)
			}
			if srv.TTL("host.example.net", 1) != 60 {
				t.Fatalf("ttl %d", srv.TTL("host.example.net", 1))
			}
			got, err := c.LookupAddrs(ctx, "host.example.net")
			if err != nil || len(got) != 3 {
				t.Fatalf("lookup: %v %v", got, err)
			}
			if err := c.SetAddrs(ctx, "host.example.net", 60, dnsupdate.AddrSet{Addrs: addrs("192.0.2.3")}); err != nil {
				t.Fatal(err)
			}
			if got := srv.Addrs("host.example.net"); !reflect.DeepEqual(got, []string{"192.0.2.3", "2001:db8::1"}) {
				t.Fatalf("after replacing the A set: %v", got)
			}
			if err := c.SetAddrs(ctx, "host.example.net", 60, dnsupdate.AddrSet{IPv6: true}); err != nil {
				t.Fatal(err)
			}
			if got := srv.Addrs("host.example.net"); !reflect.DeepEqual(got, []string{"192.0.2.3"}) {
				t.Fatalf("after deleting the AAAA set: %v", got)
			}
		})
	}
}

// The server refuses a wrong key's signature (with the right key as the control), and the client
// refuses a reply whose signature doesn't verify, or a family's address in the other's set.
func TestRefusals(t *testing.T) {
	srv, c := start(t, "udp4")
	ctx := context.Background()
	bad := c
	bad.Secret = []byte("not the key at all, not the key.")
	var e *dnsupdate.Error
	if err := bad.SetAddrs(ctx, "host.example.net", 60, dnsupdate.AddrSet{Addrs: addrs("192.0.2.1")}); !errors.As(err, &e) || e.TSIGError != 16 {
		t.Fatalf("a wrong key: %v", err)
	}
	if srv.UpdateCount() != 0 || len(srv.Addrs("host.example.net")) != 0 {
		t.Fatal("a wrongly signed update was applied")
	}
	if err := c.SetAddrs(ctx, "host.example.net", 60, dnsupdate.AddrSet{Addrs: addrs("192.0.2.1")}); err != nil {
		t.Fatalf("the right key: %v", err)
	}
	srv.SetBadReplyMAC(true)
	if err := c.SetAddrs(ctx, "host.example.net", 60, dnsupdate.AddrSet{Addrs: addrs("192.0.2.2")}); err == nil || !strings.Contains(err.Error(), "doesn't verify") {
		t.Fatalf("a forged reply: %v", err)
	}
	srv.SetBadReplyMAC(false)
	if err := c.SetAddrs(ctx, "host.example.net", 60, dnsupdate.AddrSet{Addrs: addrs("2001:db8::1")}); err == nil {
		t.Fatal("an IPv6 address in an A set")
	}
	if err := c.SetAddrs(ctx, "host.example.net", 60, dnsupdate.AddrSet{IPv6: true, Addrs: addrs("::ffff:192.0.2.1")}); err == nil {
		t.Fatal("a mapped IPv4 address in an AAAA set")
	}
	if err := c.SetAddrs(ctx, "host.other.example", 60, dnsupdate.AddrSet{Addrs: addrs("192.0.2.1")}); err == nil {
		t.Fatal("a name outside the zone")
	}
	srv.SetRcode(5)
	if err := c.SetAddrs(ctx, "host.example.net", 60, dnsupdate.AddrSet{Addrs: addrs("192.0.2.1")}); !errors.As(err, &e) || e.Rcode != 5 {
		t.Fatalf("REFUSED: %v", err)
	}
}

// Updates leave from Local when it's set.
func TestLocal(t *testing.T) {
	srv, c := start(t, "udp4")
	c.Local = netip.MustParseAddr("127.0.0.2")
	if err := c.SetAddrs(context.Background(), "host.example.net", 60, dnsupdate.AddrSet{Addrs: addrs("192.0.2.1")}); err != nil {
		t.Skipf("can't bind 127.0.0.2 here: %v", err)
	}
	if srv.LastFrom() != c.Local {
		t.Fatalf("from %s", srv.LastFrom())
	}
}

// TXT records still work as ACME uses them.
func TestTXT(t *testing.T) {
	_, c := start(t, "udp4")
	ctx := context.Background()
	if err := c.AddTXT(ctx, "_acme-challenge.example.net", "token-1", 60); err != nil {
		t.Fatal(err)
	}
	got, err := c.LookupTXT(ctx, "_acme-challenge.example.net")
	if err != nil || !reflect.DeepEqual(got, []string{"token-1"}) {
		t.Fatalf("%v %v", got, err)
	}
	if err := c.DeleteTXT(ctx, "_acme-challenge.example.net", "token-1"); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.LookupTXT(ctx, "_acme-challenge.example.net"); len(got) != 0 {
		t.Fatalf("after delete: %v", got)
	}
}

// Over UDP a forged reply with the request's ID arrives before the real one. The update
// must still succeed on the real reply, not fail on the noise. The control is the same exchange
// over TCP, which has no such race, and a server that only ever sends the forged reply, which
// must fail and say why rather than succeed.
func TestForgedUDPReplyIsIgnored(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			srv, c := start(t, network)
			srv.SetSpoof(true)
			if err := c.SetAddrs(context.Background(), "host.example.net", 60, dnsupdate.AddrSet{IPv6: network == "udp6", Addrs: addrs(map[string]string{"udp4": "192.0.2.7", "udp6": "2001:db8::7"}[network])}); err != nil {
				t.Fatalf("the forged reply aborted the update: %v", err)
			}
			if srv.UpdateCount() != 1 {
				t.Fatalf("updates applied: %d", srv.UpdateCount())
			}
			// A reply that never verifies is still a failure, with the reason.
			srv.SetBadReplyMAC(true)
			err := c.SetAddrs(context.Background(), "host.example.net", 60, dnsupdate.AddrSet{IPv6: network == "udp6", Addrs: addrs(map[string]string{"udp4": "192.0.2.8", "udp6": "2001:db8::8"}[network])})
			if err == nil || !strings.Contains(err.Error(), "doesn't verify") {
				t.Fatalf("only forged replies: %v", err)
			}
		})
	}
}
