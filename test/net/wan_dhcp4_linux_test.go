//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// defaultVia reads the gateway of the IPv4 default route in main, if there is one.
func dhcpDefaultVia(n *NS) string {
	for _, r := range n.routes(ipv4, "main") {
		if r["dst"] == "default" {
			return fmt.Sprint(r["gateway"])
		}
	}
	return ""
}

func schemaDuration(s string) (time.Duration, error) {
	d, err := schema.ParseDuration(s)
	return time.Duration(d), err
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func hasLog(b *Box, words ...string) bool {
	for _, line := range strings.Split(b.Log(), "\n") {
		ok := true
		for _, w := range words {
			if !strings.Contains(line, w) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// T-DHCP-3. A lease is logged when issued, and its address, with what's left of the lease as its
// lifetimes, and its default route are in the kernel. A renewal at T1 writes the lifetimes again,
// read from the kernel as the positive control for what follows. The server stops: renew-failed
// at T1, rebinding at T2 and lease-expired at the end are logged at those times, the address and
// route go from the kernel, and the client keeps searching. The server comes back with another
// range: the new lease is logged with how long it was down, and its address and route are in the
// kernel. The lease history shows both leases, the same across a restart of the core, which leaves
// dhcpcd and the address alone and releases nothing. IPv4 only: DHCPv6 is T-DHCP6-4.
func TestDHCPv4LeaseLifecycle(t *testing.T) {
	l := newDHCPLab(t, false)
	stopSrv := l.dnsmasq(t, "192.0.2.100", "192.0.2.110")
	l.b.Start()
	id, _ := l.b.One("/ip/dhcp-client", obj{"interface": "wan0"})

	var first kaddr
	until(t, 30*time.Second, "a lease's address on wan0", func() (bool, string) {
		a, ok := l.b.NS.addrStarting("wan0", "192.0.2.1")
		first = a
		return ok, fmt.Sprint(l.b.NS.addrsJSON("wan0"))
	})
	if first.Prefixlen != 24 || lifeSecs(first.Valid) <= 0 || lifeSecs(first.Valid) > 120 {
		t.Errorf("the address should be a /24 with the lease's 2 minutes as its lifetime: %+v", first)
	}
	until(t, 10*time.Second, "the default route", func() (bool, string) {
		return dhcpDefaultVia(l.b.NS) == "192.0.2.1", l.b.NS.routeDump()
	})
	st := l.b.Status("/ip/dhcp-client", id)
	if st["status"] != "bound" || st["address"] != first.Local+"/24" || st["dhcp-server"] != "192.0.2.1" || st["gateway"] != "192.0.2.1" ||
		st["primary-dns"] != "192.0.2.53" || st["secondary-dns"] != "192.0.2.54" {
		t.Errorf("status: %v", st)
	}
	if opts := fmt.Sprint(st["options"]); !strings.Contains(opts, "6 domain_name_servers raw=c0000235c0000236") || !strings.Contains(opts, "51 dhcp_lease_time raw=00000078") {
		t.Errorf("options should show option 6 and 51 raw, from the lease the server sent: %s", opts)
	}
	if !hasLog(l.b, "event=lease-acquired", "address="+first.Local) {
		t.Errorf("no lease-acquired in the log:\n%s", l.b.Log())
	}

	// The renewal at T1, the control: the lifetime is written again.
	until(t, 75*time.Second, "a renewal at T1", func() (bool, string) {
		a, _ := l.b.NS.addrStarting("wan0", first.Local)
		st := l.b.Status("/ip/dhcp-client", id)
		return st["last-renew"] != "" && st["last-renew"] != nil && lifeSecs(a.Valid) > 100, fmt.Sprint(st, a)
	})
	if hasLog(l.b, "event=renew-failed") {
		t.Errorf("a renewal that worked was logged as failed")
	}

	// The server stops.
	// When each should come is what the lease says now: a renewal gives T1 and T2 from its time.
	st = l.b.Status("/ip/dhcp-client", id)
	renewAt, _ := time.Parse(time.RFC3339, fmt.Sprint(st["renew-at"]))
	rebindAt, _ := time.Parse(time.RFC3339, fmt.Sprint(st["rebind-at"]))
	// The time left is a number of seconds (the typed status), not a duration word.
	expires := time.Duration(num(st["expires-after"])) * time.Second
	endAt := time.Now().Add(expires)
	stopSrv()
	near := func(what string, want time.Time, slack time.Duration) {
		t.Helper()
		if d := time.Since(want); d < -2*time.Second || d > slack {
			t.Errorf("%s came %s from when the lease said, %s", what, d.Round(time.Second), want.Format(time.RFC3339))
		}
	}
	until(t, 70*time.Second, "renew-failed", func() (bool, string) { return hasLog(l.b, "event=renew-failed"), tail(l.b.Log(), 30) })
	near("renew-failed", renewAt, 8*time.Second)
	until(t, 50*time.Second, "rebinding", func() (bool, string) { return hasLog(l.b, "event=rebinding"), "" })
	near("rebinding", rebindAt, 3*time.Second)
	if st := l.b.Status("/ip/dhcp-client", id); st["status"] != "rebinding" {
		t.Errorf("status while rebinding: %v", st["status"])
	}
	until(t, 30*time.Second, "lease-expired", func() (bool, string) { return hasLog(l.b, "event=lease-expired"), "" })
	near("lease-expired", endAt, 3*time.Second)
	until(t, 10*time.Second, "the address and route gone", func() (bool, string) {
		_, there := l.b.NS.addrStarting("wan0", first.Local)
		return !there && dhcpDefaultVia(l.b.NS) == "", l.b.NS.routeDump()
	})
	if st := l.b.Status("/ip/dhcp-client", id); st["status"] != "searching" {
		t.Errorf("status after expiry: %v", st["status"])
	}

	// Back, with another range.
	down := time.Now()
	l.dnsmasq(t, "192.0.2.200", "192.0.2.210")
	var second kaddr
	until(t, 90*time.Second, "a new lease", func() (bool, string) {
		a, ok := l.b.NS.addrStarting("wan0", "192.0.2.2")
		second = a
		return ok, fmt.Sprint(l.b.NS.addrsJSON("wan0"))
	})
	until(t, 10*time.Second, "the default route again", func() (bool, string) { return dhcpDefaultVia(l.b.NS) == "192.0.2.1", l.b.NS.routeDump() })
	if !hasLog(l.b, "event=lease-acquired", "address="+second.Local, "down-for=") {
		t.Errorf("the new lease isn't logged with how long it was down:\n%s", l.b.Log())
	}
	_ = down

	history := func() []obj { return l.b.Rows("/rest/ip/dhcp-client/lease-history") }
	h := history()
	if len(h) != 2 || h[0]["address"] != first.Local+"/24" || h[0]["end-reason"] != "expired, couldn't renew" || h[0]["ended"] == "" ||
		h[1]["address"] != second.Local+"/24" || h[1]["ended"] != "" || h[1]["down-before"] == "0s" {
		t.Errorf("lease history: %v", h)
	}
	if h0 := h[0]; fmt.Sprint(h0["renewals"]) != "1" {
		t.Errorf("the first lease renewed once: %v", h0)
	}

	// A restart of the core: the history stays, and dhcpcd and the address are left alone.
	before := l.b.NS.addrsJSON("wan0")
	l.b.Stop()
	l.b.Start()
	if h2 := history(); fmt.Sprint(h2) != fmt.Sprint(h) {
		t.Errorf("the history changed across a restart:\nbefore %v\nafter  %v", h, h2)
	}
	if _, ok := l.b.NS.addrStarting("wan0", second.Local); !ok {
		t.Errorf("the address went with the restart: before %v, after %v", before, l.b.NS.addrsJSON("wan0"))
	}
	if strings.Contains(l.serverLog(), "DHCPRELEASE") {
		t.Errorf("something released a lease:\n%s", l.serverLog())
	}
}
