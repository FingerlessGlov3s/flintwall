//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// T-DHCP6-4's failures, on IPv6. The server goes: renew-failed at T1 and rebinding at T2 are
// logged, the pool says its delegation is unusable while rebinding, and at the end of the valid
// lifetime prefix-expired is logged and the LAN's /64 and the null route go, while the ULA stays.
// Then a cold start, the core and dhcpcd both killed, with the ISP's prefix changed while they were
// down: the stored prefix is still the LAN's when the box comes up, before dhcpcd hears back, and
// when the new one comes the stored one is deprecated, as on a reconnect (RFC 9096, A-104).
func TestDHCPv6RenewFailureAndColdStart(t *testing.T) {
	l := newPDLab(t, false, keaOpts{pdPrefix: "2001:db8:a00::", pdPoolLen: 40, delegatedLen: 56, preferred: 40, valid: 80, renew: 20, rebind: 32})
	first := l.waitPrefix(t, "2001:db8:a00:", 30*time.Second)
	l.waitLAN(t, []string{"2001:db8:a00:1::1/64", "fd00:db8:9:1::1/64"}, nil)
	l.stopK()
	until(t, 40*time.Second, "renew-failed", func() (bool, string) { return hasLog(l.b, "event=renew-failed", "prefix="+first), tail(l.b.Log(), 10) })
	until(t, 30*time.Second, "rebinding", func() (bool, string) { return hasLog(l.b, "event=rebinding", "prefix="+first), "" })
	until(t, 5*time.Second, "the pool unusable", func() (bool, string) {
		p := l.b.Status("/ipv6/pool", "isp")
		return p["state"] == "delegation-unusable", fmt.Sprint(p)
	})
	until(t, 70*time.Second, "prefix-expired", func() (bool, string) { return hasLog(l.b, "event=prefix-expired", "prefix="+first), "" })
	l.waitLAN(t, []string{"fd00:db8:9:1::1/64"}, []string{"2001:db8:a00:1::1/64"})
	if l.b.NS.hasUnreachable(first) {
		t.Errorf("the null route outlived its delegation:\n%s", l.b.NS.routeDump())
	}
	if p := l.b.Status("/ipv6/pool", "isp"); p["state"] != "waiting-for-delegation" || fmt.Sprint(p["actual-prefix"]) != "<nil>" && p["actual-prefix"] != "" {
		t.Errorf("the pool after expiry: %v", p)
	}
	if h := l.b.Rows("/rest/ipv6/dhcp-client/prefix-history"); len(h) != 1 || h[0]["end-reason"] != "expired, couldn't renew" {
		t.Errorf("prefix history: %v", h)
	}

	// Back, then a cold start with the ISP's prefix changed while the box was down.
	l.stopK = l.kea(t, l.kopts)
	again := l.waitPrefix(t, "2001:db8:a00:", 60*time.Second)
	l.waitLAN(t, []string{"2001:db8:a00:1::1/64"}, nil)
	l.b.Kill()
	l.killDhcpcd(t)
	l.stopK()
	os.Remove(filepath.Join(l.dir, "srv", "kea", "leases6.csv"))
	k := l.kopts
	k.pdPrefix = "2001:db8:b00::"
	l.b.Start()
	// Nothing answers yet: the stored delegation is still the LAN's.
	if st := l.status(t); st["prefix"] != again {
		t.Errorf("after a cold start the stored delegation should be shown: %v", st)
	}
	l.waitLAN(t, []string{"2001:db8:a00:1::1/64"}, nil)
	l.stopK = l.kea(t, k)
	second := l.waitPrefix(t, "2001:db8:b00:", 60*time.Second)
	l.waitLAN(t, []string{"2001:db8:b00:1::1/64", "fd00:db8:9:1::1/64", "2001:db8:a00:1::1/64"}, nil)
	l.wantDeprecated(t, "2001:db8:a00:1::1/64")
	if p := l.b.Status("/ipv6/pool", "isp"); p["actual-prefix"] != second || !strings.Contains(fmt.Sprint(p["previous-prefix"]), again+" until ") {
		t.Errorf("the prefix stored before the cold start should be deprecated: %v", p)
	}
	if !hasLog(l.b, "event=prefix-changed", "old="+again, "new="+second) {
		t.Errorf("no prefix-changed after the cold start:\n%s", tail(l.b.Log(), 20))
	}
}

// delegation-min-length and delegation-max-length of /ipv6/dhcp-client (A-2371, A-2372), IPv6 alone (a
// delegation has no IPv4 form). The server delegates a /56 each time. A row on the defaults (48 to 64)
// is the control, which takes it. A minimum of 60 (a /56 is shorter than that) and a maximum of 52 (a
// /56 is longer) each refuse it, and a row of 56 to 56 takes it, so the edge is read from both sides.
// Read from the kernel (the LAN's /64 cut from the delegation is on lan0 or it isn't) and from the
// pool's status, with the client's own refused list saying why.
func TestDHCPv6ClientDelegationLengths(t *testing.T) {
	const lan = "2001:db8:a00:1::1/64"
	for _, c := range []struct {
		name   string
		extra  obj
		taken  bool
		reason string
	}{
		{"defaults", nil, true, ""},
		{"min-60", obj{"delegation-min-length": 60}, false, "outside /60 to /64"},
		{"max-52", obj{"delegation-max-length": 52}, false, "outside /48 to /52"},
		{"exactly-56", obj{"delegation-min-length": 56, "delegation-max-length": 56}, true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newPDLabRow(t, false, keaOpts{pdPrefix: "2001:db8:a00::", pdPoolLen: 40, delegatedLen: 56, preferred: 600, valid: 1200, renew: 300, rebind: 480}, c.extra)
			if c.taken {
				if got := l.waitPrefix(t, "2001:db8:a00:", 30*time.Second); got != "2001:db8:a00::/56" {
					t.Fatalf("the /56 should be taken: %s", got)
				}
				l.waitLAN(t, []string{lan}, nil)
				return
			}
			until(t, 30*time.Second, "the refusal in the client's status", func() (bool, string) {
				st := l.status(t)
				return strings.Contains(fmt.Sprint(st["refused"]), c.reason), fmt.Sprint(st) + "\n" + tail(l.b.Log(), 15)
			})
			// The refusal has to hold, not just be said: nothing is cut from it, and it's not in the pool.
			time.Sleep(5 * time.Second)
			if p := fmt.Sprint(l.status(t)["prefix"]); strings.HasPrefix(p, "2001:db8:a00:") {
				t.Errorf("a /56 outside the lengths was taken: %s", p)
			}
			if _, ok := l.lanAddrs()[lan]; ok {
				t.Errorf("the LAN got %s from a delegation that was refused", lan)
			}
			if pool := l.b.Status("/ipv6/pool", "isp"); pool["state"] == "delegated" {
				t.Errorf("the pool holds a refused delegation: %v", pool)
			}
		})
	}
}
