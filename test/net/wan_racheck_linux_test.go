//go:build linux

package nettest

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// T-RA-CHECK (CHECK-RA-1, A-1750). A default learned from router advertisements, health-checked. With
// ra-default-check on wan0's settings the kernel's own default is off (accept_ra_defrtr 0, no proto
// ra route), and Flintwall keeps ::/0 by the advertising router's link-local address, read from the
// kernel's main table: the check's target goes silent and the default goes, answers again and it comes
// back; the router leaves cleanly (a last RA with a lifetime of 0) and it goes at once; the router
// stops with no word and it goes when the advertised lifetime runs out, not before. The control is the
// same interface with no ra-default-check: the kernel's own default, which stays with the target
// silent, as nothing can take it out. IPv6 only: IPv4 has no router advertisements.
func TestRADefaultCheck(t *testing.T) {
	b := newBox(t, "fw")
	up := newISP(t, b)
	up.ns.IP("-6", "addr", "add", "2001:db8:fa::250/128", "dev", "lo")
	b.Start()
	up.start()
	gw := linkLocal(t, up.ns, "u0")
	x := b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:ffff::2/64", "interface": "wan0", "no-dad": true})
	chk := x.Add("/routing/check", obj{"name": "far", "target": "2001:db8:fa::250", "gateway": gw, "source-interface": "wan0",
		"interval": "1s", "timeout": "500ms", "fail-threshold": 2, "recover-threshold": 2})
	set := x.Add("/ipv6/settings/interface", obj{"interface": "wan0", "accept-ra": "2", "ra-default-check": chk})
	x.Commit()
	dflt := func() string {
		out, _ := b.NS.Try("ip", "-6", "route", "show", "default")
		return strings.TrimSpace(out)
	}
	ours := func() bool {
		d := dflt()
		return strings.Contains(d, "via "+gw+" dev wan0") && !strings.Contains(d, "proto ra")
	}
	show := func() string {
		return fmt.Sprintf("default %q; check %v; settings %v", dflt(), b.Status("/routing/check", chk)["state"], b.Status("/ipv6/settings/interface", set)["ra-default-router"])
	}
	until(t, 30*time.Second, "the checked default by the advertising router", func() (bool, string) { return ours(), show() })
	if v, _ := b.NS.Try("sysctl", "-n", "net.ipv6.conf.wan0.accept_ra_defrtr"); strings.TrimSpace(v) != "0" {
		t.Errorf("accept_ra_defrtr is %q with ra-default-check", v)
	}
	if st := fmt.Sprint(b.Status("/ipv6/settings/interface", set)["ra-default-router"]); !strings.Contains(st, gw) || !strings.Contains(st, "router lifetime 30m0s") {
		t.Errorf("ra-default-router: %q", st)
	}

	// ra-default-distance: the kernel metric is distance*1000 plus a rank (docs/spec/settings/routing.md, Distance
	// to metric), so a distance of 77 is a metric from 77000 to 77999 and the default 1 is 1000 to 1999.
	metricOf := func() string {
		if m := regexp.MustCompile(`metric (\d+)`).FindStringSubmatch(dflt()); m != nil {
			return m[1]
		}
		return ""
	}
	if m := metricOf(); len(m) != 4 || m[0] != '1' {
		t.Errorf("ra-default-distance at its default of 1: the kernel's metric is %q, not 1000 to 1999", m)
	}
	x = b.Begin()
	x.Set("/ipv6/settings/interface", set, obj{"ra-default-distance": 77})
	x.Commit()
	until(t, 20*time.Second, "ra-default-distance 77: the metric is 77000 to 77999", func() (bool, string) {
		m := metricOf()
		return len(m) == 5 && strings.HasPrefix(m, "77"), show()
	})
	x = b.Begin()
	x.Set("/ipv6/settings/interface", set, obj{"ra-default-distance": nil})
	x.Commit()
	until(t, 20*time.Second, "ra-default-distance back to 1", func() (bool, string) { m := metricOf(); return len(m) == 4 && m[0] == '1' && ours(), show() })

	// The target silent: the check takes the default out, with advertisements still coming.
	nftOn(t, up.ns, "table ip6 silent {\n\tchain pre {\n\t\ttype filter hook prerouting priority -300;\n\t\tip6 daddr 2001:db8:fa::250 drop\n\t}\n}\n")
	until(t, 20*time.Second, "the target silent: the default withdrawn", func() (bool, string) { return dflt() == "", show() })
	if st := fmt.Sprint(b.Status("/ipv6/settings/interface", set)["ra-default-router"]); !strings.Contains(st, gw) {
		t.Errorf("the router is still advertising, and status says %q", st)
	}
	up.ns.Try("nft", "delete", "table", "ip6", "silent")
	until(t, 20*time.Second, "the target back: the default back", func() (bool, string) { return ours(), show() })

	// The router leaves cleanly: its last RA has a lifetime of 0, and the default goes at once.
	up.stop()
	gone := time.Now()
	until(t, 5*time.Second, "a lifetime of 0: the default gone", func() (bool, string) { return dflt() == "", show() })
	t.Logf("a lifetime of 0: gone after %s", time.Since(gone).Round(100*time.Millisecond))
	up.start()
	until(t, 30*time.Second, "the router back: the default back", func() (bool, string) { return ours(), show() })

	// The router stops with no word, after advertising a 12 s lifetime: the default stays until that
	// runs out from its last RA, and goes then.
	os.WriteFile(up.conf, []byte("interface u0 {\n\tAdvSendAdvert on;\n\tMinRtrAdvInterval 3;\n\tMaxRtrAdvInterval 4;\n\tAdvDefaultLifetime 12;\n\tprefix 2001:db8:ffff::/64 { AdvAutonomous off; };\n};\n"), 0o644)
	up.stop()
	up.start()
	until(t, 30*time.Second, "a 12 s lifetime heard", func() (bool, string) {
		return strings.Contains(fmt.Sprint(b.Status("/ipv6/settings/interface", set)["ra-default-router"]), "router lifetime 12s") && ours(), show()
	})
	up.cmd.Process.Kill()
	up.cmd.Wait()
	up.cmd = nil
	killed := time.Now()
	time.Sleep(5 * time.Second)
	if !ours() {
		t.Errorf("the default went before its lifetime ran out, %s after the last RA could have come: %s", time.Since(killed).Round(time.Second), show())
	}
	until(t, 20*time.Second, "the lifetime run out: the default gone", func() (bool, string) { return dflt() == "", show() })
	t.Logf("silent router: the default gone %s after it stopped", time.Since(killed).Round(time.Second))

	// The control: no ra-default-check. The kernel's own default, which a silent target doesn't move.
	os.WriteFile(up.conf, []byte("interface u0 {\n\tAdvSendAdvert on;\n\tMinRtrAdvInterval 3;\n\tMaxRtrAdvInterval 4;\n\tAdvDefaultLifetime 1800;\n\tRemoveAdvOnExit on;\n\tprefix 2001:db8:ffff::/64 { AdvAutonomous off; };\n};\n"), 0o644)
	up.start()
	x = b.Begin()
	x.Set("/ipv6/settings/interface", set, obj{"ra-default-check": nil})
	x.Commit()
	until(t, 30*time.Second, "the control: the kernel's own default", func() (bool, string) {
		return strings.Contains(dflt(), "proto ra"), show()
	})
	nftOn(t, up.ns, "table ip6 silent {\n\tchain pre {\n\t\ttype filter hook prerouting priority -300;\n\t\tip6 daddr 2001:db8:fa::250 drop\n\t}\n}\n")
	time.Sleep(8 * time.Second)
	if !strings.Contains(dflt(), "proto ra") {
		t.Errorf("the control: the kernel's own default went with the target silent, so the withdrawal above can't be told from it: %s", show())
	}
}
