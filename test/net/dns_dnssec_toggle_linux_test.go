//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// DNS-DNSSEC-TOGGLE-1: turning the trust anchors on and then off, then replacing the certificate, must
// leave unbound serving DoT with the new certificate once the plan has applied. The test reads the
// resolver's start time and syslog before the first query, and polls for how long the first answer takes,
// so a restart that had not finished is told apart from a resolver that never serves. The control run
// skips the toggle and must answer at once.
func TestDNSDNSSECToggleThenCertificate(t *testing.T) {
	// off says how DNSSEC goes back off: false is the setting's value as the lab's base has it; nil
	// removes the row, which is the default, and the default is on. The nil run is the cause found for
	// the first report: with validation on and no root reachable the resolver accepts the TLS connection
	// and never answers, so it is the expected stall, and its modules line says why.
	for _, c := range []struct {
		name   string
		toggle bool
		off    any
	}{{"no-toggle", false, nil}, {"off-false", true, false}, {"off-nil", true, nil}} {
		toggle, off := c.toggle, c.off
		t.Run(c.name, func(t *testing.T) {
			l := newDNSLab(t, false)
			l.startUpstream(t, "", "")
			dir := tmpdir(t)
			ca, caKey := testCA(t, dir, "DNS Toggle Test CA")
			crt, key := testLeaf(t, dir, "dns-svc", ca, caKey, fmt.Sprintf("DNS:dns.example.org,IP:%s,IP:%s", l.lan.gw4, l.lan.gw6), 30)
			x := l.b.Begin()
			x.Add("/system/certificate", obj{"name": "dns-svc", "source": "imported", "certificate": read(t, crt), "private-key": read(t, key)})
			x.Set("/ip/dns", "", l.base(l.up.addr4, obj{"service-certificate": "dns-svc", "dot-server": true}))
			l.allowLAN(x)
			x.apply()
			for _, f := range fams {
				if out, ok := kdig(t, l.lan.ns, "tls", ca, "dns.example.org", l.lan.gw(f), "853"); !ok || out != "192.0.2.80" {
					t.Fatalf("DoT before the toggle over %s: %q", f.name, out)
				}
			}
			if toggle {
				x = l.b.Begin()
				x.Set("/ip/dns", "", obj{"dnssec": true})
				x.apply()
				t.Logf("after dnssec on: %s", l.control(t, "status"))
				x = l.b.Begin()
				x.Set("/ip/dns", "", obj{"dnssec": off})
				x.apply()
				st := l.control(t, "status")
				t.Logf("after dnssec off: %s", st)
				if hasValidator := strings.Contains(st, "validator"); hasValidator != (off == nil) {
					t.Errorf("modules line %q: validator present %v, want %v", st, hasValidator, off == nil)
				}
			}
			crt2, key2 := testLeaf(t, dir, "dns-svc2", ca, caKey, fmt.Sprintf("DNS:dns2.example.org,IP:%s,IP:%s", l.lan.gw4, l.lan.gw6), 30)
			before := pidRE2.FindString(l.control(t, "status"))
			x = l.b.Begin()
			x.Set("/system/certificate", "dns-svc", obj{"certificate": read(t, crt2), "private-key": read(t, key2)})
			applied := time.Now()
			x.apply()
			t.Logf("certificate plan applied in %v", time.Since(applied).Round(time.Millisecond))
			st, _ := l.b.NS.Try("sh", "-c", "date +%T.%N; for p in $(pgrep -f 'unbound -c "+l.dir+"'); do echo pid $p; ps -o pid,etime,args | grep \"^ *$p \"; done; tail -n 40 /var/log/messages 2>/dev/null | grep -i unbound")
			t.Logf("resolver before the first DoT query:\n%s", st)
			t.Logf("pid before %s", before)
			if off == nil && toggle {
				// The default is on: the stall is the product doing what the setting says, and is not waited out.
				if o, ok := kdig(t, l.lan.ns, "tls", ca, "dns2.example.org", l.lan.gw4, "853"); ok && o == "192.0.2.80" {
					t.Errorf("DoT answered with validation on and no root reachable: %q", o)
				}
				return
			}
			for _, f := range fams {
				start := time.Now()
				var ok bool
				var out string
				for time.Since(start) < 30*time.Second {
					if out, ok = kdig(t, l.lan.ns, "tls", ca, "dns2.example.org", l.lan.gw(f), "853"); ok && out == "192.0.2.80" {
						break
					}
					time.Sleep(500 * time.Millisecond)
				}
				t.Logf("%s: first DoT answer after %v: %q", f.name, time.Since(start).Round(10*time.Millisecond), out)
				if !ok || out != "192.0.2.80" {
					t.Errorf("DoT over %s never answered with the new certificate: %q", f.name, out)
				}
				// A client with the old certificate's name must now be refused: the positive control for the new certificate.
				if o, ok := kdig(t, l.lan.ns, "tls", ca, "dns.example.org", l.lan.gw(f), "853"); ok && strings.Contains(o, "192.0.2.80") {
					t.Errorf("DoT over %s still serves the old certificate's name: %s", f.name, o)
				}
			}
			end, _ := l.b.NS.Try("sh", "-c", "tail -n 60 /var/log/messages 2>/dev/null | grep -i unbound; ls /var/log | head")
			t.Logf("log after:\n%s", end)
		})
	}
}
