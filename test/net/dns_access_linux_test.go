//go:build linux

package nettest

import (
	"strings"
	"testing"
	"time"
)

// TestDNSComesBackAfterAKill: unbound killed from a shell is drift, and the next pass starts it again
// with no commit, answering on both families. The control is the moment after the kill, when
// nothing answers.
func TestDNSComesBackAfterAKill(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	x := l.b.Begin()
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	x.apply()
	pid := pidRE2.FindString(l.control(t, "status"))
	killUnbound(l.dir)
	if got := dig(t, l.lan.ns, l.lan.gw4, "www.example.com", "A"); got.status != "" {
		t.Fatalf("killed, and something still answered: %s", got.status)
	}
	eventually(t, 70*time.Second, "unbound to be started again", func() bool {
		return dig(t, l.lan.ns, l.lan.gw6, "www.example.com", "A").has("192.0.2.80")
	})
	if got := dig(t, l.lan.ns, l.lan.gw4, "www.example.com", "AAAA"); !got.has("2001:db8::80") {
		t.Errorf("back, and IPv4 doesn't answer: %v", got.records)
	}
	if now := pidRE2.FindString(l.control(t, "status")); now == pid {
		t.Errorf("the same pid %s: it wasn't killed", now)
	}
}

// reportHas says whether a commit's report has a problem of this code.
func reportHas(r *Report, code string) bool {
	return strings.Contains(r.String(), `"code": "`+code+`"`)
}

// TestDNSAccessAgainstTheFirewall is T-DNS-2, on both families, with the firewall on: an access entry
// allowing the LAN zone, with a rule letting the LAN reach the box on DNS, answers, and the commit
// warns of nothing. Without the rule the commit warns W-DNS-6 and the query times out. With the rule
// and the entry refusing, it warns W-DNS-7 and the query is REFUSED. Each read with dig at the client.
func TestDNSAccessAgainstTheFirewall(t *testing.T) {
	l := newDNSLab(t, true)
	l.startUpstream(t, "", "")
	x := l.b.Begin()
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "UP", "interfaces": []string{"up0"}})
	x.Add("/firewall/rule", obj{"from": "self", "to": "UP", "dst-service": []string{"dns"}, "name": "dns-out"})
	rule := x.Add("/firewall/rule", obj{"from": "LAN", "to": "self", "dst-service": []string{"dns"}, "name": "dns-in"})
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	entry := x.Add("/ip/dns/access", obj{"src-type": "zone", "zone": "LAN", "action": "allow"})
	r := x.apply()
	if reportHas(r, "W-DNS-6") || reportHas(r, "W-DNS-7") {
		t.Errorf("consistent, and a warning came:\n%s", r)
	}
	for _, f := range fams {
		if got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A"); !got.has("192.0.2.80") {
			t.Errorf("%s: allowed both ways, no answer: %s %v", f.name, got.status, got.records)
		}
	}
	if st := l.b.Status("/ip/dns/access", entry); st["firewall-state"] != "consistent" {
		t.Errorf("firewall-state: %v", st["firewall-state"])
	}
	// The firewall doesn't let it in.
	x = l.b.Begin()
	x.Del("/firewall/rule", rule)
	r = x.apply()
	if !reportHas(r, "W-DNS-6") {
		t.Errorf("no W-DNS-6 with the firewall closed:\n%s", r)
	}
	for _, f := range fams {
		if got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A"); got.status != "" {
			t.Errorf("%s: the firewall is closed, and an answer came: %s", f.name, got.status)
		}
	}
	// The firewall lets it in, and the entry refuses it.
	x = l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "self", "dst-service": []string{"dns"}, "name": "dns-in"})
	x.Set("/ip/dns/access", entry, obj{"action": "refuse"})
	r = x.apply()
	if !reportHas(r, "W-DNS-7") {
		t.Errorf("no W-DNS-7 with the entry refusing:\n%s", r)
	}
	for _, f := range fams {
		if got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A"); got.status != "REFUSED" {
			t.Errorf("%s: refused by access, got %q", f.name, got.status)
		}
	}
}
