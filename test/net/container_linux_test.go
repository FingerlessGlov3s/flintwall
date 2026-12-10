//go:build linux

package nettest

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

var pktLoss = regexp.MustCompile(`(\d+) packets transmitted, (\d+) packets received`)

// ctPing reports whether every echo request a ping in the container sent came back, reading the
// summary line: busybox exits 0 when any one does.
func ctPing(t testing.TB, out string) bool {
	t.Helper()
	m := pktLoss.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no ping summary in: %s", out)
	}
	return m[1] == m[2] && m[1] != "0"
}

// toolRow is a container of the lab's image, held up with sleep. CAP_NET_RAW is what lets busybox's
// ping open a raw socket in it.
func (l *ctLab) toolRow(name string, extra obj) obj {
	r := obj{"image": l.pinned(ipv4, ctReference), "network": "apps", "command": []string{"/bin/sleep"}, "args": []string{"infinity"},
		"capabilities": []string{"CAP_NET_RAW"}}
	switch name {
	case "t1":
		r["address"], r["address6"] = "192.0.2.10", "2001:db8:1::10"
	case "t2":
		r["address"], r["address6"] = "192.0.2.11", "2001:db8:1::11"
	}
	for k, v := range extra {
		r[k] = v
	}
	return r
}

// pullAndPin pulls the lab's image over the registry row of one family into a candidate and commits it.
func (l *ctLab) pullImage(f family, repoTag string) {
	l.t.Helper()
	x := l.b.Begin()
	code, out := l.pull(x, l.ref(f, repoTag))
	if code != 200 {
		l.t.Fatalf("pull %s: %d %v\n%s", repoTag, code, out, l.b.Log())
	}
	l.t.Logf("pull %s answered: %v", repoTag, out)
	if r := x.commitAcked(); r.Status != "applied" && r.Status != "no-change" {
		l.t.Fatalf("commit after the pull: %s\n%s", r.Status, r.raw)
	}
}

// TestContainerFollowsZoneRules is T-CT-2: container traffic follows the zone rules on both families.
// A probe from the container to a host in another zone is dropped with no rule, and passes once one
// allows it, which is the control. The runtime doesn't touch nftables: the only tables are Flintwall's.
func TestContainerFollowsZoneRules(t *testing.T) {
	l := newCTLab(t)
	l.install("0.13.9")
	ids := l.enable(map[string]obj{"t1": l.toolRow("t1", nil)}, nil)
	l.pullImage(ipv4, ctReference)
	l.t.Logf("image rows: %v", l.b.Rows("/rest/container/image"))
	l.waitState(ids["t1"], "running", 60*time.Second)

	// The WAN host is the probe's target on both families.
	netdump := func() {
		for _, c := range [][]string{{"ip", "-6", "addr"}, {"ip", "-6", "route"}, {"ip", "-6", "neigh"}, {"ip", "route"}} {
			out, err := l.exec(ids["t1"], c...)
			t.Logf("in the container, %v: %v\n%s", c, err, out)
		}
		t.Logf("on the box:\n%s", l.b.NS.IP("-6", "addr", "show", "dev", "ctnet-apps"))
		t.Logf("bridge ports:\n%s", l.b.NS.IP("-d", "link", "show"))
	}
	probe := func(f family) bool {
		out, _ := l.exec(ids["t1"], "ping", "-c", "3", "-i", "0.2", "-W", "1", f.pick(ctWAN4, ctWAN6))
		if f.v == 6 {
			out, _ = l.exec(ids["t1"], "ping", "-6", "-c", "3", "-i", "0.2", "-W", "1", ctWAN6)
		}
		if !pktLoss.MatchString(out) {
			netdump()
		}
		return ctPing(t, out)
	}
	// The container is up with both of its addresses, read in its namespace.
	for _, f := range both {
		if out, err := l.exec(ids["t1"], "ip", f.flag, "-o", "addr", "show", "dev", "eth0"); err != nil || !strings.Contains(out, f.pick("192.0.2.10", "2001:db8:1::10")) {
			t.Fatalf("%s: eth0 in the container: %v\n%s", f.name, err, out)
		}
	}
	for _, f := range both {
		if probe(f) {
			t.Errorf("%s: a container reached the WAN host with no policy from APPS", f.name)
		}
	}
	// No rule from a container, no ruleset of the runtime's: only Flintwall's tables exist.
	tables, _ := l.b.NS.Try("nft", "list", "tables")
	for _, ln := range strings.Split(strings.TrimSpace(tables), "\n") {
		if ln != "" && !strings.HasSuffix(ln, " flintwall") && !strings.HasSuffix(ln, " flintwall-ct") {
			t.Errorf("a table that isn't Flintwall's: %q", ln)
		}
	}
	x := l.b.Begin()
	x.Add("/firewall/policy", obj{"from": "APPS", "to": "WAN", "default-action": "accept"})
	x.commitAcked()
	for _, f := range both {
		eventually(t, 10*time.Second, f.name+": the container reaches the WAN host once a policy allows it", func() bool { return probe(f) })
	}
}
