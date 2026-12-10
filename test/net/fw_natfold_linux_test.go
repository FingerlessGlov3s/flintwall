//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
)

// A-819: a run of port forwards on an interface, protocols and ports alone is one verdict map in
// nat_pre and one on their labels for their companions (A-820). Each forward still reaches its own target and port,
// the first of two rows for one port wins, a forward with no companion lets nothing in though its
// target has one from another forward, and nothing else is opened: a port no row forwards, and a
// target reached directly. Then a forward in the middle is removed, and only it stops. The kernel's
// table is read to show the maps were made, or this would pass with the fold taken out.
func TestForwardsFoldedIntoMaps(t *testing.T) {
	l := newAliasLab(t)
	// Each target port answers with its own word, so a forward to the wrong port shows
	ports := []int{31001, 31002, 31003, 31004, 31005, 31009}
	for _, p := range ports {
		serveMany(t, l.lan.ns, fmt.Sprintf("p%d", p), []string{l.lan.addr4, l.lan.addr6}, []int{p}, nil)
	}
	x := l.b.Begin()
	ids := map[string]string{}
	for _, f := range fams {
		for i := 1; i <= 5; i++ {
			name := fmt.Sprintf("fwd%d-%s", i, f.name)
			ids[name] = x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"},
				"dst-port": []string{fmt.Sprint(8080 + i)}, "to-addresses": l.lan.addr(f), "to-ports": fmt.Sprint(31000 + i), "companion-accept": true, "name": name})
		}
		// A forward to the same host as fwd2, with no companion: nothing lets it in
		x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"},
			"dst-port": []string{"8086"}, "to-addresses": l.lan.addr(f), "to-ports": "31002", "name": "no-companion-" + f.name})
		// A later row holding 8081 and 8082, which the first two take ahead of it, and 8087, which no
		// row before it holds. (One with exactly fwd1's match is refused, E-FW-21.)
		x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"},
			"dst-port": []string{"8081-8082", "8087"}, "to-addresses": l.lan.addr(f), "to-ports": "31009", "companion-accept": true, "name": "overlapping-" + f.name})
	}
	x.Commit()
	table := l.b.NS.Run("nft", "list", "table", "inet", "flintwall")
	natPre := l.b.NS.Run("nft", "list", "chain", "inet", "flintwall", "nat_pre")
	if strings.Count(natPre, "vmap {") != 1 || !strings.Contains(natPre, "goto nr_") || strings.Contains(natPre, "dnat ") {
		t.Errorf("nat_pre isn't one map of the forwards:\n%s", natPre)
	}
	// The companions are one map on the label each forward's translation set (A-820)
	if !strings.Contains(table, "ct status dnat ct label vmap {") || !strings.Contains(table, "jump nc_") || !strings.Contains(table, "ct label set ") {
		t.Errorf("no companion map on the forwards' labels in the table:\n%s", table)
	}
	for _, f := range fams {
		for i := 1; i <= 5; i++ {
			wantAnswer(t, l.wan.ns, "tcp", joinPort(l.wan.gw(f), 8080+i), fmt.Sprintf("p%d", 31000+i), fmt.Sprintf("forward %d, %s", i, f.name))
		}
		wantAnswer(t, l.wan.ns, "tcp", joinPort(l.wan.gw(f), 8087), "p31009", "a later row's port no earlier row holds, "+f.name)
		wantNoAnswer(t, l.wan.ns, "tcp", joinPort(l.wan.gw(f), 8086), "a forward with no companion, to a host another forward's companion lets in, "+f.name)
		wantNoAnswer(t, l.wan.ns, "tcp", joinPort(l.wan.gw(f), 8090), "a port no row forwards, "+f.name)
		wantNoAnswer(t, l.wan.ns, "tcp", joinPort(l.lan.addr(f), 31001), "the first target reached directly, "+f.name)
	}
	// One in the middle removed: it stops, and the others carry on
	y := l.b.Begin()
	for _, f := range fams {
		y.Del("/firewall/nat", ids["fwd3-"+f.name])
	}
	y.Commit()
	for _, f := range fams {
		wantNoAnswer(t, l.wan.ns, "tcp", joinPort(l.wan.gw(f), 8083), "a forward removed from the map, "+f.name)
		for _, i := range []int{1, 2, 4, 5} {
			wantAnswer(t, l.wan.ns, "tcp", joinPort(l.wan.gw(f), 8080+i), fmt.Sprintf("p%d", 31000+i), fmt.Sprintf("forward %d after another's removal, %s", i, f.name))
		}
	}
}
