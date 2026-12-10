//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
)

// A-820 (COMP-1): a forward with no companion, ahead of a forward with one, on a port inside the later
// forward's ports and to the same host. The later forward's companion used to let the earlier
// forward's connections in, as it matched only the target and the port before translation; now each
// forward with a companion labels what it translates, and its companion takes only that label. The
// earlier forward's connection is refused; the later forward's own, on a port beside it, is the
// positive control. Both families, with the companions as lines (two forwards) and folded into the
// label map (four more forwards with companions ahead, A-819), the kernel's table read to show which.
func TestCompanionTakesOnlyItsOwnForward(t *testing.T) {
	for _, folded := range []bool{false, true} {
		t.Run(fmt.Sprintf("folded=%v", folded), func(t *testing.T) {
			l := newAliasLab(t)
			for _, p := range []int{31001, 31002, 31003, 31004, 31005, 31009} {
				serveMany(t, l.lan.ns, fmt.Sprintf("p%d", p), []string{l.lan.addr4, l.lan.addr6}, []int{p}, nil)
			}
			x := l.b.Begin()
			for _, f := range fams {
				if folded {
					for i := 1; i <= 4; i++ {
						x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"},
							"dst-port": []string{fmt.Sprint(8080 + i)}, "to-addresses": l.lan.addr(f), "to-ports": fmt.Sprint(31000 + i), "companion-accept": true, "name": fmt.Sprintf("fwd%d-%s", i, f.name)})
					}
				}
				// The earlier forward, with no companion: 8086 to the host's 31002
				x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"},
					"dst-port": []string{"8086"}, "to-addresses": l.lan.addr(f), "to-ports": "31002", "name": "early-" + f.name})
				// The later forward, with one: 8085 to 8090 to the host's 31009, 8086 among them
				x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"},
					"dst-port": []string{"8085-8090"}, "to-addresses": l.lan.addr(f), "to-ports": "31009", "companion-accept": true, "name": "late-" + f.name})
			}
			// W-FW-63 says the earlier forward's connections aren't the later one's companion's
			if r := x.CommitRaw(); !r.hasProblem("W-FW-63", "warning") {
				t.Errorf("no W-FW-63 for the earlier forward: %s", r)
			}
			x.apply()
			table := l.b.NS.Run("nft", "list", "table", "inet", "flintwall")
			if strings.Count(table, "ct label set ") < 2 {
				t.Errorf("the forwards with companions don't label what they translate:\n%s", table)
			}
			if got := strings.Contains(table, "ct status dnat ct label vmap {"); got != folded {
				t.Errorf("companion label map in the table: %v, want %v:\n%s", got, folded, table)
			}
			for _, f := range fams {
				wantNoAnswer(t, l.wan.ns, "tcp", joinPort(l.wan.gw(f), 8086), "the earlier forward with no companion, inside the later one's ports, "+f.name)
				wantAnswer(t, l.wan.ns, "tcp", joinPort(l.wan.gw(f), 8085), "p31009", "the later forward's own connection, "+f.name)
				wantAnswer(t, l.wan.ns, "tcp", joinPort(l.wan.gw(f), 8090), "p31009", "the later forward's own connection at its last port, "+f.name)
				if folded {
					wantAnswer(t, l.wan.ns, "tcp", joinPort(l.wan.gw(f), 8082), "p31002", "a folded forward's own connection, "+f.name)
				}
			}
		})
	}
}
