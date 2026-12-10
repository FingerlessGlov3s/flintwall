package dns

import (
	"fmt"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon/dhcpd"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// The static index finds what the walks it replaced found, for every lease of a mixed set, IPv4 and
// IPv6. The walks here are the old code, the independent policy. Rows share MACs, DUIDs and
// servers on purpose, so the first-match and last-before rules are used.
func TestStaticIndexMatchesTheWalks(t *testing.T) {
	macs := []string{"02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"}
	duids := []string{duidLL(macs[0]), duidLL(macs[1]), "00:03:00:01:02:00:00:00:00:09"}
	rows := lanRows(nil, nil)
	rows[dhcpsrv.Server6Path] = append(rows[dhcpsrv.Server6Path], map[string]any{"name": "lan6b", "interface": "lan1"})
	rows[dhcpsrv.ServerPath] = append(rows[dhcpsrv.ServerPath], map[string]any{"name": "lanb", "interface": "lan1"})
	n := 0
	for _, srv := range []string{"lan", "lanb"} {
		for i, m := range macs {
			n++
			rows[dhcpsrv.LeasePath] = append(rows[dhcpsrv.LeasePath], map[string]any{"server": srv, "mac-address": m, "address": fmt.Sprintf("192.0.2.%d", 10+n)})
			if i == 1 {
				rows[dhcpsrv.LeasePath] = append(rows[dhcpsrv.LeasePath], map[string]any{"server": srv, "agent-circuit-id": "eth1", "address": fmt.Sprintf("192.0.2.%d", 100+n)})
			}
		}
	}
	for _, srv := range []string{"lan6", "lan6b"} {
		for i, m := range macs {
			rows[dhcpsrv.Lease6Path] = append(rows[dhcpsrv.Lease6Path], map[string]any{"server": srv, "mac-address": m, "address": fmt.Sprintf("::%d", 0x10+i)})
			rows[dhcpsrv.Lease6Path] = append(rows[dhcpsrv.Lease6Path], map[string]any{"server": srv, "duid": duids[(i+1)%3], "address": fmt.Sprintf("::%d", 0x20+i)})
		}
	}
	statics := readStatics(effOf(t, rows))
	x := buildStaticIdx(statics)
	checked := 0
	for _, srv := range []string{"lan", "lanb", "other"} {
		for _, mac := range append(macs, "", "02:00:00:00:00:99") {
			for _, circuit := range []string{"", "65746831", "65746832", "zz"} {
				l := dhcpd.Lease{Family: 4, Server: srv, MAC: mac, CircuitID: circuit}
				want := -1
				for i := range statics {
					if statics[i].matches(l) {
						want = i
						break
					}
				}
				if got := x.first4(l); got != want {
					t.Errorf("v4 %s %q %q: index %d, walk %d", srv, mac, circuit, got, want)
				}
				checked++
			}
		}
	}
	for _, srv := range []string{"lan6", "lan6b", "other"} {
		for _, mac := range append(macs, "", "02:00:00:00:00:99") {
			for _, duid := range append(duids, "") {
				for _, verified := range []bool{false, true} {
					l := dhcpd.Lease{Family: 6, Server: srv, MAC: mac, DUID: duid}
					src := strings.ToLower(mac)
					var srow, hostRow = -1, -1
					for i := range statics {
						sr := &statics[i]
						if sr.family != 6 || sr.r.Get("server").Str() != l.Server {
							continue
						}
						if d := sr.r.Get("duid").Str(); d != "" && d == l.DUID {
							srow = i
							break
						}
						if m := strings.ToLower(sr.r.Get("mac-address").Str()); m != "" && m == strings.ToLower(l.MAC) {
							if verified && src == m {
								srow = i
								break
							}
							hostRow = i
						}
					}
					gs, gh := x.find6(l, verified, src)
					if gs != srow || gh != hostRow {
						t.Errorf("v6 %s %q %q verified=%v: index %d,%d walk %d,%d", srv, mac, duid, verified, gs, gh, srow, hostRow)
					}
					checked++
				}
			}
		}
	}
	// The comparison has to find something: some lease takes a row, some takes none.
	if l := (dhcpd.Lease{Family: 4, Server: "lan", MAC: macs[1]}); x.first4(l) < 0 {
		t.Error("control: a lease with a reserved MAC found no row")
	}
	if l := (dhcpd.Lease{Family: 4, Server: "other", MAC: macs[1]}); x.first4(l) >= 0 {
		t.Error("control: a lease of another server found a row")
	}
	if checked < 100 {
		t.Errorf("only %d leases compared", checked)
	}
}
