package netdev

import (
	"slices"
	"strings"
	"testing"
)

// The box-wide switch sets every interface's forwarding. The rows that say no are put
// back before anything else is read or rewritten.
func TestForwardingRowsGoBackStraightAfterTheSwitch(t *testing.T) {
	for _, fam := range []struct{ name, glob, iface, other string }{
		{"IPv4", "net/ipv4/ip_forward", "net/ipv4/conf/mgmt0/forwarding", "net/ipv4/conf/eth1/rp_filter"},
		{"IPv6", "net/ipv6/conf/all/forwarding", "net/ipv6/conf/mgmt0/forwarding", "net/ipv6/conf/eth1/accept_ra"},
	} {
		t.Run(fam.name, func(t *testing.T) {
			a := forwardAction{
				D:      &ForwardDesired{Other: &SysctlDesired{}},
				Global: Values{fam.glob: "1"},
				Iface:  Values{fam.iface: "0"},
			}
			var log []string
			write := func(v Values) error {
				for k, x := range v {
					log = append(log, k+"="+x)
				}
				return nil
			}
			others := func() ([]Values, error) {
				log = append(log, "read others")
				return []Values{{fam.other: "2"}}, nil
			}
			rows := func() (Values, error) {
				log = append(log, "read forwarding")
				return Values{fam.iface: "0"}, nil
			}
			if err := runForwarding(a, write, others, rows); err != nil {
				t.Fatal(err)
			}
			at := func(s string) int { return slices.IndexFunc(log, func(l string) bool { return strings.HasPrefix(l, s) }) }
			sw, row, rd := at(fam.glob), at(fam.iface), at("read others")
			if sw != 0 {
				t.Errorf("the switch isn't first: %v", log)
			}
			if row < 0 || rd < 0 || row > rd {
				t.Errorf("the interface row isn't written before the other settings are read: %v", log)
			}
			if last := log[len(log)-1]; last != fam.iface+"=0" {
				t.Errorf("the interface rows aren't the last word: %v", log)
			}
		})
	}
	// Control: an interface-only change writes its row and reads nothing else.
	var log []string
	err := runForwarding(forwardAction{Iface: Values{"net/ipv4/conf/mgmt0/forwarding": "0"}}, func(v Values) error { log = append(log, "w"); return nil },
		func() ([]Values, error) { t.Error("others read"); return nil, nil }, func() (Values, error) { t.Error("rows read"); return nil, nil })
	if err != nil || len(log) != 2 {
		t.Errorf("an interface-only change: %v, %v", log, err)
	}
}
