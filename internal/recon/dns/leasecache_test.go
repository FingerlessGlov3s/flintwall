package dns

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon/dhcpd"
)

// The registrar computes again only when something it reads moved: the table's generation,
// the neighbour table, the config, or the time a lease runs out. Each control moves one and the next
// read computes; the reads between them do not read the table at all.
func TestLeaseFileIsComputedOnlyWhenInputsMove(t *testing.T) {
	reads := 0
	gen := uint64(1)
	now := tNow
	var neigh []Neigh
	lease := lease4("192.0.2.100", tMAC, "Laptop1")
	lease.Valid = 600
	s := New(Options{Paths: Paths{Dir: t.TempDir()}, Now: func() time.Time { return now }, Neighbours: func() []Neigh { return neigh },
		Leases:    func() []dhcpd.Lease { reads++; return []dhcpd.Lease{lease} },
		LeasesGen: func() uint64 { return gen }})
	e := effOf(t, lanRows(nil, nil))
	read := func() LeaseFile { return s.leaseFile(e, nil, true) }
	if lf := read(); !hasRR(lf.Text, "laptop1."+tDomain, "A", "192.0.2.100") {
		t.Fatalf("the first read:\n%s", lf.Text)
	}
	for i := 0; i < 20; i++ {
		read()
	}
	if reads != 1 {
		t.Fatalf("%d reads of the table for 21 passes with nothing changed", reads)
	}
	gen++
	read()
	if reads != 2 {
		t.Errorf("a changed table was not read: %d", reads)
	}
	neigh = []Neigh{{Addr: netip.MustParseAddr("2001:db8::5"), MAC: tOther, State: nudReachable, Iface: "lan0"}}
	read()
	if reads != 3 {
		t.Errorf("a changed neighbour table was not read: %d", reads)
	}
	read()
	if reads != 3 {
		t.Errorf("the same neighbour table was read again: %d", reads)
	}
	// The lease runs out: the answer changes with time alone, and the read after it drops the name.
	now = lease.Expires().Add(time.Second)
	if lf := read(); hasRR(lf.Text, "laptop1."+tDomain, "A", "192.0.2.100") || reads != 4 {
		t.Errorf("a lease past its end still has a name (%d reads)", reads)
	}
	// A preview's answer does not stand for the registrar's own pass, which forgets.
	s.lfc.clear()
	s.leaseFile(e, nil, false)
	before := reads
	s.leaseFile(e, nil, true)
	if reads != before+1 {
		t.Errorf("the registrar's pass reused a preview's answer")
	}
}

// Conflicts a LAN host can make by the names it sends are one alarm for each network, with the count
// and the first few names, however many there are. A second network is its own alarm, and
// a table with no conflict has none.
func TestConflictAlarmIsOneForEachNetwork(t *testing.T) {
	s := New(Options{Paths: Paths{Dir: t.TempDir()}, Now: func() time.Time { return tNow }, Neighbours: func() []Neigh { return nil }})
	if got := s.leaseAlerts(); len(got) != 0 {
		t.Fatalf("alerts with no conflict: %v", got)
	}
	var a, b []string
	for i := 0; i < 500; i++ {
		a = append(a, fmt.Sprintf("host%03d.lan.example.net: held by another lease", i))
	}
	b = append(b, "other.lan2.example.net: held by a static record")
	s.setNames(NameState{ConflictNets: map[string][]string{"192.0.2.0/24": a, "198.51.100.0/24": b}})
	got := s.leaseAlerts()
	if len(got) != 2 {
		t.Fatalf("%d alerts for 501 conflicts on 2 networks", len(got))
	}
	if got[0].Kind != "dns.lease-name.conflict:192.0.2.0/24" || !strings.Contains(got[0].Detail, "500 lease names") ||
		!strings.Contains(got[0].Detail, "host000.lan.example.net") || !strings.Contains(got[0].Detail, "and 495 more") || strings.Contains(got[0].Detail, "host010") {
		t.Errorf("the big network's alert: %+v", got[0])
	}
	if !strings.Contains(got[1].Detail, "1 lease names") || strings.Contains(got[1].Detail, "more") {
		t.Errorf("the small network's alert: %+v", got[1])
	}
}
