package dns

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon/dhcpd"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// The registrar as a function (A-484, A-485, A-486): a config, a lease table and a neighbour table
// in, records out. The expected records are written here from the rules, and each absent record
// has a present one beside it, so a registrar that names nothing fails as surely as one that names
// too much.

const (
	tDomain = "lan.example.net"
	tMAC    = "02:00:00:00:00:01"
	tOther  = "02:00:00:00:00:02"
)

var tNow = time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)

func effOf(t *testing.T, rows map[string][]map[string]any) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	return &schema.Effective{Registry: reg, Config: cfg(t, rows)}
}

// lanRows is a LAN with a DHCPv4 network and a DHCPv6 server, both in tDomain, and more rows.
func lanRows(net map[string]any, more map[string][]map[string]any) map[string][]map[string]any {
	n := map[string]any{"address": "192.0.2.0/24", "domain": tDomain}
	for k, v := range net {
		n[k] = v
	}
	rows := map[string][]map[string]any{
		"/ip/address":       {{"address": "192.0.2.1/24", "interface": "lan0"}},
		dhcpsrv.ServerPath:  {{"name": "lan", "interface": "lan0"}},
		dhcpsrv.NetworkPath: {n},
		dhcpsrv.Server6Path: {{"name": "lan6", "interface": "lan0", "domain-search": []string{tDomain}}},
	}
	for k, v := range more {
		rows[k] = append(rows[k], v...)
	}
	return rows
}

func lease4(addr, mac, name string) dhcpd.Lease {
	return dhcpd.Lease{Family: 4, Address: addr, Type: "address", MAC: mac, Hostname: name, Server: "lan", Valid: 600,
		CLTT: tNow, Start: tNow.Add(-time.Minute), State: "bound"}
}

func duidLL(mac string) string { return "00:03:00:01:" + mac }

// linkLocal is a host's link-local address, the source of its DHCPv6 messages, made from its MAC.
func linkLocal(mac string) string {
	h := strings.Split(mac, ":")
	return fmt.Sprintf("fe80::%s%s:%sff:fe%s:%s%s", h[0], h[1], h[2], h[3], h[4], h[5])
}

func lease6(addr, mac, name string) dhcpd.Lease {
	return dhcpd.Lease{Family: 6, Address: addr, Type: "address", MAC: mac, DUID: duidLL(mac), Hostname: name, Server: "lan6",
		Valid: 3600, CLTT: tNow, Start: tNow.Add(-time.Minute), State: "bound", Remote: linkLocal(mac)}
}

// registered is an RFC 9686 registration as the lease table has it: a DUID-LL and no MAC.
func registered(addr, mac string) dhcpd.Lease {
	return dhcpd.Lease{Family: 6, Address: addr, Type: "registered", DUID: duidLL(mac), Server: "lan6", Valid: 3600,
		CLTT: tNow, Start: tNow, State: "registered"}
}

// honest is the neighbour table of hosts that are who they say: each DHCPv6 lease's source is at
// the MAC its DUID-LL claims.
func honest(leases ...dhcpd.Lease) []Neigh {
	var out []Neigh
	for _, l := range leases {
		if l.Family != 6 {
			continue
		}
		src := l.Remote
		if l.Type == "registered" {
			src = l.Address
		}
		out = append(out, Neigh{Addr: netip.MustParseAddr(src), MAC: macOfDUID(l.DUID), State: nudReachable, Iface: "lan0"})
	}
	return out
}

func run(t *testing.T, e *schema.Effective, leases ...dhcpd.Lease) LeaseFile {
	t.Helper()
	return compute(nameInputs{E: e, Leases: leases, Neigh: honest(leases...), Sources: newSourceTracker(""), Now: tNow})
}

// hasRR says whether the file holds a record of a type at a name with an address.
func hasRR(text, name, typ, addr string) bool {
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, "local-data: \""+name+". ") && strings.HasSuffix(l, " IN "+typ+" "+addr+"\"") {
			return true
		}
	}
	return false
}

func wantRR(t *testing.T, lf LeaseFile, want bool, name, typ, addr string) {
	t.Helper()
	if hasRR(lf.Text, name, typ, addr) != want {
		t.Errorf("%s %s %s: want present=%v in\n%s", name, typ, addr, want, lf.Text)
	}
}

func wantState(t *testing.T, lf LeaseFile, family int, addr, name, state string) {
	t.Helper()
	got := lf.State.Leases[keyOf(family, addr)]
	if got.Name != name || got.State != state {
		t.Errorf("%d/%s: %q %q, want %q %q", family, addr, got.Name, got.State, name, state)
	}
}

// A static lease's host-name is the lease's name, whatever the lease table says the client sent,
// on both families; with no host-name on the static lease, the client's name is the control.
func TestStaticHostNameBeatsTheClients(t *testing.T) {
	for _, fam := range []int{4, 6} {
		t.Run(fmt.Sprintf("IPv%d", fam), func(t *testing.T) {
			path, addr, typ := dhcpsrv.LeasePath, "192.0.2.50", "A"
			row := map[string]any{"server": "lan", "mac-address": tMAC, "address": addr}
			l := lease4(addr, tMAC, "Laptop1")
			if fam == 6 {
				path, addr, typ = dhcpsrv.Lease6Path, "2001:db8:0:100::1000", "AAAA"
				row = map[string]any{"server": "lan6", "mac-address": tMAC}
				l = lease6(addr, tMAC, "Laptop1")
			}
			named := map[string]any{"host-name": "printer"}
			for k, v := range row {
				named[k] = v
			}
			lf := run(t, effOf(t, lanRows(nil, map[string][]map[string]any{path: {named}})), l)
			wantRR(t, lf, true, "printer."+tDomain, typ, addr)
			wantRR(t, lf, false, "laptop1."+tDomain, typ, addr)
			wantState(t, lf, fam, addr, "printer."+tDomain, "registered")
			lf = run(t, effOf(t, lanRows(nil, map[string][]map[string]any{path: {row}})), l)
			wantRR(t, lf, true, "laptop1."+tDomain, typ, addr)
			wantRR(t, lf, false, "printer."+tDomain, typ, addr)
		})
	}
	// A DHCPv6 lease of a host with a static IPv4 lease and no static DHCPv6 one takes the IPv4
	// one's host-name over what its DHCPv6 client sent.
	e := effOf(t, lanRows(nil, map[string][]map[string]any{dhcpsrv.LeasePath: {{"server": "lan", "mac-address": tMAC, "address": "192.0.2.50", "host-name": "nas"}}}))
	lf := run(t, e, lease6("2001:db8:0:100::1000", tMAC, "laptop6"))
	wantRR(t, lf, true, "nas."+tDomain, "AAAA", "2001:db8:0:100::1000")
	wantRR(t, lf, false, "laptop6."+tDomain, "AAAA", "2001:db8:0:100::1000")
}

// A registered address has no name of its own: it takes the one its host's other leases have, by
// the MAC in its DUID-LL, as those leases' own network's rules made it. Another host's
// registration, with no lease, has none.
func TestRegisteredAddressTakesItsHostsName(t *testing.T) {
	own, other := "2001:db8:0:100::beef", "2001:db8:0:100::b0b"
	v4 := lease4("192.0.2.100", tMAC, "Laptop1")
	lf := run(t, effOf(t, lanRows(nil, nil)), v4, registered(own, tMAC), registered(other, tOther))
	wantRR(t, lf, true, "laptop1."+tDomain, "A", "192.0.2.100")
	wantRR(t, lf, true, "laptop1."+tDomain, "AAAA", own)
	wantState(t, lf, 6, own, "laptop1."+tDomain, "registered")
	wantState(t, lf, 6, other, "", "no-name")
	if !strings.Contains(lf.Text, "local-data-ptr: \""+own+" ") {
		t.Errorf("no PTR for the registered address:\n%s", lf.Text)
	}

	// From a DHCPv6 lease of the host when it has no IPv4 lease.
	lf = run(t, effOf(t, lanRows(nil, nil)), lease6("2001:db8:0:100::1000", tMAC, "laptop6"), registered(own, tMAC))
	wantRR(t, lf, true, "laptop6."+tDomain, "AAAA", own)

	// ignore-client-names on the IPv4 network holds for the registration too: no name, and with
	// generate-names the generated one for both.
	lf = run(t, effOf(t, lanRows(map[string]any{"ignore-client-names": true}, nil)), v4, registered(own, tMAC))
	wantRR(t, lf, false, "laptop1."+tDomain, "AAAA", own)
	wantState(t, lf, 6, own, "", "no-name")
	gen := "host-" + strings.ReplaceAll(tMAC, ":", "") + "." + tDomain
	lf = run(t, effOf(t, lanRows(map[string]any{"ignore-client-names": true, "generate-names": true}, nil)), v4, registered(own, tMAC))
	wantRR(t, lf, true, gen, "A", "192.0.2.100")
	wantRR(t, lf, true, gen, "AAAA", own)

	// The host's static IPv4 lease: its host-name names the registration, and its dns-register=no
	// keeps the registration out as well as the IPv4 lease.
	static := map[string]any{"server": "lan", "mac-address": tMAC, "address": "192.0.2.50", "host-name": "nas"}
	lf = run(t, effOf(t, lanRows(nil, map[string][]map[string]any{dhcpsrv.LeasePath: {static}})), registered(own, tMAC))
	wantRR(t, lf, true, "nas."+tDomain, "AAAA", own)
	static["dns-register"] = false
	lf = run(t, effOf(t, lanRows(nil, map[string][]map[string]any{dhcpsrv.LeasePath: {static}})), lease4("192.0.2.50", tMAC, "Laptop1"), registered(own, tMAC))
	wantRR(t, lf, false, "nas."+tDomain, "AAAA", own)
	wantRR(t, lf, false, "laptop1."+tDomain, "AAAA", own)
	wantState(t, lf, 6, own, "", "off")
	wantState(t, lf, 4, "192.0.2.50", "", "off")
}

// The neighbour table (A-486): an address is named only while the table shows it, though it is
// remembered for the hold; an address a lease already names is not named twice.
func TestNeighbourAddressesFollowTheTable(t *testing.T) {
	a1, a2, leased := netip.MustParseAddr("2001:db8:0:100::5001"), netip.MustParseAddr("2001:db8:0:100::5002"), "2001:db8:0:100::1000"
	e := effOf(t, lanRows(nil, map[string][]map[string]any{dhcpsrv.LeasePath: {{"server": "lan", "mac-address": tMAC, "address": "192.0.2.50", "host-name": "nas"}}}))
	tr := newNeighTracker("")
	reach := func(as ...netip.Addr) []Neigh {
		var out []Neigh
		for _, a := range as {
			out = append(out, Neigh{Addr: a, MAC: tMAC, State: nudReachable})
		}
		return out
	}
	l6 := lease6(leased, tMAC, "")
	compute(nameInputs{E: e, Neigh: reach(a1, a2, netip.MustParseAddr(leased)), Track: tr, Forget: true, Now: tNow.Add(-2 * time.Hour)})
	lf := compute(nameInputs{E: e, Leases: []dhcpd.Lease{l6}, Neigh: reach(a1, a2, netip.MustParseAddr(leased)), Track: tr, Forget: true, Now: tNow})
	wantRR(t, lf, true, "nas."+tDomain, "AAAA", a1.String())
	wantRR(t, lf, true, "nas."+tDomain, "AAAA", a2.String())
	if n := strings.Count(lf.Text, " IN AAAA "+leased+"\""); n != 1 {
		t.Errorf("the leased address is named %d times:\n%s", n, lf.Text)
	}
	// a2 leaves the table: its record goes at once, and a1's stays.
	lf = compute(nameInputs{E: e, Leases: []dhcpd.Lease{l6}, Neigh: reach(a1), Track: tr, Forget: true, Now: tNow.Add(2 * time.Second)})
	wantRR(t, lf, true, "nas."+tDomain, "AAAA", a1.String())
	wantRR(t, lf, false, "nas."+tDomain, "AAAA", a2.String())
	// Back within the hold, it is named again at once: its first-seen time was kept.
	lf = compute(nameInputs{E: e, Leases: []dhcpd.Lease{l6}, Neigh: reach(a1, a2), Track: tr, Forget: true, Now: tNow.Add(time.Minute)})
	wantRR(t, lf, true, "nas."+tDomain, "AAAA", a2.String())
}

// The registrar's own pass rewrites the file and reloads unbound only when the records change, and
// tries again after a reload that failed; status shows a name only once unbound holds it.
func TestRefreshReloadsOnlyOnChange(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	var reloads int
	fail := true
	leases := []dhcpd.Lease{lease4("192.0.2.100", tMAC, "Laptop1")}
	s := New(Options{Paths: Paths{Dir: dir}, Now: func() time.Time { return tNow }, Neighbours: func() []Neigh { return nil },
		Leases: func() []dhcpd.Lease { mu.Lock(); defer mu.Unlock(); return append([]dhcpd.Lease(nil), leases...) },
		Exec: func(_ context.Context, _ []byte, _ string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			switch args[len(args)-1] {
			case "status":
				return []byte("is running"), nil
			case "+v":
				reloads++
				if fail {
					return []byte("error"), fmt.Errorf("exit 1")
				}
				return []byte("ok"), nil
			}
			return nil, nil
		}})
	s.noteRendered(Rendered{Enabled: true, eff: effOf(t, lanRows(nil, nil))})
	name := func() string { n, _ := s.LeaseName(leases[0]); return n }
	ctx := context.Background()

	s.refreshLeases(ctx, false)
	if reloads != 1 || name() != "" {
		t.Fatalf("a failed reload: %d reloads, name %q", reloads, name())
	}
	fail = false
	s.refreshLeases(ctx, false)
	if reloads != 2 || name() != "laptop1."+tDomain {
		t.Fatalf("the retry: %d reloads, name %q", reloads, name())
	}
	b, _ := os.ReadFile(filepath.Join(dir, "leases.conf"))
	st1, _ := os.Stat(filepath.Join(dir, "leases.conf"))
	for i := 0; i < 3; i++ {
		s.refreshLeases(ctx, false)
	}
	st2, _ := os.Stat(filepath.Join(dir, "leases.conf"))
	if reloads != 2 || !os.SameFile(st1, st2) {
		t.Errorf("nothing changed and still %d reloads, file replaced %v", reloads-2, !os.SameFile(st1, st2))
	}
	if !hasRR(string(b), "laptop1."+tDomain, "A", "192.0.2.100") {
		t.Errorf("the file:\n%s", b)
	}
	// The control: a lease ends, and the file and unbound follow.
	mu.Lock()
	leases = nil
	mu.Unlock()
	s.refreshLeases(ctx, false)
	b, _ = os.ReadFile(filepath.Join(dir, "leases.conf"))
	if reloads != 3 || hasRR(string(b), "laptop1."+tDomain, "A", "192.0.2.100") {
		t.Errorf("a lease ended: %d reloads, file\n%s", reloads, b)
	}
	// reregister reloads with nothing changed.
	s.Reregister(ctx)
	if reloads != 4 {
		t.Errorf("reregister: %d reloads", reloads)
	}
}
