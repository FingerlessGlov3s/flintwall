package relay

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// fakeKernel is the main table's IPv6 routes of protocol dhcp: what the relays installed, and
// what the DHCP server did, which a relay must never touch.
type fakeKernel struct {
	mu   sync.Mutex
	m    map[netip.Prefix]string
	dels []string // every delete asked for, found or not
}

func (k *fakeKernel) install(p netip.Prefix, via netip.Addr, iface string, add bool) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	key := via.String() + " on " + iface
	if add {
		k.m[p] = key
		return nil
	}
	k.dels = append(k.dels, p.String())
	if k.m[p] != key {
		return errors.New("no such route")
	}
	delete(k.m, p)
	return nil
}

func (k *fakeKernel) list() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []string
	for p := range k.m {
		out = append(out, p.String())
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func newKernel() *fakeKernel {
	return &fakeKernel{m: map[netip.Prefix]string{}}
}

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func adr(s string) netip.Addr   { return netip.MustParseAddr(s) }

// holdTwo has relay r1 and relay r2 each hold a delegation, and the DHCP server's own route
// beside them.
func holdTwo(t *testing.T, k *fakeKernel, dir string) *Subsystem {
	t.Helper()
	s := New(Options{StateDir: dir, InstallRoute: k.install, ConflictCheck: func(netip.Prefix) error { return nil }})
	k.install(pfx("2001:db8:ee::/48"), adr("fe80::9"), "lan9", true) // the DHCP server's
	if err := s.routes.set("r1", pfx("2001:db8:11::/48"), adr("fe80::1"), "lan1", 3600, 8); err != nil {
		t.Fatal(err)
	}
	if err := s.routes.set("r2", pfx("2001:db8:22::/48"), adr("fe80::2"), "lan2", 3600, 8); err != nil {
		t.Fatal(err)
	}
	if got := k.list(); got != "2001:db8:11::/48,2001:db8:22::/48,2001:db8:ee::/48" {
		t.Fatalf("setup: %s", got)
	}
	return s
}

func running(s *Subsystem, id, name string, waiting string) {
	done := make(chan struct{})
	close(done)
	s.mu.Lock()
	s.running[id] = &instance{m: Model{Family: 6, Name: name, Iface: "lan1", Waiting: waiting}, cancel: func() {}, done: done}
	s.mu.Unlock()
}

// Stopping a relay takes its delegations' routes out of the kernel, and only its own: another
// relay's and the DHCP server's stay (the controls).
func TestStoppingARelayRemovesItsRoutes(t *testing.T) {
	k := newKernel()
	s := holdTwo(t, k, t.TempDir())
	running(s, "id1", "r1", "")
	if err := s.Apply(context.Background(), []recon.Op{{Data: op{id: "id1", stop: true}}}); err != nil {
		t.Fatal(err)
	}
	if got := k.list(); got != "2001:db8:22::/48,2001:db8:ee::/48" {
		t.Errorf("after r1 stopped, the kernel has %s", got)
	}
	if l := s.routes.list("r1"); len(l) != 0 {
		t.Errorf("r1 still lists %v", l)
	}
	if l := s.routes.list("r2"); len(l) != 1 {
		t.Errorf("r2 lost its route: %v", l)
	}
}

// A relay restarted with a different configuration starts with no delegations held, since the
// routes were made under the old one; the new instance learns them again from the next reply.
func TestChangingARelayRemovesItsRoutes(t *testing.T) {
	k := newKernel()
	s := holdTwo(t, k, t.TempDir())
	running(s, "id1", "r1", "")
	// Waiting keeps the new instance from opening sockets.
	m := Model{Family: 6, Name: "r1", Iface: "lan1", Waiting: "waiting for an address", RoutePD: false}
	if err := s.Apply(context.Background(), []recon.Op{{Data: op{id: "id1", m: m}}}); err != nil {
		t.Fatal(err)
	}
	if got := k.list(); got != "2001:db8:22::/48,2001:db8:ee::/48" {
		t.Errorf("after r1 changed, the kernel has %s", got)
	}
}

// The table is kept on disk, so a core that is killed and started again removes the routes the
// last one made, and only those.
func TestStaleRoutesAreRemovedAtStart(t *testing.T) {
	k := newKernel()
	dir := t.TempDir()
	holdTwo(t, k, dir)
	// The core restarts: a new Subsystem on the same state directory and the same kernel.
	s2 := New(Options{StateDir: dir, InstallRoute: k.install})
	if got := k.list(); got != "2001:db8:ee::/48" {
		t.Errorf("after a restart the kernel has %s, want only the DHCP server's", got)
	}
	if l := s2.routes.list("r1"); len(l) != 0 {
		t.Errorf("the new core lists %v", l)
	}
	// Control: a restart with nothing held touches nothing, and the file does not bring the old
	// routes back.
	k.dels = nil
	New(Options{StateDir: dir, InstallRoute: k.install})
	if got := k.list(); got != "2001:db8:ee::/48" || len(k.dels) != 0 {
		t.Errorf("second restart: %s, deletes %v", got, k.dels)
	}
}

// A route that went with its lifetime or a zero-lifetime reply is out of the file as well.
func TestRoutesFileFollowsTheTable(t *testing.T) {
	k := newKernel()
	dir := t.TempDir()
	s := holdTwo(t, k, dir)
	s.routes.set("r1", pfx("2001:db8:11::/48"), adr("fe80::1"), "lan1", 0, 8)
	k.dels = nil
	New(Options{StateDir: dir, InstallRoute: k.install})
	if got := strings.Join(k.dels, ","); got != "2001:db8:22::/48" {
		t.Errorf("a restart asked to delete %q, want only r2's route: r1's was released and is not in the file", got)
	}
}
