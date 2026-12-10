package ha

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/ha/hatest"
	"flintwall.org/flintwall/internal/ha/role"
)

// announcements records what Announce was asked to send.
type announcements struct {
	mu   sync.Mutex
	sent []string
}

func (a *announcements) fn(_ context.Context, iface string, addrs []netip.Addr) (int, error) {
	var s []string
	for _, x := range addrs {
		s = append(s, x.String())
	}
	sort.Strings(s)
	a.mu.Lock()
	a.sent = append(a.sent, iface+" "+strings.Join(s, ","))
	a.mu.Unlock()
	return len(addrs), nil
}

func (a *announcements) get() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.sent)
}

func (a *announcements) waitFor(t *testing.T, n int) []string {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if got := a.get(); len(got) >= n {
			return got
		}
	}
	t.Fatalf("expected %d announcements, have %v", n, a.get())
	return nil
}

// activeWorld is a pair box that has been active for a minute.
func activeWorld(t *testing.T) (*world, *announcements) {
	t.Helper()
	w := newWorld(t, t.TempDir())
	a := &announcements{}
	w.s.o.Announce = a.fn
	w.commit(t, hatest.Pair().Effective(t))
	ctx := context.Background()
	w.peer = role.Peer{Reachable: true, Role: "standby", Priority: 100}
	for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
		w.s.HandleLine(ctx, line(id, "master"))
	}
	w.s.Poll(ctx)
	w.advance(time.Minute)
	w.s.Poll(ctx)
	return w, a
}

// A quiet pair announces nothing: the control for everything below. A peer that stays standby, polled
// for a long time, and one that is reachable and in fault from the start (never seen active or lost).
func TestAnnounceQuietPairSaysNothing(t *testing.T) {
	w, a := activeWorld(t)
	ctx := context.Background()
	for i := 0; i < 20; i++ {
		w.advance(time.Second)
		w.s.Poll(ctx)
	}
	w.peer = role.Peer{Reachable: true, Role: "fault", Priority: 100}
	for i := 0; i < 20; i++ {
		w.advance(time.Second)
		w.s.Poll(ctx)
	}
	time.Sleep(100 * time.Millisecond)
	if got := a.get(); len(got) != 0 {
		t.Fatalf("a quiet pair announced: %v", got)
	}
}

// The peer leaves the active role while this box stays active: every virtual address of every
// interface is announced, once, and not again while the peer stays out.
func TestAnnounceWhenPeerLeavesActive(t *testing.T) {
	w, a := activeWorld(t)
	ctx := context.Background()
	w.peer = role.Peer{Reachable: true, Role: "active", Priority: 100} // the split: both active
	w.advance(time.Second)
	w.s.Poll(ctx)
	time.Sleep(50 * time.Millisecond)
	if got := a.get(); len(got) != 0 {
		t.Fatalf("announced while the peer was still active: %v", got)
	}
	w.peer = role.Peer{Reachable: true, Role: "fault", Priority: 100}
	w.advance(time.Second)
	w.s.Poll(ctx)
	got := a.waitFor(t, 6) // 3 sends of 2 interfaces
	want := map[string]int{"lan0 192.0.2.1,2001:db8:1::1,fe80::1": 3, "wan0 203.0.113.1": 3}
	have := map[string]int{}
	for _, g := range got {
		have[g]++
	}
	for k, n := range want {
		if have[k] != n {
			t.Errorf("announcement %q sent %d times, want %d (all: %v)", k, have[k], n, got)
		}
	}
	for i := 0; i < 5; i++ {
		w.advance(time.Second)
		w.s.Poll(ctx)
	}
	time.Sleep(100 * time.Millisecond)
	if again := a.get(); len(again) != len(got) {
		t.Errorf("announced again with the peer still out: %v", again)
	}
	st, _ := w.s.Status(ctx, statusRow(t))
	if !strings.Contains(fmt.Sprint(st["takeover-steps"]), string(AnnounceStep)) {
		t.Errorf("status takeover-steps does not name the announcement: %v", st["takeover-steps"])
	}
}

// The peer lost, then back and not active: the sync link came back after a cut with the lower box
// faulted. This box could not know in between, so it announces on the return.
func TestAnnounceWhenPeerReturnsOutOfActive(t *testing.T) {
	w, a := activeWorld(t)
	ctx := context.Background()
	w.peer = role.Peer{}
	for i := 0; i < 3; i++ {
		w.advance(time.Second)
		w.s.Poll(ctx)
	}
	time.Sleep(50 * time.Millisecond)
	if got := a.get(); len(got) != 0 {
		t.Fatalf("announced with the peer unreachable: %v", got)
	}
	w.peer = role.Peer{Reachable: true, Role: "fault", Priority: 100}
	w.advance(time.Second)
	w.s.Poll(ctx)
	a.waitFor(t, 6)
}

// A box that has only just become active announces nothing for the peer's catching up: keepalived's own
// announcements at takeover cover it. And a box that is not active never announces.
func TestAnnounceNotJustAfterTakeoverNorWhenNotActive(t *testing.T) {
	w := newWorld(t, t.TempDir())
	a := &announcements{}
	w.s.o.Announce = a.fn
	w.commit(t, hatest.Pair().Effective(t))
	ctx := context.Background()
	w.peer = role.Peer{Reachable: true, Role: "active", Priority: 100}
	w.s.Poll(ctx) // standby
	w.advance(time.Second)
	w.peer = role.Peer{Reachable: true, Role: "fault", Priority: 100}
	w.s.Poll(ctx)
	for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
		w.s.HandleLine(ctx, line(id, "master"))
	}
	w.peer = role.Peer{Reachable: true, Role: "active", Priority: 100} // not yet caught up
	w.advance(time.Second)
	w.s.Poll(ctx)
	w.peer = role.Peer{Reachable: true, Role: "fault", Priority: 100}
	w.advance(time.Second)
	w.s.Poll(ctx)
	time.Sleep(100 * time.Millisecond)
	if got := a.get(); len(got) != 0 {
		t.Fatalf("announced for a takeover or from a box that was not active: %v", got)
	}
}

func TestARPFrameBytes(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0xa1}
	ip := netip.MustParseAddr("192.0.2.1")
	req := ARPFrame(mac, ip, false)
	want := "ffffffffffff" + "0200000000a1" + "0806" + "0001" + "0800" + "06" + "04" + "0001" + "0200000000a1" + "c0000201" + "000000000000" + "c0000201"
	if got := hexOf(req); got != want {
		t.Errorf("request\n%s\nwant\n%s", got, want)
	}
	rep := ARPFrame(mac, ip, true)
	if got := hexOf(rep[20:22]); got != "0002" {
		t.Errorf("reply opcode %s", got)
	}
	if got := hexOf(rep[32:38]); got != "ffffffffffff" {
		t.Errorf("reply target hardware %s", got)
	}
}

func hexOf(b []byte) string {
	const d = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, d[c>>4], d[c&15])
	}
	return string(out)
}

// The advertisement's fields, and its checksum verified the way a receiver does: the sum over the
// pseudo header and the message, checksum included, is all ones.
func TestNAFrame(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0xa1}
	for _, a := range []string{"2001:db8:1::1", "fe80::1"} {
		ip := netip.MustParseAddr(a)
		f := NAFrame(mac, ip)
		if got := hexOf(f[0:6]); got != "333300000001" {
			t.Errorf("%s: destination MAC %s", a, got)
		}
		if f[14+6] != 58 || f[14+7] != 255 {
			t.Errorf("%s: next header %d hop limit %d", a, f[14+6], f[14+7])
		}
		p := f[14+40:]
		if p[0] != 136 || p[1] != 0 {
			t.Errorf("%s: type %d code %d", a, p[0], p[1])
		}
		if fl := binary.BigEndian.Uint32(p[4:]); fl != 0xa0000000 {
			t.Errorf("%s: flags %#x, want router and override only", a, fl)
		}
		tgt, _ := netip.AddrFromSlice(p[8:24])
		if tgt != ip {
			t.Errorf("%s: target %s", a, tgt)
		}
		if p[24] != 2 || p[25] != 1 || net.HardwareAddr(p[26:32]).String() != mac.String() {
			t.Errorf("%s: option %v", a, p[24:32])
		}
		var sum uint32
		add := func(b []byte) {
			for i := 0; i+1 < len(b); i += 2 {
				sum += uint32(binary.BigEndian.Uint16(b[i:]))
			}
		}
		add(f[14+8 : 14+40])
		sum += uint32(len(p)) + 58
		add(p)
		for sum>>16 != 0 {
			sum = sum&0xffff + sum>>16
		}
		if sum != 0xffff {
			t.Errorf("%s: checksum does not verify: %#x", a, sum)
		}
	}
}

// HeldActiveOnly: an entry in the list is held on every box that is not the active one, from the first
// moment (a box that does not know its role yet holds), and let go on the active; an entry not in the list
// is never held. The control is the same entry on the active box.
func TestHeldActiveOnlyFollowsTheRole(t *testing.T) {
	w := newWorld(t, t.TempDir())
	e := hatest.Pair().Set("/system/ha", hatest.M{"active-only": []any{"/container:web"}}).Effective(t)
	w.commit(t, e)
	ctx := context.Background()
	held := func(entry string) bool { return w.s.HeldActiveOnly(e, entry) }
	if !held("/container:web") {
		t.Error("a box that has not been told its role does not hold an active-only entry")
	}
	if held("/container:other") {
		t.Error("an entry that is not in the list is held")
	}
	for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
		w.s.HandleLine(ctx, line(id, "backup"))
	}
	if !held("/container:web") {
		t.Error("the standby does not hold it")
	}
	for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
		w.s.HandleLine(ctx, line(id, "master"))
	}
	if !held("/container:web") {
		t.Error("the box that just turned active does not wait for the peer")
	}
	w.peer = role.Peer{Reachable: true, Role: "fault", Priority: 100}
	w.s.Poll(ctx)
	if held("/container:web") {
		t.Error("the active holds it once the peer is out of the way (the control: the entry is let go)")
	}
	for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
		w.s.HandleLine(ctx, line(id, "fault"))
	}
	if !held("/container:web") {
		t.Error("a box in fault does not hold it")
	}
}

// HoldsActiveOnly, which the engine reads as it builds compile's input (A-2170): held before the role is
// known and on the standby, let go as soon as the box is active (it does not wait for the peer's
// containers: the runtime's start step does that for its own records), held again in fault.
func TestHoldsActiveOnlyFollowsTheRole(t *testing.T) {
	w := newWorld(t, t.TempDir())
	w.commit(t, hatest.Pair().Set("/system/ha", hatest.M{"active-only": []any{"/ipv6/nd:lan0"}}).
		With(hatest.Row{Path: "/ipv6/nd", Fields: hatest.M{"interface": "lan0", "ra-src-address": []any{"fe80::1"}}}).Effective(t))
	ctx := context.Background()
	steps := []struct {
		state string
		want  bool
	}{{"", true}, {"backup", true}, {"master", false}, {"fault", true}}
	for _, st := range steps {
		if st.state != "" {
			for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
				w.s.HandleLine(ctx, line(id, st.state))
			}
		}
		if got := w.s.HoldsActiveOnly(); got != st.want {
			t.Errorf("after %q: holds %v, want %v", st.state, got, st.want)
		}
	}
}

// A box that turns active holds its active-only entries until the peer is out of the way: the peer still
// active, or out of the role but with a container of its own still running or stopping, keep it waiting;
// the peer not heard from, or the peer out and idle, or the longest wait, let it go, and the box reconciles
// so the entry starts at once. A planned failover otherwise ran the same container on both boxes for
// the old active's stop time (T-CT-9).
func TestActiveOnlyWaitsForThePeerToStop(t *testing.T) {
	newBox := func() (*world, *int, func() bool) {
		w := newWorld(t, t.TempDir())
		e := hatest.Pair().Set("/system/ha", hatest.M{"active-only": []any{"/container:web"}}).Effective(t)
		w.commit(t, e)
		reconciles := 0
		w.s.o.Reconcile = func(context.Context, string) error { reconciles++; return nil }
		for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
			w.s.HandleLine(context.Background(), line(id, "backup"))
		}
		return w, &reconciles, func() bool { return w.s.HeldActiveOnly(e, "/container:web") }
	}
	becomeActive := func(w *world) {
		for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
			w.s.HandleLine(context.Background(), line(id, "master"))
		}
	}
	ctx := context.Background()
	for _, c := range []struct {
		name  string
		peers []role.Peer // one per poll, a second apart
		after time.Duration
		open  bool // is the entry let go after all of them
	}{
		{"the peer still active", []role.Peer{{Reachable: true, Role: "active"}, {Reachable: true, Role: "active"}}, 0, false},
		{"the peer out of the role and still stopping its container", []role.Peer{{Reachable: true, Role: "fault", ActiveOnlyBusy: true}, {Reachable: true, Role: "fault", ActiveOnlyBusy: true}}, 0, false},
		{"the peer out of the role and idle", []role.Peer{{Reachable: true, Role: "active"}, {Reachable: true, Role: "fault"}}, 0, true},
		{"the peer not heard from", []role.Peer{{}}, 0, true},
		{"the peer stopping for longer than the wait", []role.Peer{{Reachable: true, Role: "fault", ActiveOnlyBusy: true}}, takeoverWaitMax + time.Second, true},
	} {
		w, reconciles, held := newBox()
		becomeActive(w)
		if !held() {
			t.Errorf("%s: not held the moment it turned active", c.name)
		}
		for _, p := range c.peers {
			w.peer = p
			w.advance(time.Second)
			w.s.Poll(ctx)
		}
		if c.after > 0 {
			w.advance(c.after)
			w.s.Poll(ctx)
		}
		if held() == c.open {
			t.Errorf("%s: held %v, want %v", c.name, held(), !c.open)
		}
		if got := *reconciles > 0; got != c.open {
			t.Errorf("%s: reconciled %v, want %v (it reconciles when it lets the entry go, so it starts at once)", c.name, got, c.open)
		}
	}
}
