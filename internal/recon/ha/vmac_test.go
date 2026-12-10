package ha

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/ha/hatest"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

// With a virtual MAC the virtual addresses are on the macvlan, so the takeover announcement names
// the macvlan, whose hardware address is the virtual MAC; the parent and the macvlan both have their
// link-local addresses in the heartbeat (A-3062, A-3063). The control is the pair with no virtual
// MAC, which names the parent only.
func TestVMACIsWhereTheVIPsAre(t *testing.T) {
	s := New(Options{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	desired := func(rows hatest.Rows) State {
		d, err := s.Desired(rows.Effective(t))
		if err != nil {
			t.Fatal(err)
		}
		return d.(State)
	}
	plain := desired(hatest.Pair())
	if got := plain.vipIfs["lan0"]; len(got) != 3 || plain.vipIfs["fwv1-4"] != nil || plain.vipIfs["fwv1-6"] != nil {
		t.Errorf("control: the VIPs are on %v", plain.vipIfs)
	}
	if !slices.Equal(plain.vrrpIfs, []string{"lan0", "wan0"}) {
		t.Errorf("control: the instances' interfaces are %v", plain.vrrpIfs)
	}

	both := hatest.Pair().Set(hatest.LAN4, hatest.M{"use-vmac": true}).Set(hatest.LAN6, hatest.M{"use-vmac": true})
	d := desired(both)
	if got := d.vipIfs["fwv1-4"]; len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("the IPv4 VIP is on %v", d.vipIfs)
	}
	if got := d.vipIfs["fwv1-6"]; len(got) != 2 || got[0] != netip.MustParseAddr("fe80::1") || got[1] != netip.MustParseAddr("2001:db8:1::1") {
		t.Errorf("the IPv6 VIPs are on %v", d.vipIfs)
	}
	if len(d.vipIfs["lan0"]) != 0 {
		t.Errorf("a VIP is on the parent: %v", d.vipIfs["lan0"])
	}
	// The adverts come from the macvlans, whose link-locals the heartbeat sends too.
	for _, n := range []string{"lan0", "fwv1-4", "fwv1-6", "wan0"} {
		if !slices.Contains(d.vrrpIfs, n) {
			t.Errorf("%s is not in %v", n, d.vrrpIfs)
		}
	}
	// With the adverts on the parent the macvlans are not where they come from.
	x := desired(hatest.Pair().Set(hatest.LAN4, hatest.M{"use-vmac": true, "vmac-xmit-base": true}))
	if slices.Contains(x.vrrpIfs, "fwv1-4") || x.vipIfs["fwv1-4"] == nil {
		t.Errorf("vmac-xmit-base: instance interfaces %v, VIPs %v", x.vrrpIfs, x.vipIfs)
	}

	// The status names the macvlan the VIPs are read from.
	e := both.Effective(t)
	rows := e.Rows(schemaha.VRRPPath)
	for _, r := range rows {
		want := map[string]string{"lan4": "fwv1-4", "lan6": "fwv1-6", "wan4": ""}[r.Get("name").Str()]
		if got := schemaha.VMAC(r); got != want {
			t.Errorf("%s: macvlan %q, want %q", r.Get("name").Str(), got, want)
		}
	}
}

// A macvlan speaks only while keepalived says this box is master of its instance (A-3096): the set
// follows each instance's state as keepalived reports it, before the takeover's own steps, so the
// new master's frames leave at once and the old one's stop with its word. A poll says it again every
// few seconds, as a reload of the firewall empties it. The control is a pair with no virtual MAC,
// whose takeover never touches the set.
func TestVMACSpeaksOnlyWhileMaster(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, t.TempDir())
	w.commit(t, hatest.Pair().Set(hatest.LAN4, hatest.M{"use-vmac": true}).Set(hatest.LAN6, hatest.M{"use-vmac": true, "vmac-xmit-base": true}).Effective(t))
	w.r.take()
	speaks := func(got []string) []string {
		var out []string
		for _, l := range got {
			if strings.HasPrefix(l, "vmac speak") {
				out = append(out, l)
			}
		}
		return out
	}
	w.s.HandleLine(ctx, line(hatest.LAN4, "master"))
	got := w.r.take()
	if len(got) == 0 || got[0] != "vmac speak [fwv1-4]" {
		t.Fatalf("LAN4 master: %v, want the speak set first", got)
	}
	w.s.HandleLine(ctx, line(hatest.LAN6, "master"))
	if got := speaks(w.r.take()); !slices.Equal(got, []string{"vmac speak [fwv1-4 fwv1-6]"}) {
		t.Errorf("LAN6 master: %v", got)
	}
	// An instance with no virtual MAC changes nothing.
	w.s.HandleLine(ctx, line(hatest.WAN4, "master"))
	if got := speaks(w.r.take()); len(got) != 0 {
		t.Errorf("WAN4 master: %v", got)
	}
	w.s.HandleLine(ctx, line(hatest.LAN4, "backup"))
	if got := speaks(w.r.take()); !slices.Equal(got, []string{"vmac speak [fwv1-6]"}) {
		t.Errorf("LAN4 backup: %v", got)
	}
	w.s.HandleLine(ctx, line(hatest.LAN6, "fault"))
	if got := speaks(w.r.take()); !slices.Equal(got, []string{"vmac speak []"}) {
		t.Errorf("LAN6 fault: %v", got)
	}
	// Said again after a while, whatever changed.
	w.s.HandleLine(ctx, line(hatest.LAN6, "master"))
	w.r.take()
	w.now = w.now.Add(6 * time.Second)
	w.s.Poll(ctx)
	if got := speaks(w.r.take()); !slices.Equal(got, []string{"vmac speak [fwv1-6]"}) {
		t.Errorf("the poll's assertion: %v", got)
	}

	c := newWorld(t, t.TempDir())
	c.commit(t, hatest.Pair().Effective(t))
	for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
		c.s.HandleLine(ctx, line(id, "master"))
	}
	c.now = c.now.Add(6 * time.Second)
	c.s.Poll(ctx)
	if got := speaks(c.r.take()); len(got) != 0 {
		t.Errorf("control, no virtual MAC: %v", got)
	}
}

type fakeGroup struct {
	r   *rec
	key string
}

func (f fakeGroup) Close() error { f.r.add("leave %s", f.key); return nil }

// The VRRP group is held on the parent of each instance whose adverts use its macvlan, as the
// quiet macvlan's own reports never leave (A-3096); with the adverts on the parent keepalived holds
// it there itself, and an instance with no virtual MAC needs nothing. A config without the virtual
// MAC lets it go.
func TestVMACParentHoldsTheGroup(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, t.TempDir())
	w.s.o.JoinGroup = func(iface string, fam int) (io.Closer, int, error) {
		k := groupKey(iface, fam)
		w.r.add("join %s", k)
		return fakeGroup{w.r, k}, 7, nil
	}
	w.commit(t, hatest.Pair().Set(hatest.LAN4, hatest.M{"use-vmac": true}).Set(hatest.LAN6, hatest.M{"use-vmac": true, "vmac-xmit-base": true}).Effective(t))
	w.r.take()
	w.s.Poll(ctx)
	var joins []string
	for _, l := range w.r.take() {
		if strings.HasPrefix(l, "join ") || strings.HasPrefix(l, "leave ") {
			joins = append(joins, l)
		}
	}
	if !slices.Equal(joins, []string{"join lan0/4"}) {
		t.Fatalf("joins %v, want lan0/4 only", joins)
	}
	w.commit(t, hatest.Pair().Effective(t))
	w.r.take()
	w.s.Poll(ctx)
	got := w.r.take()
	if !slices.Contains(got, "leave lan0/4") || slices.ContainsFunc(got, func(l string) bool { return strings.HasPrefix(l, "join ") }) {
		t.Errorf("without the virtual MAC: %v", got)
	}
}

// A group that can't be joined is an alarm and a status line, not one log line (A-3441).
// The control is a join that works: no alarm, "joined".
func TestAGroupThatCannotBeJoinedIsAnAlarm(t *testing.T) {
	ctx := context.Background()
	for _, fam := range []struct {
		name string
		id   string
		key  string
	}{{"IPv4", hatest.LAN4, "lan0/4"}, {"IPv6", hatest.LAN6, "lan0/6"}} {
		w := newWorld(t, t.TempDir())
		var joinErr error
		w.s.o.JoinGroup = func(iface string, f int) (io.Closer, int, error) {
			if joinErr != nil {
				return nil, 0, joinErr
			}
			return fakeGroup{w.r, groupKey(iface, f)}, 7, nil
		}
		e := hatest.Pair().Set(fam.id, hatest.M{"use-vmac": true}).Effective(t)
		w.commit(t, e)
		d, err := w.s.Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		raised := func() bool {
			for _, a := range w.s.Alerts(ctx, d) {
				if a.Kind == "ha-vmac-group" {
					return true
				}
			}
			return false
		}
		w.s.Poll(ctx)
		if raised() || w.s.groupStatusLocked() != "joined" {
			t.Fatalf("%s control: a join that works: raised %v, status %q", fam.name, raised(), w.s.groupStatusLocked())
		}
		for k := range w.s.groups {
			w.s.groups[k].c.Close()
			delete(w.s.groups, k)
		}
		joinErr = errors.New("no memberships left")
		for i := 0; i < 5; i++ {
			w.now = w.now.Add(6 * time.Second)
			w.s.Poll(ctx)
		}
		if !raised() || !strings.Contains(w.s.groupStatusLocked(), "no memberships left") {
			t.Errorf("%s: a group that can't be joined: raised %v, status %q", fam.name, raised(), w.s.groupStatusLocked())
		}
		joinErr = nil
		w.now = w.now.Add(6 * time.Second)
		w.s.Poll(ctx)
		if raised() {
			t.Errorf("%s: the alarm stays after the join works", fam.name)
		}
	}
}
