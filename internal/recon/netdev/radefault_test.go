package netdev

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// A-1750. What the box hears from routers, kept for as long as each advertised router lifetime, and
// the default the layer gets from it: by the best router, high preference before medium before low,
// with the check and the distance, and only for an interface whose settings name a check. A refresh is
// no change; a new lifetime, a lifetime of 0 and one run out are. The controls: an interface with no
// check gets no row, and none is made with no router heard.
func TestRADefaultFollowsWhatsHeard(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	var h raHeard
	r1 := raRouter{Addr: a("fe80::1"), Lifetime: 30 * time.Second, Pref: "medium", Heard: now}
	r2 := raRouter{Addr: a("fe80::2"), Lifetime: 1800 * time.Second, Pref: "low", Heard: now}
	if !h.hear("wan1", r1) || !h.hear("wan1", r2) {
		t.Fatal("a new router isn't a change")
	}
	refresh := r1
	refresh.Heard = now.Add(10 * time.Second)
	if h.hear("wan1", refresh) {
		t.Error("a refresh of the same is a change")
	}
	if b, ok := h.best("wan1", now.Add(20*time.Second)); !ok || b.Addr != r1.Addr {
		t.Errorf("best: %+v, wanted fe80::1, medium over low", b)
	}
	// r1 heard at +10 s with 30 s: gone at +40 s, and the low one is what's left.
	if h.expire(now.Add(39*time.Second)) || !h.expire(now.Add(41*time.Second)) {
		t.Error("expiry isn't at the lifetime from the last advertisement")
	}
	if b, _ := h.best("wan1", now.Add(41*time.Second)); b.Addr != r2.Addr {
		t.Errorf("after fe80::1 ran out: %v", b.Addr)
	}
	// A lifetime of 0 takes a router out at once.
	if !h.hear("wan1", raRouter{Addr: a("fe80::2"), Pref: "medium", Heard: now.Add(42 * time.Second)}) {
		t.Error("a lifetime of 0 isn't a change")
	}
	if _, ok := h.best("wan1", now.Add(42*time.Second)); ok {
		t.Error("a router with a lifetime of 0 is still the default")
	}

	h.hear("wan1", raRouter{Addr: a("fe80::3"), Lifetime: time.Hour, Pref: "high", Heard: now})
	h.hear("wan2", raRouter{Addr: a("fe80::4"), Lifetime: time.Hour, Pref: "medium", Heard: now})
	const chk = "01J0000000000000000000000K"
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		st, ck := o["/ipv6/settings/interface"], o["/routing/check"]
		b.Put(ck.Path, row(t, ck, chk, map[string]any{"name": "far", "target": "2001:db8:fa::250", "gateway": "fe80::3", "source-interface": "wan1"}))
		b.Put(st.Path, row(t, st, "01J0000000000000000000000A", map[string]any{"interface": "wan1", "accept-ra": "2", "ra-default-check": chk, "ra-default-distance": 2}))
		b.Put(st.Path, row(t, st, "01J0000000000000000000000B", map[string]any{"interface": "wan2", "accept-ra": "2"}))
		b.Put(st.Path, row(t, st, "01J0000000000000000000000C", map[string]any{"interface": "wan3", "accept-ra": "2", "ra-default-check": chk}))
	})
	rows, wanted := raDefaultRows(e, func(iface string) (raRouter, bool) { return h.best(iface, now) })
	if len(rows) != 1 || rows[0].ID != "ra6-01J0000000000000000000000A-default" || rows[0].Fields["dst-address"] != "::/0" ||
		!slices.Equal(rows[0].Fields["gateway"].([]any), []any{"fe80::3%wan1"}) || rows[0].Fields["check"] != chk || rows[0].Fields["distance"] != int64(2) {
		t.Errorf("rows: %+v", rows)
	}
	if !wanted["wan1"] || !wanted["wan3"] || wanted["wan2"] {
		t.Errorf("wanted: %v: wan3 has a check and no router, so it's solicited; wan2 has none", wanted)
	}
	h.want(wanted)
	if got := h.toSolicit(now, 10*time.Second); !slices.Equal(got, []string{"wan3"}) {
		t.Errorf("solicit %v, wanted wan3 alone: wan1 has a router", got)
	}
	if got := h.toSolicit(now.Add(5*time.Second), 10*time.Second); len(got) != 0 {
		t.Errorf("solicited again within 10 s: %v", got)
	}
	// The sysctl: off with a check, whatever the row says otherwise; the control is the row with none.
	g, g6 := e.Rows("/ip/settings")[0], e.Rows("/ipv6/settings")[0]
	for _, r := range e.Rows("/ipv6/settings/interface") {
		want := map[string]string{"wan1": "0", "wan2": "1", "wan3": "0"}[r.Get("interface").Str()]
		if got := ifValues(g, g6, nil, &r)["ipv6/conf/%s/accept_ra_defrtr"]; got != want {
			t.Errorf("%s accept_ra_defrtr %s, want %s", r.Get("interface").Str(), got, want)
		}
	}
}

// A-1750. An advertisement's router lifetime and preference, RFC 4191's, the reserved value medium.
func TestParseRA(t *testing.T) {
	ra := func(flags byte, life uint16) []byte {
		return []byte{134, 0, 0, 0, 64, flags, byte(life >> 8), byte(life), 0, 0, 0, 0, 0, 0, 0, 0}
	}
	for _, c := range []struct {
		flags byte
		pref  string
	}{{0x08, "high"}, {0x00, "medium"}, {0x18, "low"}, {0x10, "medium"}, {0xc8, "high"}} {
		r := parseRA(ra(c.flags, 1800), netip.MustParseAddr("fe80::1"), time.Time{})
		if r.Pref != c.pref || r.Lifetime != 1800*time.Second {
			t.Errorf("flags %#x: %+v, want %s", c.flags, r, c.pref)
		}
	}
}

// Forged advertisements from changing sources fill no more than raMaxRouters entries for
// an interface, however many arrive; the overflow is counted and said in status; a router already
// held is refreshed at the cap (the control), and one whose lifetime lapsed makes room.
func TestForgedAdvertisementsAreBounded(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	h := &raHeard{}
	asked := 0
	for i := 0; i < 100000; i++ {
		src := netip.AddrFrom16([16]byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(i >> 24), byte(i >> 16), byte(i >> 8), byte(i)})
		if h.hear("wan0", raRouter{Addr: src, Lifetime: 18 * time.Hour, Pref: "medium", Heard: now}) {
			asked++
		}
	}
	if n := len(h.routers["wan0"]); n != raMaxRouters {
		t.Errorf("%d routers held, want the cap %d", n, raMaxRouters)
	}
	if asked != raMaxRouters {
		t.Errorf("%d changes asked for a pass, want one for each router kept (%d)", asked, raMaxRouters)
	}
	if got := h.drops.Count(); got != 100000-raMaxRouters {
		t.Errorf("%d dropped, want %d", got, 100000-raMaxRouters)
	}
	// The first router heard is still the default's: a flood does not push it out.
	first := netip.AddrFrom16([16]byte{0xfe, 0x80, 15: 0})
	if _, ok := h.routers["wan0"][first]; !ok {
		t.Error("the first router heard was pushed out")
	}
	// Control: a router held is refreshed at the cap, with a new lifetime counted as a change.
	if !h.hear("wan0", raRouter{Addr: first, Lifetime: time.Hour, Pref: "medium", Heard: now}) {
		t.Error("a held router's new lifetime was refused at the cap")
	}
	// Control: another interface has its own table.
	if !h.hear("wan1", raRouter{Addr: netip.MustParseAddr("fe80::99"), Lifetime: time.Hour, Pref: "medium", Heard: now}) {
		t.Error("another interface was refused")
	}
	// Lapsed routers make room.
	later := now.Add(19 * time.Hour)
	if !h.hear("wan0", raRouter{Addr: netip.MustParseAddr("fe80::1:1"), Lifetime: time.Hour, Pref: "high", Heard: later}) {
		t.Error("a new router was refused although the held ones had all lapsed")
	}
}

// An advertisement on an interface that asked for no router is dropped before anything is kept.
func TestAdvertisementsOnUnaskedInterfacesAreIgnored(t *testing.T) {
	h := &raHeard{}
	h.want(map[string]bool{"wan0": true})
	if !h.isWanted("wan0") || h.isWanted("lan0") {
		t.Errorf("wanted: wan0 %v, lan0 %v", h.isWanted("wan0"), h.isWanted("lan0"))
	}
}

// With the check down for as long as raTryFor while a router is the published one, the next live
// router is published; a router that advertises again is tried again. Controls: a check that is up never
// moves it, a check that is down for less than raTryFor does not, and with one router nothing moves.
func TestRADefaultTriesTheNextRouter(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	var h raHeard
	r1 := raRouter{Addr: a("fe80::1"), Lifetime: 30 * time.Minute, Pref: "medium", Heard: now}
	r2 := raRouter{Addr: a("fe80::2"), Lifetime: 30 * time.Minute, Pref: "medium", Heard: now}
	h.hear("wan1", r1)
	h.hear("wan1", r2)
	pub := func(at time.Duration) netip.Addr { b, _ := h.best("wan1", now.Add(at)); return b.Addr }
	h.observe("wan1", false, now)
	h.observe("wan1", false, now.Add(time.Minute))
	if pub(time.Minute) != r1.Addr {
		t.Fatal("an up check moved the default")
	}
	h.observe("wan1", true, now.Add(time.Minute+time.Second)) // starts counting (the check is down, not for long)
	h.observe("wan1", true, now.Add(time.Minute+raTryFor/2))
	if pub(time.Minute+raTryFor/2) != r1.Addr {
		t.Fatal("a check down for a short time moved the default")
	}
	h.observe("wan1", true, now.Add(time.Minute+raTryFor+2*time.Second))
	if pub(2*time.Minute) != r2.Addr {
		t.Fatalf("the check stayed down and the second router isn't tried: %v", pub(2*time.Minute))
	}
	// The second router gets its own time to prove itself.
	h.observe("wan1", true, now.Add(time.Minute+raTryFor+5*time.Second))
	if pub(2*time.Minute) != r2.Addr {
		t.Error("the second router was given up on at once")
	}
	// The first advertises again, as a router with a dead upstream does: it is not taken back, for its
	// hold (A-3407). Once the hold has run out it is a candidate again, and the lower address.
	r1.Heard = now.Add(3 * time.Minute)
	h.hear("wan1", r1)
	if pub(3*time.Minute) != r2.Addr {
		t.Error("a router given up on was taken back by its next advertisement")
	}
	r1.Heard = now.Add(10 * time.Minute)
	h.hear("wan1", r1)
	if pub(10*time.Minute) != r1.Addr {
		t.Error("a router whose hold ran out is not tried again")
	}
	// One router: nothing to move to.
	var one raHeard
	one.hear("wan1", r1)
	for i := 0; i < 10; i++ {
		one.observe("wan1", true, now.Add(time.Duration(i)*time.Minute))
	}
	if b, ok := one.best("wan1", now.Add(11*time.Minute)); !ok || b.Addr != r1.Addr {
		t.Errorf("the only router was given up: %v %v", b, ok)
	}
}

// A-3407: a router whose upstream is dead goes on advertising, and its advertisements must not
// bring it back. Two routers, equal preference, the check down by the first: given up at 31 s; its periodic
// advertisements for the next two minutes leave the default by the second (the control is the same run
// with the old rule, which flapped at the first). After the hold the first is tried again; down again, it
// is given up for twice as long, to a bound; a check that comes up by it makes the next give-up a first one.
func TestAGivenUpRouterIsHeldWhateverItAdvertises(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var h raHeard
	hear := func(at time.Duration) {
		for _, ad := range []string{"fe80::a", "fe80::b"} {
			h.hear("wan1", raRouter{Addr: a(ad), Lifetime: 30 * time.Minute, Pref: "medium", Heard: now.Add(at)})
		}
	}
	pub := func(at time.Duration) netip.Addr { b, _ := h.best("wan1", now.Add(at)); return b.Addr }
	hear(0)
	h.observe("wan1", true, now)
	h.observe("wan1", true, now.Add(raTryFor+time.Second))
	if pub(raTryFor+time.Second) != a("fe80::b") {
		t.Fatalf("the control: the router was not given up: %v", pub(raTryFor+time.Second))
	}
	for at := 60 * time.Second; at < raHoldMin; at += 30 * time.Second {
		hear(at) // advertisements every 30 s
		if got := pub(at); got != a("fe80::b") {
			t.Fatalf("at %v the advertisement of a given-up router moved the default to %v", at, got)
		}
	}
	// The hold has run out: tried again, down again, held for twice as long.
	t1 := raTryFor + time.Second + raHoldMin
	hear(t1)
	if pub(t1) != a("fe80::a") {
		t.Fatalf("after the hold the router is not tried: %v", pub(t1))
	}
	h.observe("wan1", true, now.Add(t1))
	h.observe("wan1", true, now.Add(t1+raTryFor+time.Second))
	t2 := t1 + raTryFor + time.Second
	hear(t2)
	if pub(t2+raHoldMin) != a("fe80::b") {
		t.Errorf("the second give-up was held for no longer than the first: %v", pub(t2+raHoldMin))
	}
	hear(t2 + 2*raHoldMin)
	if pub(t2+2*raHoldMin) != a("fe80::a") {
		t.Errorf("the router is not tried after the doubled hold: %v", pub(t2+2*raHoldMin))
	}
	// A check that comes up by it forgets the history: the next give-up holds for the first time again.
	t3 := t2 + 2*raHoldMin
	h.observe("wan1", false, now.Add(t3))
	h.observe("wan1", true, now.Add(t3+time.Minute))
	h.observe("wan1", true, now.Add(t3+time.Minute+raTryFor+time.Second))
	t4 := t3 + time.Minute + raTryFor + time.Second
	hear(t4)
	hear(t4 + raHoldMin)
	if pub(t4+raHoldMin) != a("fe80::a") {
		t.Errorf("a router whose check came up was held for the doubled time: %v", pub(t4+raHoldMin))
	}
	// The hold stops at the bound: a is given up again each time its hold has run out.
	var g raHeard
	g.hear("wan1", raRouter{Addr: a("fe80::a"), Lifetime: 100 * time.Hour, Pref: "medium", Heard: now})
	g.hear("wan1", raRouter{Addr: a("fe80::b"), Lifetime: 100 * time.Hour, Pref: "medium", Heard: now})
	at := now
	var holds []time.Duration
	for i := 0; i < 7; i++ {
		g.observe("wan1", true, at)
		at = at.Add(raTryFor + time.Second)
		g.observe("wan1", true, at)
		holds = append(holds, g.failed["wan1"][a("fe80::a")].Hold)
		at = at.Add(g.failed["wan1"][a("fe80::a")].Hold)
		if b, _ := g.best("wan1", at); b.Addr != a("fe80::a") {
			t.Fatalf("round %d: the router is not tried after its hold: %v", i, b.Addr)
		}
	}
	want := []time.Duration{2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, raHoldMax, raHoldMax, raHoldMax}
	if !slices.Equal(holds, want) {
		t.Errorf("holds %v, want %v", holds, want)
	}
	// Control: with the other router gone, the given-up one is still the default, as before.
	var one raHeard
	one.hear("wan1", raRouter{Addr: a("fe80::a"), Lifetime: 30 * time.Minute, Pref: "medium", Heard: now})
	one.observe("wan1", true, now)
	one.observe("wan1", true, now.Add(time.Minute))
	if b, ok := one.best("wan1", now.Add(90*time.Second)); !ok || b.Addr != a("fe80::a") {
		t.Errorf("the only router was given up: %v %v", b, ok)
	}
}

// A-3729: a check that follows the current router. Two routers advertise a default on wan1; the check is
// named by ra-default-check and has gateway=current-router. The simulated check is up while the router
// it goes by answers, with the recover and fail thresholds of the row, and starts afresh whenever its path
// changes, as a new path does. The first router dies without a last advertisement: the check goes down,
// the router is given up on, the check is given the second router's address, comes up, and the default is
// there again by the second router. The controls: a check with a fixed gateway that is truly down stays
// down and never moves; and the same check with its router alive stays up through the same time.
func TestACheckThatFollowsTheCurrentRouterMovesWithTheDefault(t *testing.T) {
	const chk = "01J0000000000000000000000K"
	for _, mode := range []struct {
		name   string
		check  map[string]any
		follow bool
	}{
		{"gateway current-router", map[string]any{"name": "far", "target": "2001:db8:fa::250", "gateway": "current-router", "source-interface": "wan1", "recover-threshold": 6}, true},
		{"target current-router", map[string]any{"name": "near", "target": "current-router", "source-interface": "wan1", "recover-threshold": 6}, true},
		{"fixed gateway, then dead (control)", map[string]any{"name": "far", "target": "2001:db8:fa::250", "gateway": "fe80::1", "source-interface": "wan1"}, false},
	} {
		t.Run(mode.name, func(t *testing.T) {
			e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
				st, ck := o["/ipv6/settings/interface"], o["/routing/check"]
				b.Put(ck.Path, row(t, ck, chk, mode.check))
				b.Put(st.Path, row(t, st, "01J0000000000000000000000A", map[string]any{"interface": "wan1", "accept-ra": "2", "ra-default-check": chk}))
			})
			now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
			var h raHeard
			alive := map[netip.Addr]bool{a("fe80::1"): true, a("fe80::2"): true}
			advertise := func(at time.Time) {
				for _, ad := range []string{"fe80::1", "fe80::2"} {
					if alive[a(ad)] {
						h.hear("wan1", raRouter{Addr: a(ad), Lifetime: 30 * time.Minute, Pref: "medium", Heard: at})
					}
				}
			}
			advertise(now)
			best := func(iface string) (raRouter, bool) { return h.best(iface, now) }
			// The simulated check: its path is what the layer gave it (or the row's own); it answers when
			// that router is alive. Fail threshold is 3 probes and recover threshold 6, at 10 s: a new router needs a minute to prove itself, longer than the 30 s a router is tried.
			type chkState struct {
				path   string
				state  string
				streak int
			}
			cs := chkState{state: "down"}
			var step func()
			step = func() {
				sets, extra := raFollow(e, best)
				h.follow(extra)
				path := mode.check["gateway"]
				if gw, ok := path.(string); ok && gw == "current-router" {
					path = ""
				}
				p, _ := path.(string)
				if p == "" && mode.follow {
					for _, s := range sets {
						p = s.Value
					}
				}
				if p != cs.path { // a new path starts afresh, down
					cs = chkState{path: p, state: "down"}
				}
				ok := p != "" && alive[a(p)]
				switch {
				case ok && cs.state == "down":
					if cs.streak++; cs.streak >= 6 {
						cs.state, cs.streak = "up", 0
					}
				case !ok && cs.state == "up":
					if cs.streak++; cs.streak >= 3 {
						cs.state, cs.streak = "down", 0
					}
				default:
					cs.streak = 0
				}
				h.observe("wan1", cs.state == "down", now)
			}
			// Routers advertise every 200 s, as a real one does within its interval: a router given up on
			// is tried again only when it advertises again.
			tick := 0
			run := func(d time.Duration) {
				for end := now.Add(d); now.Before(end); now = now.Add(10 * time.Second) {
					if tick%20 == 0 {
						advertise(now)
					}
					tick++
					step()
				}
			}
			published := func() (netip.Addr, bool) {
				rows, _ := raDefaultRows(e, best)
				if len(rows) != 1 {
					return netip.Addr{}, false
				}
				g := rows[0].Fields["gateway"].([]any)[0].(string)
				return a(g[:len(g)-len("%wan1")]), cs.state == "up"
			}
			if !mode.follow {
				// The control: its router answers, then dies while the second still answers. A check on a
				// fixed address stays down, and nothing is published as up, for the whole time.
				run(2 * time.Minute)
				if _, up := published(); !up {
					t.Fatalf("the fixed check did not come up with its router alive: %+v", cs)
				}
				alive[a("fe80::1")] = false
				run(10 * time.Minute)
				if _, up := published(); up || cs.state != "down" {
					t.Errorf("a fixed gateway that is down came up: %+v", cs)
				}
				if !alive[a("fe80::2")] {
					t.Error("the control's second router is not alive")
				}
				return
			}
			run(2 * time.Minute)
			if p, up := published(); !up || p != a("fe80::1") {
				t.Fatalf("before anything dies the default is %v up=%v, want fe80::1 up (%+v)", p, up, cs)
			}
			// Control: the same time passing with both alive moves nothing.
			run(5 * time.Minute)
			if p, up := published(); !up || p != a("fe80::1") {
				t.Fatalf("the default moved with both routers alive: %v up=%v", p, up)
			}
			alive[a("fe80::1")] = false
			var back time.Duration
			for d := time.Duration(0); d < 10*time.Minute; d += 10 * time.Second {
				run(10 * time.Second)
				if p, up := published(); up && p == a("fe80::2") {
					back = d
					break
				}
			}
			if back == 0 {
				p, up := published()
				t.Fatalf("the default never came back by the second router: %v up=%v %+v", p, up, cs)
			}
			t.Logf("%s: the default was back by fe80::2 %s after fe80::1 died", mode.name, back)
			if cs.path != "fe80::2" {
				t.Errorf("the check goes by %q, want fe80::2", cs.path)
			}
		})
	}
}

// The routers given up on are forgotten with the router once their hold is over, so a flood of
// advertisements from changing sources cannot grow the list for ever. Controls: a router still kept stays
// on it, and one that is gone but still held stays until the hold ends (A-3407).
func TestGivenUpRoutersAreForgottenWithTheRouter(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var h raHeard
	keep := raRouter{Addr: a("fe80::1"), Lifetime: time.Hour, Pref: "medium", Heard: now}
	gone := raRouter{Addr: a("fe80::2"), Lifetime: 30 * time.Second, Pref: "high", Heard: now}
	zero := raRouter{Addr: a("fe80::3"), Lifetime: time.Hour, Pref: "low", Heard: now}
	h.hear("wan1", keep)
	h.hear("wan1", gone)
	h.hear("wan1", zero)
	over := raGiveUp{At: now.Add(-time.Hour), Hold: raHoldMin}
	h.failed = map[string]map[netip.Addr]raGiveUp{"wan1": {keep.Addr: over, gone.Addr: over, zero.Addr: over}}
	zero.Lifetime = 0
	h.hear("wan1", zero)
	if _, there := h.failed["wan1"][zero.Addr]; there {
		t.Error("a router that said lifetime 0 is still on the given-up list after its hold")
	}
	h.expire(now.Add(time.Minute))
	if _, there := h.failed["wan1"][gone.Addr]; there {
		t.Error("an expired router is still on the given-up list after its hold")
	}
	if _, there := h.failed["wan1"][keep.Addr]; !there {
		t.Error("a router still kept was forgotten, so the check's choice would not hold")
	}
	// Control: a router that is gone but held (its hold has not run out) stays held.
	held := raRouter{Addr: a("fe80::9"), Lifetime: 10 * time.Second, Pref: "low", Heard: now}
	h.hear("wan1", held)
	h.failed["wan1"][held.Addr] = raGiveUp{At: now, Hold: raHoldMin}
	h.expire(now.Add(30 * time.Second))
	if _, there := h.failed["wan1"][held.Addr]; !there {
		t.Error("a held router that expired was forgotten before its hold ended")
	}
	h.expire(now.Add(raHoldMin + time.Second))
	if _, there := h.failed["wan1"][held.Addr]; there {
		t.Error("the router's hold ended and it is still on the list")
	}
	// A flood of one-shot routers from changing addresses leaves the list no longer than the holds.
	at := now.Add(time.Hour)
	for i := 0; i < 400; i++ {
		x := raRouter{Addr: netip.AddrFrom16([16]byte{0xfe, 0x80, 14: byte(i >> 8), 15: byte(i + 10)}), Lifetime: time.Second, Pref: "low", Heard: at}
		h.hear("wan1", x)
		h.failed["wan1"][x.Addr] = raGiveUp{At: at, Hold: raHoldMin}
		at = at.Add(30 * time.Second)
		h.expire(at)
	}
	if n := len(h.failed["wan1"]); n > 6 {
		t.Errorf("%d routers on the given-up list after a flood of one every 30 s with a 2 minute hold", n)
	}
}
