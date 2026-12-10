package bird

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/bird/ctl"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/routing"
)

// bothFamiliesCtl answers the running BIRD's import tables of both families with the given routes.
type bothFamiliesCtl struct {
	*fakeCtl
	v4, v6 ctl.Reply
}

func (c bothFamiliesCtl) Do(ctx context.Context, cmd string) (ctl.Reply, error) {
	c.cmds = append(c.cmds, cmd)
	if strings.HasPrefix(cmd, "show route") && strings.Contains(cmd, "import table") {
		switch {
		case strings.HasSuffix(cmd, ".ipv4 all"):
			return c.v4, nil
		case strings.HasSuffix(cmd, ".ipv6 all"):
			return c.v6, nil
		}
	}
	return c.fakeCtl.Do(ctx, cmd)
}

func routeLines(proto, prefix, via string) []string {
	return []string{prefix + "    unicast [" + proto + " 2026-11-15 22:34:55.448] (100) [AS64500i]", "\tvia " + via + " on vb",
		"\tbgp_origin: IGP", "\tbgp_path: 64500 64501 64502", "\tbgp_med: 100", "\tbgp_local_pref: 200", "\tbgp_community: (64500,1) (64500,2)"}
}

func replyOf(lines []string) ctl.Reply {
	rep := make(ctl.Reply, 0, len(lines))
	for _, l := range lines {
		rep = append(rep, ctl.Line{Code: lineCode(l), Text: l})
	}
	return rep
}

// What the test holds of a peer's routes while it waits for the second BIRD is a prefix and a sum for
// each, not the route: 860 bytes a route held whole, measured with 500,000 routes, against
// well under 300 here. Both families (the control is the count: every route reached the file, and the
// totals are right).
func TestFilterTestHoldsLittlePerRoute(t *testing.T) {
	r := newRig(t)
	e := effective(t, peerRows("address-families", []any{"ipv4", "ipv6"})...)
	r.commit(t, e)
	var proto string
	st, _ := r.s.Actual(context.Background())
	for n, o := range st.(State).Model.Names {
		if o.Path == routing.BGPPeerPath {
			proto = n
		}
	}
	const n = 30000
	var l4, l6 []string
	for i := 0; i < n; i++ {
		l4 = append(l4, routeLines(proto, fmt.Sprintf("10.%d.%d.0/24", i>>8&255, i&255), "192.0.2.1")...)
		l6 = append(l6, routeLines(proto, fmt.Sprintf("2001:db8:%x:%x::/64", i>>8&0xffff, i&255), "fe80::1")...)
	}
	r.s.o.Ctl = bothFamiliesCtl{fakeCtl: &fakeCtl{answers: map[string]string{}}, v4: replyOf(l4), v6: replyOf(l6)}
	r.p.pid = 4242
	var base, held runtime.MemStats
	tb := &testBird{inCount: n, outCnt: 0}
	r.s.o.StartTest = func(_ context.Context, d, conf string) (ctl.Conn, func(), error) {
		runtime.GC()
		runtime.ReadMemStats(&held)
		return tb, func() {}, nil
	}
	ctx := recon.WithActionEnv(context.Background(), &recon.ActionEnv{Running: func() *schema.Effective { return e }})
	runtime.GC()
	runtime.ReadMemStats(&base)
	out, err := r.s.filterTest(ctx, map[string]any{"examples": 3})
	if err != nil {
		t.Fatal(err)
	}
	if out["received"] != 2*n {
		t.Fatalf("received %v, want %d (both families): %v", out["received"], 2*n, out["warnings"])
	}
	per := (int64(held.HeapAlloc) - int64(base.HeapAlloc)) / (2 * n)
	t.Logf("held while the second BIRD runs: %d bytes a route", per)
	if per > 300 {
		t.Errorf("%d bytes held for each route, want well under 300", per)
	}
}

// Two filter tests don't run at once, and the next one runs after the first is done (the control).
func TestFilterTestsDoNotOverlap(t *testing.T) {
	r := newRig(t)
	e := effective(t, peerRows()...)
	r.commit(t, e)
	r.s.o.Ctl = runningCtl{fakeCtl: &fakeCtl{answers: map[string]string{}}}
	r.p.pid = 4242
	inside, release := make(chan struct{}), make(chan struct{})
	first := true
	var mu sync.Mutex
	r.s.o.StartTest = func(_ context.Context, d, conf string) (ctl.Conn, func(), error) {
		mu.Lock()
		f := first
		first = false
		mu.Unlock()
		if f {
			close(inside)
			<-release
		}
		return &testBird{inCount: 1}, func() {}, nil
	}
	ctx := recon.WithActionEnv(context.Background(), &recon.ActionEnv{Running: func() *schema.Effective { return e }})
	// With no routes the test BIRD is never started: give it one.
	r.s.o.Ctl = runningCtl{fakeCtl: &fakeCtl{answers: map[string]string{}}, rep: replyOf(routeLines("p", "203.0.113.0/24", "192.0.2.1"))}
	done := make(chan error, 1)
	go func() { _, err := r.s.filterTest(ctx, nil); done <- err }()
	<-inside
	if _, err := r.s.filterTest(ctx, nil); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Errorf("a second test while one runs: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("the first: %v", err)
	}
	if _, err := r.s.filterTest(ctx, nil); err != nil {
		t.Errorf("control: a test after the first finished: %v", err)
	}
}

// A filter test's load is bounded (A-3939): at most maxTestRoutesTotal routes over every peer and family, said
// in a warning, and a test that runs past filterTestTimeout is stopped and says so. Both families: with a total
// of 3 and two routes of each, the IPv4 pair and one IPv6 route are tested. Control: with the default bound all
// four are, and no warning of a cut.
func TestFilterTestLoadIsBounded(t *testing.T) {
	r := newRig(t)
	e := effective(t, peerRows("address-families", []any{"ipv4", "ipv6"})...)
	r.commit(t, e)
	var proto string
	st, _ := r.s.Actual(context.Background())
	for n, o := range st.(State).Model.Names {
		if o.Path == routing.BGPPeerPath {
			proto = n
		}
	}
	var l4, l6 []string
	for i := 0; i < 2; i++ {
		l4 = append(l4, routeLines(proto, fmt.Sprintf("198.51.%d.0/24", i), "192.0.2.1")...)
		l6 = append(l6, routeLines(proto, fmt.Sprintf("2001:db8:%x::/48", i), "fe80::1")...)
	}
	r.s.o.Ctl = bothFamiliesCtl{fakeCtl: &fakeCtl{answers: map[string]string{}}, v4: replyOf(l4), v6: replyOf(l6)}
	r.p.pid = 4242
	r.s.o.StartTest = func(_ context.Context, d, conf string) (ctl.Conn, func(), error) {
		return &testBird{inCount: 2, outCnt: 0}, func() {}, nil
	}
	ctx := recon.WithActionEnv(context.Background(), &recon.ActionEnv{Running: func() *schema.Effective { return e }})
	cut := func(out map[string]any) bool {
		for _, w := range out["warnings"].([]string) {
			if strings.Contains(w, "in all") {
				return true
			}
		}
		return false
	}
	out, err := r.s.filterTest(ctx, nil)
	if err != nil || out["received"] != 4 || cut(out) {
		t.Fatalf("control: the default bound: %v %v", out, err)
	}
	was := maxTestRoutesTotal
	maxTestRoutesTotal = 3
	defer func() { maxTestRoutesTotal = was }()
	r.s.o.StartTest = func(_ context.Context, d, conf string) (ctl.Conn, func(), error) {
		return &testBird{inCount: 2, outCnt: 0}, func() {}, nil
	}
	out, err = r.s.filterTest(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out["received"] != 3 || !cut(out) {
		t.Errorf("a total bound of 3: received %v, warnings %v", out["received"], out["warnings"])
	}
	maxTestRoutesTotal = was
	// The time bound: the test BIRD never comes up, and the test is stopped at the bound, saying so.
	wasT := filterTestTimeout
	filterTestTimeout = 50 * time.Millisecond
	defer func() { filterTestTimeout = wasT }()
	r.s.o.StartTest = func(ctx context.Context, d, conf string) (ctl.Conn, func(), error) {
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(10 * time.Second):
			return nil, nil, errors.New("no deadline came in ten seconds")
		}
	}
	if _, err := r.s.filterTest(ctx, nil); err == nil || !strings.Contains(err.Error(), "was stopped after") {
		t.Errorf("a test past its time: %v", err)
	}
}
