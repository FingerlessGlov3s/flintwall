package engine

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

type fakeBox struct {
	addrs   map[string][]KernelAddr
	pools   map[string]netip.Prefix
	aliases map[string][]netip.Addr
	web     map[bool]netip.Addr
	webAsks int
	webFrom []netip.Addr
	fail    error
	last    Report
}

func (b *fakeBox) Addresses(_ context.Context, n string) ([]KernelAddr, error) {
	if b.fail != nil {
		return nil, b.fail
	}
	return b.addrs[n], nil
}
func (b *fakeBox) PoolPrefix(_ context.Context, n string) (netip.Prefix, error) {
	return b.pools[n], nil
}
func (b *fakeBox) Alias(_ context.Context, n string) ([]netip.Addr, error) { return b.aliases[n], nil }
func (b *fakeBox) Web(_ context.Context, local netip.Addr, v6 bool) (netip.Addr, error) {
	b.webAsks++
	b.webFrom = append(b.webFrom, local)
	return b.web[v6], nil
}
func (b *fakeBox) Report(_ context.Context, r Report) { b.last = r }

type fakeSender struct {
	sent    []Update
	answers []Result
}

func (s *fakeSender) Send(_ context.Context, u Update) Result {
	s.sent = append(s.sent, u)
	if len(s.answers) > 0 {
		r := s.answers[0]
		s.answers = s.answers[1:]
		return r
	}
	return Result{Message: "good"}
}

type fakeChecker struct {
	answer []netip.Addr
	err    error
}

func (c *fakeChecker) Lookup(context.Context, string) ([]netip.Addr, error) { return c.answer, c.err }

func ka(p string, flags ...string) KernelAddr {
	a := KernelAddr{Prefix: netip.MustParsePrefix(p), Interface: "wan0"}
	for _, f := range flags {
		switch f {
		case "temporary":
			a.Temporary = true
		case "deprecated":
			a.Deprecated = true
		case "tentative":
			a.Tentative = true
		case "dad-failed":
			a.DadFailed = true
		case "secondary":
			a.Secondary = true
		}
	}
	return a
}

var t0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func src(t *testing.T, v string, v6 bool) Source {
	s, err := ParseSource(v, v6)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func setup(t *testing.T) (*fakeBox, *fakeSender, Settings) {
	b := &fakeBox{addrs: map[string][]KernelAddr{
		"wan0": {ka("192.0.2.10/24"), ka("2001:db8:1::10/64"), ka("fe80::1/64")},
	}, pools: map[string]netip.Prefix{}, aliases: map[string][]netip.Addr{}, web: map[bool]netip.Addr{}}
	s := Defaults()
	s.Hostname, s.Config = "home.example.net", "c1"
	s.V4 = []Source{src(t, "wan0", false)}
	s.V6 = []Source{src(t, "wan0", true)}
	return b, &fakeSender{}, s
}

// Each kind of IPv6 address that mustn't be published is passed over, beside a stable global one
// that is chosen as the control; with only the excluded kinds, nothing is.
func TestChooseIPv6(t *testing.T) {
	good := ka("2001:db8:1::10/64")
	for _, bad := range []KernelAddr{ka("2001:db8:1::99/64", "temporary"), ka("2001:db8:1::98/64", "deprecated"),
		ka("2001:db8:1::97/64", "tentative"), ka("2001:db8:1::96/64", "dad-failed"), ka("fe80::1/64"), ka("fd00::1/64"), ka("::1/128")} {
		seen := map[string]time.Time{bad.Prefix.Addr().String(): t0.Add(-time.Hour)}
		got, ok := Choose([]KernelAddr{bad, good}, true, false, netip.Prefix{}, seen, t0)
		if !ok || got != good.Prefix.Addr() {
			t.Errorf("with %+v: chose %s", bad, got)
		}
		if got, ok := Choose([]KernelAddr{bad}, true, false, netip.Prefix{}, map[string]time.Time{}, t0); ok {
			t.Errorf("only %+v: chose %s", bad, got)
		}
	}
	// ULA when asked for.
	if got, ok := Choose([]KernelAddr{ka("fd00::1/64")}, true, true, netip.Prefix{}, nil, t0); !ok || got.String() != "fd00::1" {
		t.Errorf("ULA with include-ula: %s %v", got, ok)
	}
	// The oldest of two stable ones, whatever their order or value.
	seen := map[string]time.Time{}
	Choose([]KernelAddr{ka("2001:db8:1::ff/64")}, true, false, netip.Prefix{}, seen, t0)
	got, _ := Choose([]KernelAddr{ka("2001:db8:1::1/64"), ka("2001:db8:1::ff/64")}, true, false, netip.Prefix{}, seen, t0.Add(time.Hour))
	if got.String() != "2001:db8:1::ff" {
		t.Errorf("oldest: %s", got)
	}
	// Within a pool's prefix.
	got, _ = Choose([]KernelAddr{ka("2001:db8:1::1/64"), ka("2001:db8:2::1/64")}, true, false, netip.MustParsePrefix("2001:db8:2::/48"), nil, t0)
	if got.String() != "2001:db8:2::1" {
		t.Errorf("within: %s", got)
	}
	// IPv4: the primary over a secondary, and never link-local.
	got, _ = Choose([]KernelAddr{ka("192.0.2.20/24", "secondary"), ka("169.254.1.1/16"), ka("192.0.2.30/24")}, false, false, netip.Prefix{}, nil, t0)
	if got.String() != "192.0.2.30" {
		t.Errorf("IPv4: %s", got)
	}
}

func TestParseSourceAndHostIn(t *testing.T) {
	for v, kind := range map[string]string{"wan0": "interface", "wan0@pd": "pool", "alias:printer": "alias", "web:wan0": "web", "2001:db8::5": "literal"} {
		s, err := ParseSource(v, true)
		if err != nil || s.Kind != kind || s.String() != v {
			t.Errorf("%s: %+v %v", v, s, err)
		}
	}
	for _, v := range []string{"192.0.2.1", "wan 0", "", "alias:", "fe80::1%wan0"} {
		if _, err := ParseSource(v, true); err == nil {
			t.Errorf("IPv6 %q accepted", v)
		}
	}
	for _, v := range []string{"2001:db8::1", "wan0@pd", "alias:x", "::ffff:192.0.2.1"} {
		if _, err := ParseSource(v, false); err == nil {
			t.Errorf("IPv4 %q accepted", v)
		}
	}
	if a := HostIn(netip.MustParsePrefix("2001:db8:5:6::/64"), netip.MustParseAddr("::10")); a.String() != "2001:db8:5:6::10" {
		t.Errorf("HostIn: %s", a)
	}
	if a := HostIn(netip.MustParsePrefix("2001:db8:5:6::/60"), netip.MustParseAddr("::7:0:0:0:10")); a.String() != "2001:db8:5:7::10" {
		t.Errorf("HostIn /60: %s", a)
	}
}

// T-DDNS-1's logic: the first step sends both families; a temporary address appearing sends
// nothing (the control is the stable address changing, which does); a change within min-interval
// waits for it and is sent after.
func TestChangesAndMinInterval(t *testing.T) {
	b, s, set := setup(t)
	e := New(set, b, s, nil, State{})
	ctx := context.Background()
	e.Step(ctx, t0)
	if len(s.sent) != 1 || !reflect.DeepEqual(strs(s.sent[0].V4), []string{"192.0.2.10"}) || !reflect.DeepEqual(strs(s.sent[0].V6), []string{"2001:db8:1::10"}) {
		t.Fatalf("first: %+v", s.sent)
	}
	if s.sent[0].Local4.String() != "192.0.2.10" || s.sent[0].Local6.String() != "2001:db8:1::10" {
		t.Fatalf("local: %+v", s.sent[0])
	}
	b.addrs["wan0"] = append(b.addrs["wan0"], ka("2001:db8:1::abcd/64", "temporary"))
	e.Step(ctx, t0.Add(5*time.Minute))
	if len(s.sent) != 1 || b.last.State != "ok" {
		t.Fatalf("a temporary address sent an update: %d, %s", len(s.sent), b.last.State)
	}
	b.addrs["wan0"][0] = ka("192.0.2.11/24")
	e.Step(ctx, t0.Add(5*time.Minute+time.Second))
	if len(s.sent) != 2 {
		t.Fatalf("the stable address changing sent nothing")
	}
	b.addrs["wan0"][0] = ka("192.0.2.12/24")
	e.Step(ctx, t0.Add(5*time.Minute+30*time.Second))
	if len(s.sent) != 2 || b.last.State != "waiting" {
		t.Fatalf("within min-interval: %d sent, %s", len(s.sent), b.last.State)
	}
	e.Step(ctx, t0.Add(6*time.Minute+time.Second))
	if len(s.sent) != 3 || strs(s.sent[2].V4)[0] != "192.0.2.12" {
		t.Fatalf("after min-interval: %+v", s.sent)
	}
}

// Nothing changes for refresh, and it's sent again; a day short of it, it isn't.
func TestRefresh(t *testing.T) {
	b, s, set := setup(t)
	e := New(set, b, s, nil, State{})
	ctx := context.Background()
	e.Step(ctx, t0)
	e.Step(ctx, t0.Add(24*24*time.Hour))
	if len(s.sent) != 1 {
		t.Fatal("refreshed early")
	}
	e.Step(ctx, t0.Add(25*24*time.Hour))
	if len(s.sent) != 2 {
		t.Fatal("no refresh")
	}
}

// A fatal answer stops it until the config changes or update-now; a retry backs off 5 min,
// doubling, to an hour, and a success resets it.
func TestStopAndBackoff(t *testing.T) {
	b, s, set := setup(t)
	s.answers = []Result{{Outcome: Fatal, Message: "badauth"}}
	e := New(set, b, s, nil, State{})
	ctx := context.Background()
	e.Step(ctx, t0)
	b.addrs["wan0"][0] = ka("192.0.2.11/24")
	e.Step(ctx, t0.Add(time.Hour))
	if len(s.sent) != 1 || b.last.State != "stopped" {
		t.Fatalf("after badauth: %d sent, %s", len(s.sent), b.last.State)
	}
	// A restart keeps the stop.
	e = New(set, b, s, nil, e.State())
	e.Step(ctx, t0.Add(2*time.Hour))
	if len(s.sent) != 1 {
		t.Fatal("a restart cleared the stop")
	}
	set.Config = "c2"
	e = New(set, b, s, nil, e.State())
	e.Step(ctx, t0.Add(3*time.Hour))
	if len(s.sent) != 2 || b.last.State != "ok" {
		t.Fatalf("a config change didn't clear the stop: %d, %s", len(s.sent), b.last.State)
	}
	s.answers = []Result{{Outcome: Fatal, Message: "nohost"}}
	b.addrs["wan0"][0] = ka("192.0.2.12/24")
	e.Step(ctx, t0.Add(4*time.Hour))
	e.UpdateNow()
	e.Step(ctx, t0.Add(4*time.Hour+time.Second))
	if len(s.sent) != 4 || b.last.State != "ok" {
		t.Fatalf("update-now: %d, %s", len(s.sent), b.last.State)
	}

	b, s, set = setup(t)
	s.answers = []Result{{Outcome: Retry, Message: "911"}, {Outcome: Retry, Message: "911"}, {Outcome: Retry, Message: "dnserr"},
		{Outcome: Retry}, {Outcome: Retry}, {Outcome: Retry}}
	e = New(set, b, s, nil, State{})
	now := t0
	want := []time.Duration{5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour, time.Hour}
	for i, w := range want {
		e.Step(ctx, now)
		if len(s.sent) != i+1 || e.State().Backoff != w {
			t.Fatalf("try %d: %d sent, backoff %s, want %s", i, len(s.sent), e.State().Backoff, w)
		}
		e.Step(ctx, now.Add(w-time.Second))
		if len(s.sent) != i+1 || b.last.State != "backoff" {
			t.Fatalf("try %d: sent within the backoff", i)
		}
		now = now.Add(w)
	}
	e.Step(ctx, now)
	if e.State().Backoff != 0 || b.last.State != "ok" {
		t.Fatalf("a success didn't reset: %s %s", e.State().Backoff, b.last.State)
	}
}

// A source that can't be read sends nothing rather than half the set; with it readable again, it
// sends, as the control.
func TestSourceErrorSendsNothing(t *testing.T) {
	b, s, set := setup(t)
	b.fail = errors.New("no such interface view")
	e := New(set, b, s, nil, State{})
	e.Step(context.Background(), t0)
	if len(s.sent) != 0 || b.last.State != "error" {
		t.Fatalf("%d sent, %s", len(s.sent), b.last.State)
	}
	b.fail = nil
	e.Step(context.Background(), t0.Add(time.Second))
	if len(s.sent) != 1 {
		t.Fatal("not sent once readable")
	}
}

// on-loss=keep sends nothing for a family that's gone; remove deletes its set, where the protocol
// can, and keep's control is that the other family's change is still sent alone.
func TestOnLoss(t *testing.T) {
	for _, mode := range []string{"keep", "remove"} {
		b, s, set := setup(t)
		set.OnLoss, set.CanRemove = mode, true
		e := New(set, b, s, nil, State{})
		ctx := context.Background()
		e.Step(ctx, t0)
		b.addrs["wan0"] = []KernelAddr{ka("192.0.2.10/24")}
		e.Step(ctx, t0.Add(time.Hour))
		switch mode {
		case "keep":
			if len(s.sent) != 1 {
				t.Fatalf("keep sent: %+v", s.sent[1:])
			}
			b.addrs["wan0"] = []KernelAddr{ka("192.0.2.20/24")}
			e.Step(ctx, t0.Add(2*time.Hour))
			if len(s.sent) != 2 || !s.sent[1].Touch4 || s.sent[1].Touch6 {
				t.Fatalf("keep: the IPv4 change: %+v", s.sent)
			}
			b.addrs["wan0"] = nil
			e.Step(ctx, t0.Add(3*time.Hour))
			if len(s.sent) != 2 || b.last.State != "no-address" {
				t.Fatalf("keep with nothing: %d %s", len(s.sent), b.last.State)
			}
		case "remove":
			if len(s.sent) != 2 || !s.sent[1].Touch6 || len(s.sent[1].V6) != 0 || !s.sent[1].Touch4 {
				t.Fatalf("remove: %+v", s.sent)
			}
		}
	}
}

// web: asks the check URL from the interface's own address, no more than once per check-interval
// unless the interface's addresses changed; the address it answers is what's sent.
func TestWebSource(t *testing.T) {
	b, s, set := setup(t)
	b.addrs["wan0"] = []KernelAddr{ka("10.0.0.2/24")}
	b.web[false] = netip.MustParseAddr("198.51.100.7")
	set.V4, set.V6 = []Source{src(t, "web:wan0", false)}, nil
	e := New(set, b, s, nil, State{})
	ctx := context.Background()
	e.Step(ctx, t0)
	if len(s.sent) != 1 || s.sent[0].V4[0].String() != "198.51.100.7" || b.webFrom[0].String() != "10.0.0.2" || s.sent[0].Local4.String() != "10.0.0.2" {
		t.Fatalf("sent %+v from %v", s.sent, b.webFrom)
	}
	e.Step(ctx, t0.Add(time.Minute))
	if b.webAsks != 1 {
		t.Fatalf("asked %d times within check-interval", b.webAsks)
	}
	e.Invalidate()
	b.web[false] = netip.MustParseAddr("198.51.100.8")
	e.Step(ctx, t0.Add(2*time.Minute))
	if b.webAsks != 2 || len(s.sent) != 2 {
		t.Fatalf("after an address change: %d asks, %d sent", b.webAsks, len(s.sent))
	}
	// A private interface address alone is published with a note saying so.
	b, s, set = setup(t)
	b.addrs["wan0"] = []KernelAddr{ka("10.0.0.2/24")}
	set.V6 = nil
	e = New(set, b, s, nil, State{})
	e.Step(ctx, t0)
	if len(b.last.Notes) == 0 {
		t.Fatal("no note for a private address")
	}
}

// <interface>@<pool> takes the address in the pool's prefix; alias: the alias's addresses; a
// literal itself; all in one set.
func TestPoolAliasLiteral(t *testing.T) {
	b, s, set := setup(t)
	b.addrs["lan0"] = []KernelAddr{ka("2001:db8:1::1/64"), ka("2001:db8:9:1::1/64")}
	b.pools["pd"] = netip.MustParsePrefix("2001:db8:9::/48")
	b.aliases["nas"] = []netip.Addr{netip.MustParseAddr("2001:db8:9:1::10")}
	set.V6 = []Source{src(t, "lan0@pd", true), src(t, "alias:nas", true), src(t, "2001:db8::5", true)}
	e := New(set, b, s, nil, State{})
	e.Step(context.Background(), t0)
	if got := strs(s.sent[0].V6); !reflect.DeepEqual(got, []string{"2001:db8:9:1::1", "2001:db8:9:1::10", "2001:db8::5"}) {
		t.Fatalf("%v", got)
	}
	// The pool losing its prefix: that source gives nothing, the rest still go.
	b.pools["pd"] = netip.Prefix{}
	e.Step(context.Background(), t0.Add(time.Hour))
	if got := strs(s.sent[1].V6); !reflect.DeepEqual(got, []string{"2001:db8:9:1::10", "2001:db8::5"}) {
		t.Fatalf("%v", got)
	}
}

// The authoritative answer is shown, and a mismatch flagged, for the families the record has.
func TestVerify(t *testing.T) {
	b, s, set := setup(t)
	c := &fakeChecker{answer: []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8:1::10")}}
	e := New(set, b, s, c, State{})
	e.Step(context.Background(), t0)
	if b.last.DNSMatch != "yes" || len(b.last.DNS) != 2 {
		t.Fatalf("%+v", b.last)
	}
	c.answer = []netip.Addr{netip.MustParseAddr("192.0.2.99")}
	e.Step(context.Background(), t0.Add(6*time.Minute))
	if b.last.DNSMatch != "no" {
		t.Fatalf("a mismatch: %+v", b.last)
	}
	c.err = errors.New("timeout")
	e.Step(context.Background(), t0.Add(12*time.Minute))
	if b.last.DNSMatch != "unknown" {
		t.Fatalf("a failed check: %+v", b.last)
	}
}

// A web source's answer is published only when it is a public address: a private, shared,
// loopback or link-local IPv4 answer and a unique-local, loopback or link-local IPv6 one are an
// error and nothing is sent. Control: a public answer of each family is sent.
func TestWebAnswerMustBePublic(t *testing.T) {
	for _, tc := range []struct {
		v6     bool
		answer string
		ok     bool
	}{
		{false, "198.51.100.7", true}, {false, "10.1.2.3", false}, {false, "127.0.0.1", false},
		{false, "100.64.0.9", false}, {false, "169.254.1.1", false}, {false, "192.168.1.1", false},
		{true, "2001:db8::7", true}, {true, "fd00::7", false}, {true, "::1", false}, {true, "fe80::7", false},
	} {
		b, s, set := setup(t)
		set.V4, set.V6 = nil, nil
		if tc.v6 {
			set.V6 = []Source{src(t, "web:wan0", true)}
		} else {
			set.V4 = []Source{src(t, "web:wan0", false)}
		}
		b.web[tc.v6] = netip.MustParseAddr(tc.answer)
		e := New(set, b, s, nil, State{})
		e.Step(context.Background(), t0)
		if tc.ok && len(s.sent) != 1 {
			t.Errorf("%s: a public answer was not sent: %+v", tc.answer, b.last)
		}
		if !tc.ok && (len(s.sent) != 0 || b.last.State != "error" || !strings.Contains(b.last.Message, "public")) {
			t.Errorf("%s: sent %d, status %q %q", tc.answer, len(s.sent), b.last.State, b.last.Message)
		}
	}
}

// A changed check URL is asked at the next step, not at the end of check-interval. The
// control: another setting changed with the URL as it was keeps the kept answer.
func TestChangedCheckURLAsksAgain(t *testing.T) {
	ctx := context.Background()
	mk := func() (*fakeBox, *fakeSender, Settings) {
		b, s, set := setup(t)
		b.addrs["wan0"] = []KernelAddr{ka("10.0.0.2/24")}
		b.web[false] = netip.MustParseAddr("198.51.100.7")
		set.V4, set.V6 = []Source{src(t, "web:wan0", false)}, nil
		set.Config, set.CheckKey = "one", "https://check.example/a|false"
		return b, s, set
	}
	b, s, set := mk()
	e := New(set, b, s, nil, State{})
	e.Step(ctx, t0)
	if b.webAsks != 1 {
		t.Fatalf("asked %d times", b.webAsks)
	}
	// Another setting changes, the URL does not: the answer is kept.
	set.Config = "two"
	e = New(set, b, s, nil, e.State())
	e.Step(ctx, t0.Add(time.Minute))
	if b.webAsks != 1 {
		t.Fatalf("the control: asked %d times with the same URL", b.webAsks)
	}
	// The URL changes: the new one is asked now, and its answer is what is sent.
	b.web[false] = netip.MustParseAddr("198.51.100.9")
	set.Config, set.CheckKey = "three", "https://other.example/b|false"
	e = New(set, b, s, nil, e.State())
	e.Step(ctx, t0.Add(2*time.Minute))
	if b.webAsks != 2 {
		t.Fatalf("the changed URL was asked %d times in all, want 2", b.webAsks)
	}
	if got := s.sent[len(s.sent)-1].V4[0].String(); got != "198.51.100.9" {
		t.Fatalf("sent %s, want the new URL's answer", got)
	}
}

// The state was written while the clock was two years ahead (a wrong hardware clock, before the
// first synchronisation), and the box restarts with the right time: the next change is sent at the first
// step, not once the clock has caught up two years later. The same state with a wait that really is ahead
// (a backoff of its own, from the right clock) is kept, as the control.
func TestAClockThatWasAheadHoldsNothingBack(t *testing.T) {
	ahead := t0.Add(2 * 365 * 24 * time.Hour)
	b, s, set := setup(t)
	e := New(set, b, s, nil, State{})
	ctx := context.Background()
	e.Step(ctx, ahead) // the update made while the clock was ahead
	if len(s.sent) != 1 {
		t.Fatalf("the first update: %d", len(s.sent))
	}
	saved := e.st
	saved.NextTry = ahead.Add(time.Hour) // as a backoff there would put it
	saved.Backoff = time.Minute
	b.addrs["wan0"][0] = ka("192.0.2.11/24")
	e2 := New(set, b, s, nil, saved)
	now := t0.Add(time.Hour) // the clock is right now, two years earlier
	e2.Step(ctx, now)
	if len(s.sent) != 1 {
		t.Fatalf("sent at once, against min-interval and the backoff: %d", len(s.sent))
	}
	e2.Step(ctx, now.Add(set.MinInterval+Defaults().MinInterval+time.Second))
	if len(s.sent) != 2 || b.last.State != "ok" {
		t.Fatalf("the change after the clock was put right: %d sent, state %s (next-try %v)", len(s.sent), b.last.State, b.last.NextTry)
	}
	// Control: a backoff that is really ahead of the clock still holds (a retry set from the right clock).
	b2, s2, set2 := setup(t)
	right := State{Config: set2.Config, Backoff: time.Minute, NextTry: t0.Add(30 * time.Second), LastResult: "busy"}
	e3 := New(set2, b2, s2, nil, right)
	e3.Step(ctx, t0)
	if len(s2.sent) != 0 || b2.last.State != "backoff" {
		t.Errorf("a real backoff was dropped: %d sent, %s", len(s2.sent), b2.last.State)
	}
}
