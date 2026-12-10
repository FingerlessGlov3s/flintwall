package tool

import (
	"context"
	"errors"
	"fmt"
	mathbits "math/bits"
	"strings"
	"testing"
)

// fakePath is a path with a fixed MTU. Its answer is the policy: a do-not-fragment echo is answered when the
// packet fits, and otherwise a router either names the MTU (hint) or says nothing (a black hole).
type fakePath struct {
	mtu    int
	head   int
	hint   bool
	hintAs int  // what the router names, when it isn't the truth; 0 for the truth
	local  bool // the refusal is this box's own route, as ping prints it
	big    bool // this box refuses to send it and names no number, as newer ping says
	down   bool
	tried  []int
}

func (f *fakePath) probe(_ context.Context, payload int) mtuProbe {
	f.tried = append(f.tried, payload)
	if f.down {
		return mtuProbe{Why: "timeout"}
	}
	if payload+f.head <= f.mtu {
		return mtuProbe{OK: true, Why: "ok", Host: "192.0.2.9", RTT: 0.4}
	}
	if f.big {
		return mtuProbe{Why: "local-too-big"}
	}
	if f.hint {
		h := f.mtu
		if f.hintAs != 0 {
			h = f.hintAs
		}
		if f.local {
			return mtuProbe{Why: "local-mtu", Hint: h}
		}
		return mtuProbe{Why: "fragmentation-needed", Hint: h, Host: "198.51.100.1"}
	}
	return mtuProbe{Why: "timeout"}
}

func TestSearchMTU(t *testing.T) {
	type fam struct {
		name        string
		head, floor int
	}
	fams := []fam{{"ipv4", 28, 576}, {"ipv6", 48, 1280}}
	cases := []struct {
		name   string
		mtu    int
		max    int
		hint   bool
		source string
	}{
		{"full size", 1500, 1500, false, "full-size"},
		{"full size with a hint on offer", 1500, 1500, true, "full-size"},
		{"pppoe, router names it", 1492, 1500, true, "router-hint"},
		{"pppoe, black hole", 1492, 1500, false, "probing"},
		{"lte behind a 1500 interface, black hole", 1400, 1500, false, "probing"},
		{"lte behind a 1500 interface, router names it", 1400, 1500, true, "router-hint"},
		{"tunnel at the floor, v6 minimum", 1280, 1500, false, "probing"},
		{"tunnel at the floor, v6 minimum, hint", 1280, 1500, true, "router-hint"},
		{"jumbo path, jumbo start", 9000, 9216, false, "probing"},
		{"jumbo interface, 1500 path", 1500, 9000, true, "router-hint"},
		{"one byte under the start", 1499, 1500, false, "probing"},
	}
	for _, f := range fams {
		for _, c := range cases {
			t.Run(f.name+"/"+c.name, func(t *testing.T) {
				p := &fakePath{mtu: c.mtu, head: f.head, hint: c.hint}
				r, err := searchMTU(context.Background(), p.probe, f.head, f.floor, c.max, nil)
				if err != nil {
					t.Fatal(err)
				}
				want := c.mtu - f.head // the policy's own answer, not the search's
				if r.Payload != want {
					t.Errorf("payload %d, want %d (tried %v)", r.Payload, want, p.tried)
				}
				if r.Source != c.source {
					t.Errorf("source %q, want %q", r.Source, c.source)
				}
				// The row that confirms the answer was answered, and the next size up was not: a result that
				// only read its own variable would pass without either.
				// For a hint the refusal at or above want+1 carries the router's own number, and for
				// probing alone it is a probe at want+1.
				var up, at, named bool
				for _, row := range r.Rows {
					s := row["size"].(int)
					if s == want && row["status"] == "ok" {
						at = true
					}
					if s == want+1 && row["status"] != "ok" {
						up = true
					}
					if row["mtu"] == c.mtu && s > want {
						named = true
					}
				}
				if !at {
					t.Errorf("no row shows %d bytes answered: %v", want, r.Rows)
				}
				if c.source == "probing" && !up {
					t.Errorf("no row shows %d bytes refused: %v", want+1, r.Rows)
				}
				if c.source == "router-hint" && !up && !named {
					t.Errorf("neither a refusal at %d nor the router's number is shown: %v", want+1, r.Rows)
				}
				// Bisecting is short: the preflight, the start and about log2 of the range.
				if limit := mathbits.Len(uint(c.max)) + 4; r.Probes > limit {
					t.Errorf("%d probes, limit %d", r.Probes, limit)
				}
				if c.source == "probing" && len(r.Warnings) == 0 {
					t.Errorf("a result found by probing alone carries no warning")
				}
				if c.source == "router-hint" && c.mtu >= f.floor && len(r.Warnings) != 0 {
					t.Errorf("warnings on a hinted result: %v", r.Warnings)
				}
			})
		}
	}
}

// A hint saves probes: the same path found by a router naming it takes fewer than by bisecting.
func TestSearchMTUHintIsFaster(t *testing.T) {
	with := &fakePath{mtu: 1342, head: 28, hint: true}
	without := &fakePath{mtu: 1342, head: 28}
	a, _ := searchMTU(context.Background(), with.probe, 28, 576, 1500, nil)
	b, _ := searchMTU(context.Background(), without.probe, 28, 576, 1500, nil)
	if a.Payload != b.Payload || a.Payload != 1342-28 {
		t.Fatalf("%d and %d", a.Payload, b.Payload)
	}
	if a.Probes >= b.Probes {
		t.Errorf("hint %d probes, bisecting %d", a.Probes, b.Probes)
	}
}

// The control for everything above: a target that doesn't answer a small ping is not a path with a tiny MTU.
func TestSearchMTUNeedsASmallReply(t *testing.T) {
	p := &fakePath{mtu: 1500, head: 28, down: true}
	r, err := searchMTU(context.Background(), p.probe, 28, 576, 1500, nil)
	if !errors.Is(err, errNoSmallReply) {
		t.Fatalf("err %v, result %+v", err, r)
	}
	if len(p.tried) != 1 {
		t.Errorf("the search went on after the preflight failed: %v", p.tried)
	}
}

// A router naming an MTU that the other probes contradict is not believed, and is said.
func TestSearchMTUDistrustsAContradictingHint(t *testing.T) {
	// The path is 1400; the router claims 100 (under the preflight's own size) then the search must still land on 1400.
	p := &fakePath{mtu: 1400, head: 28, hint: true, hintAs: 100}
	r, err := searchMTU(context.Background(), p.probe, 28, 576, 1500, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Payload != 1400-28 {
		t.Errorf("payload %d", r.Payload)
	}
	if r.Source != "probing" {
		t.Errorf("source %q", r.Source)
	}
	if !strings.Contains(strings.Join(r.Warnings, " "), "ignored") {
		t.Errorf("no warning that the hint was ignored: %v", r.Warnings)
	}
}

// A router that names an MTU too high leaves the search to bisect on from there.
func TestSearchMTUHintTooHigh(t *testing.T) {
	p := &fakePath{mtu: 1400, head: 28, hint: true, hintAs: 1450}
	r, err := searchMTU(context.Background(), p.probe, 28, 576, 1500, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Payload != 1400-28 {
		t.Errorf("payload %d (tried %v)", r.Payload, p.tried)
	}
	if r.Source != "probing" {
		t.Errorf("a false hint was reported as confirmed: %q", r.Source)
	}
}

// A path under the protocol's floor is reported, with a warning that something filters.
func TestSearchMTUUnderTheFloor(t *testing.T) {
	for _, c := range []struct {
		head, floor, mtu int
	}{{28, 576, 500}, {48, 1280, 1000}} {
		p := &fakePath{mtu: c.mtu, head: c.head}
		r, err := searchMTU(context.Background(), p.probe, c.head, c.floor, 1500, nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.Payload != c.mtu-c.head {
			t.Errorf("mtu %d: payload %d", c.mtu, r.Payload)
		}
		if !strings.Contains(strings.Join(r.Warnings, " "), fmt.Sprint(c.floor)) {
			t.Errorf("mtu %d: no floor warning: %v", c.mtu, r.Warnings)
		}
	}
}

// A size that worked once and then doesn't is a path that drops packets, and the result says it may be low.
func TestSearchMTUUnsteadyPath(t *testing.T) {
	calls := map[int]int{}
	probe := func(_ context.Context, payload int) mtuProbe {
		calls[payload]++
		switch {
		case payload+28 > 1400:
			return mtuProbe{Why: "timeout"}
		case payload == 1372 && calls[payload] > 1:
			return mtuProbe{Why: "timeout"}
		}
		return mtuProbe{OK: true, Why: "ok", RTT: 1}
	}
	r, err := searchMTU(context.Background(), probe, 28, 576, 1500, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(r.Warnings, " "), "unsteady") {
		t.Errorf("no warning: %v", r.Warnings)
	}
}

func TestSearchMTURefusals(t *testing.T) {
	p := &fakePath{mtu: 1500, head: 28}
	if _, err := searchMTU(context.Background(), p.probe, 28, 576, 80, nil); err == nil {
		t.Error("a start with no room above the preflight was accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := searchMTU(ctx, p.probe, 28, 576, 1500, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("a stopped run: %v", err)
	}
	bad := func(context.Context, int) mtuProbe { return mtuProbe{Err: "ping: operation not permitted"} }
	if _, err := searchMTU(context.Background(), bad, 28, 576, 1500, nil); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Errorf("a probe that couldn't run: %v", err)
	}
}

func TestSearchMTUEmitsEveryProbe(t *testing.T) {
	p := &fakePath{mtu: 1400, head: 28, hint: true}
	var seen []string
	r, _ := searchMTU(context.Background(), p.probe, 28, 576, 1500, func(row map[string]any) { seen = append(seen, pmtuText(row)) })
	if len(seen) != r.Probes || len(seen) != len(p.tried) {
		t.Errorf("%d shown, %d counted, %d sent", len(seen), r.Probes, len(p.tried))
	}
	if !strings.Contains(strings.Join(seen, "\n"), "the path says mtu 1400") {
		t.Errorf("the router's number isn't shown:\n%s", strings.Join(seen, "\n"))
	}
}

func TestCheckDiscover(t *testing.T) {
	for _, k := range []string{"size", "count", "pattern", "arp-ping", "nd-ping"} {
		var v any = 8
		if k == "arp-ping" || k == "nd-ping" {
			v = true
		}
		if checkDiscover(map[string]any{k: v}) == nil {
			t.Errorf("discover-mtu with %s was allowed", k)
		}
	}
	if err := checkDiscover(map[string]any{"interface": "wan0", "timeout": "2s"}); err != nil {
		t.Error(err)
	}
}

// ping's output, as iputils prints it, read into what the search needs, on both families. Each refusal has
// a reply beside it as its control: a reply is a yes and a refusal is not.
func TestReadProbe(t *testing.T) {
	cases := []struct {
		name, out, err string
		ok             bool
		hint           int
		why, host      string
	}{
		{"v4 reply", "PING 192.0.2.2 (192.0.2.2) 1472(1500) bytes of data.\n1480 bytes from 192.0.2.2: icmp_seq=1 ttl=63 time=0.412 ms\n", "", true, 0, "ok", "192.0.2.2"},
		{"v6 reply", "1240 bytes from 2001:db8::2: icmp_seq=1 ttl=63 time=0.5 ms\n", "", true, 0, "ok", "2001:db8::2"},
		{"v4 router names it", "From 198.51.100.1 icmp_seq=1 Frag needed and DF set (mtu = 1400)\n", "", false, 1400, "fragmentation-needed", "198.51.100.1"},
		{"v6 router names it", "From 2001:db8::1 icmp_seq=1 Packet too big: mtu = 1280\n", "", false, 1280, "packet-too-big", "2001:db8::1"},
		{"v4 this box's route names it", "", "ping: local error: message too long, mtu=1400\nping: local error: message too long, mtu=1400\n", false, 1400, "local-mtu", ""},
		{"v6 this box's route names it", "", "ping: local error: message too long, mtu=1280\n", false, 1280, "local-mtu", ""},
		{"v4 this box refuses, as 20250605 prints it", "no answer yet for icmp_seq=1\n\n--- 192.0.2.77 ping statistics ---\n2 packets transmitted, 0 received, +2 errors, 100% packet loss, time 202ms\n", "ping: sendmsg: Message too large\nping: sendmsg: Message too large\n", false, 0, "local-too-big", ""},
		{"v6 this box refuses, as 20250605 prints it", "no answer yet for icmp_seq=1\n", "ping: sendmsg: Message too large\n", false, 0, "local-too-big", ""},
		{"black hole", "no answer yet for icmp_seq=1\nno answer yet for icmp_seq=2\n", "", false, 0, "timeout", ""},
		{"a reply among refusals still counts", "From 198.51.100.1 icmp_seq=1 Frag needed and DF set (mtu = 1400)\n64 bytes from 192.0.2.2: icmp_seq=2 ttl=63 time=1 ms\n", "", true, 0, "ok", "192.0.2.2"},
		{"unreachable names no MTU", "From 198.51.100.1 icmp_seq=1 Destination Host Unreachable\n", "", false, 0, "timeout", ""},
	}
	for _, c := range cases {
		got := readProbe(c.out, c.err, nil)
		if got.OK != c.ok || got.Hint != c.hint || got.Why != c.why || got.Host != c.host || got.Err != "" {
			t.Errorf("%s: %+v, want ok=%v hint=%d why=%q host=%q", c.name, got, c.ok, c.hint, c.why, c.host)
		}
	}
	// A ping that refused its settings says so on stdout, for a setting it refuses.
	if got := readProbe("ping: cannot flood; minimal interval allowed for user is 200ms\n", "", errors.New("exit status 2")); got.Err == "" || got.Why == "ok" {
		t.Errorf("a refusal on stdout read as a size that failed: %+v", got)
	}
	// A ping that couldn't run at all is an error, not a size that failed: nothing it said would be a measurement.
	if got := readProbe("", "ping: socket: Operation not permitted\n", errors.New("exit status 2")); got.Err == "" {
		t.Errorf("a ping that couldn't open its socket read as a black hole: %+v", got)
	}
}

// A limit that this box's own route names is the box's, not the far path's, and is labelled so.
func TestSearchMTULocalRoute(t *testing.T) {
	for _, head := range []int{28, 48} {
		p := &fakePath{mtu: 1400, head: head, hint: true, local: true}
		r, err := searchMTU(context.Background(), p.probe, head, 576, 1500, nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.Payload != 1400-head || r.Source != "local" {
			t.Errorf("head %d: payload %d source %q", head, r.Payload, r.Source)
		}
		if !strings.Contains(strings.Join(r.Warnings, " "), "own route") {
			t.Errorf("head %d: no warning: %v", head, r.Warnings)
		}
	}
}

// A box that refuses to send and names no number, as newer ping says, is found by bisecting and labelled local.
func TestSearchMTULocalTooBig(t *testing.T) {
	for _, head := range []int{28, 48} {
		p := &fakePath{mtu: 1400, head: head, big: true}
		r, err := searchMTU(context.Background(), p.probe, head, 576, 1500, nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.Payload != 1400-head || r.Source != "local" {
			t.Errorf("head %d: payload %d source %q", head, r.Payload, r.Source)
		}
		if w := strings.Join(r.Warnings, " "); !strings.Contains(w, "own route") || strings.Contains(w, "no router's answer") {
			t.Errorf("head %d: %v", head, r.Warnings)
		}
	}
	// The control: the same path with silent drops is probing, and says a filter looks the same.
	p := &fakePath{mtu: 1400, head: 28}
	if r, _ := searchMTU(context.Background(), p.probe, 28, 576, 1500, nil); r.Source != "probing" {
		t.Errorf("silent drops read as %q", r.Source)
	}
}

// A router naming an MTU under a size that has already been answered is wrong, whatever it says, and is not
// tried: the size that worked is the proof.
func TestSearchMTUHintBelowAnAnsweredSize(t *testing.T) {
	for _, head := range []int{28, 48} {
		p := &fakePath{mtu: 1400, head: head, hint: true, hintAs: 70}
		r, err := searchMTU(context.Background(), p.probe, head, 576, 1500, nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.Payload != 1400-head {
			t.Errorf("head %d: payload %d (tried %v)", head, r.Payload, p.tried)
		}
		if r.Source != "probing" || !strings.Contains(strings.Join(r.Warnings, " "), "ignored") {
			t.Errorf("head %d: source %q, warnings %v", head, r.Source, r.Warnings)
		}
		for _, s := range p.tried {
			if s < smallPayload {
				t.Errorf("head %d: a size under the preflight's was tried: %v", head, p.tried)
			}
		}
	}
}

// A run that is stopped says nothing of the size it was stopped on: a stopped ping still prints a summary,
// which reads as no reply. The control is the same path run to the end.
func TestSearchMTUStopped(t *testing.T) {
	for _, stopAt := range []int{56, 1472, 764, 1372} { // the preflight, the start, a bisecting probe and the re-check
		ctx, cancel := context.WithCancel(context.Background())
		p := &fakePath{mtu: 1400, head: 28}
		seen := map[int]int{}
		probe := func(c context.Context, payload int) mtuProbe {
			seen[payload]++
			// 1372 is the answer: its second probe is the re-check at the end.
			if payload == stopAt && seen[payload] == map[bool]int{true: 2, false: 1}[stopAt == 1372] {
				cancel()
			}
			return p.probe(c, payload)
		}
		r, err := searchMTU(ctx, probe, 28, 576, 1500, nil)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("stop at %d: err %v, result %+v", stopAt, err, r)
		}
		kept := 0
		for _, row := range r.Rows {
			if row["size"] == stopAt {
				kept++
			}
		}
		if want := map[bool]int{true: 1, false: 0}[stopAt == 1372]; kept != want {
			t.Errorf("stop at %d: %d rows for the size it was stopped on, want %d: the stopped probe was kept or lost: %v", stopAt, kept, want, r.Rows)
		}
	}
	p := &fakePath{mtu: 1400, head: 28}
	if r, err := searchMTU(context.Background(), p.probe, 28, 576, 1500, nil); err != nil || r.Payload != 1372 {
		t.Errorf("the control: %v %+v", err, r)
	}
}

// A repeat probe that fails withdraws what a router's number had confirmed.
func TestSearchMTUFailedConfirmWithdrawsTheLabel(t *testing.T) {
	calls := map[int]int{}
	probe := func(_ context.Context, payload int) mtuProbe {
		calls[payload]++
		switch {
		case payload+28 > 1400:
			return mtuProbe{Why: "fragmentation-needed", Hint: 1400, Host: "198.51.100.1"}
		case payload == 1372 && calls[payload] > 1:
			return mtuProbe{Why: "timeout"}
		}
		return mtuProbe{OK: true, Why: "ok", RTT: 1}
	}
	r, err := searchMTU(context.Background(), probe, 28, 576, 1500, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Source == "router-hint" || r.Source == "local" {
		t.Errorf("a result its own repeat probe contradicted is still %q", r.Source)
	}
	if w := strings.Join(r.Warnings, " "); !strings.Contains(w, "unsteady") || !strings.Contains(w, "too high") {
		t.Errorf("%v", r.Warnings)
	}
}

// A router's number can equal a size that has already got through, as when its first reply was missed: it fits
// exactly, so only the byte above is checked, and it is not called a contradiction.
func TestSearchMTUHintEqualToAnAnsweredSize(t *testing.T) {
	for _, head := range []int{28, 48} {
		path := 1400 - head
		probe := func(_ context.Context, payload int) mtuProbe {
			switch {
			case payload <= path:
				return mtuProbe{OK: true, Why: "ok", RTT: 1}
			case payload <= path+8: // the router's first replies were missed, then it speaks
				return mtuProbe{Why: "fragmentation-needed", Hint: 1400, Host: "198.51.100.1"}
			}
			return mtuProbe{Why: "timeout"}
		}
		r, err := searchMTU(context.Background(), probe, head, 576, 1500, nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.Payload != path || r.Source != "router-hint" {
			t.Errorf("head %d: payload %d source %q: %v", head, r.Payload, r.Source, r.Rows)
		}
		if strings.Contains(strings.Join(r.Warnings, " "), "doesn't fit") {
			t.Errorf("head %d: a hint that fits exactly was called a contradiction: %v", head, r.Warnings)
		}
	}
}

// Ping's other errors are not a size that failed.
func TestReadProbeOtherErrors(t *testing.T) {
	summary := "no answer yet for icmp_seq=1\n\n--- 192.0.2.77 ping statistics ---\n2 packets transmitted, 0 received, +2 errors, 100% packet loss, time 202ms\n"
	for _, c := range []struct{ name, err string }{
		{"no route", "ping: sendmsg: Network is unreachable\n"},
		{"an output rule", "ping: sendmsg: Operation not permitted\n"},
	} {
		if got := readProbe(summary, c.err, nil); got.Err == "" {
			t.Errorf("%s read as a size that failed: %+v", c.name, got)
		}
	}
	// The controls: this box's own refusal and a warning are not errors.
	for _, e := range []string{"ping: sendmsg: Message too large\n", "ping: Warning: source address might be selected on device other than: wan0\n"} {
		if got := readProbe(summary, e, nil); got.Err != "" {
			t.Errorf("%q read as an error: %+v", e, got)
		}
	}
}

// A search can't outrun what a run nobody watches may take, and deadline is refused.
func TestCheckDiscoverDeadline(t *testing.T) {
	if checkDiscover(map[string]any{"deadline": "30s"}) == nil {
		t.Error("discover-mtu with deadline was allowed")
	}
}
