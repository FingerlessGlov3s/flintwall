package commit_test

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

type driftLogBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *driftLogBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *driftLogBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// N2: a pass called for by a health check's change of state, which moves what follows the check, is the
// plan working and is no drift: its line is at info, not warning. The control is the same pass with
// another cause, which still warns "drift: putting it back" for what the kernel lost.
func TestACheckDrivenPassIsNotLoggedAsDrift(t *testing.T) {
	var buf driftLogBuf
	b := testbox.New(t, func(o *commit.Options) {
		o.Log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	a := b.Session("alice")
	b.Base(a)
	ctx := context.Background()
	for _, c := range []struct{ cause, want, not string }{
		{"periodic", "level=WARN msg=\"drift: putting it back\"", ""},
		{recon.CheckCausePrefix + "wan1-up is up", "level=INFO", "level=WARN"},
	} {
		if err := b.Kernel.Do("delete", "link/wan0", nil); err != nil {
			t.Fatal(err)
		}
		before := len(buf.String())
		if _, err := b.Engine.Reconcile(ctx, c.cause); err != nil {
			t.Fatal(err)
		}
		got := buf.String()[before:]
		var lines []string
		for _, l := range strings.Split(got, "\n") {
			if strings.Contains(l, "op=") && (strings.Contains(l, "cause=\""+c.cause+"\"") || strings.Contains(l, "cause="+c.cause)) {
				lines = append(lines, l)
			}
		}
		if len(lines) == 0 {
			t.Fatalf("%q: the pass put something back and logged nothing about it: %s", c.cause, got)
		}
		for _, l := range lines {
			if !strings.Contains(l, c.want) {
				t.Errorf("%q: line %q lacks %s", c.cause, l, c.want)
			}
			if c.not != "" && strings.Contains(l, c.not) {
				t.Errorf("%q: line %q has %s", c.cause, l, c.not)
			}
		}
	}
}

// followSub is a subsystem with one thing to make, and the differences its read-back gives: its op follows something
// that moves by design when follows is set, and so does its drift when driftFollows is.
type followSub struct {
	mu                    sync.Mutex
	pending               bool
	follows, driftFollows string
	drift                 bool
}

func (f *followSub) Name() string                                   { return "followsub" }
func (f *followSub) DependsOn() []string                            { return nil }
func (f *followSub) Desired(*schema.Effective) (recon.State, error) { return struct{}{}, nil }
func (f *followSub) Actual(context.Context) (recon.State, error)    { return struct{}{}, nil }
func (f *followSub) Check(context.Context, []recon.Op) error        { return nil }
func (f *followSub) Plan(recon.State, recon.State) []recon.Op {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.pending {
		return nil
	}
	return []recon.Op{{Kind: "create", Object: "thing", Impact: schema.Live, Follows: f.follows}}
}
func (f *followSub) Apply(context.Context, []recon.Op) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending = false
	return nil
}
func (f *followSub) Verify(context.Context, recon.State) []recon.Drift {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.drift {
		return nil
	}
	return []recon.Drift{{Object: "thing", Field: "present", Want: "installed", Got: "not yet", Follows: f.driftFollows}}
}

func linesWith(log, part string) []string {
	var out []string
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, part) {
			out = append(out, l)
		}
	}
	return out
}

// A-5405, A-5406, lab 8 finding 5. What a pass or a commit does that follows a change of our own is logged at info,
// with words that say so: an op that says what it follows (a route its check lets in) whatever woke the pass, every op
// of a pass a WAN client asked for once it published a lease, and a commit whose only difference after the apply is
// one that follows a check. The controls, each still a warning: the same op that follows nothing, the same pass with
// no such mark (periodic), and a commit with a difference that follows nothing.
func TestOwnChangesAreNotLoggedAsDrift(t *testing.T) {
	var buf driftLogBuf
	sub := &followSub{}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{sub}}, func(o *commit.Options) {
		o.Log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	a := b.Session("alice")
	b.Base(a)
	ctx := context.Background()
	set := func(pending bool, follows string) {
		sub.mu.Lock()
		sub.pending, sub.follows = pending, follows
		sub.mu.Unlock()
	}
	// An op that follows a check, in a pass a route event woke, and its control.
	for _, c := range []struct{ follows, want, not string }{
		{"its check is up", "level=INFO", "level=WARN"},
		{"", "level=WARN msg=\"drift: putting it back\"", ""},
	} {
		set(true, c.follows)
		before := len(buf.String())
		if _, err := b.Engine.Reconcile(ctx, "route"); err != nil {
			t.Fatal(err)
		}
		lines := linesWith(buf.String()[before:], "followsub: create thing")
		if len(lines) != 1 {
			t.Fatalf("follows %q: %d lines for the op: %s", c.follows, len(lines), buf.String()[before:])
		}
		if !strings.Contains(lines[0], c.want) || c.not != "" && strings.Contains(lines[0], c.not) {
			t.Errorf("follows %q: %q, want %s", c.follows, lines[0], c.want)
		}
		if c.follows != "" && !strings.Contains(lines[0], "not drift") {
			t.Errorf("follows %q: %q does not say it is not drift", c.follows, lines[0])
		}
	}
	// A pass a WAN client asked for: every op of it at info, the lost link's included; the control is periodic.
	for _, c := range []struct {
		ctx  context.Context
		want string
	}{
		{recon.WithFollows(ctx, "what a WAN client published"), "level=INFO"},
		{ctx, "level=WARN"},
	} {
		if err := b.Kernel.Do("delete", "link/wan0", nil); err != nil {
			t.Fatal(err)
		}
		set(true, "")
		before := len(buf.String())
		if _, err := b.Engine.Reconcile(c.ctx, "dhcp-client wan0 bound"); err != nil {
			t.Fatal(err)
		}
		lines := linesWith(buf.String()[before:], "op=")
		if len(lines) < 2 {
			t.Fatalf("%s: the pass logged %d ops: %s", c.want, len(lines), buf.String()[before:])
		}
		for _, l := range lines {
			if !strings.Contains(l, c.want) {
				t.Errorf("%q, want %s", l, c.want)
			}
		}
	}
	// A commit whose only difference after the apply follows a check, and its control.
	for _, c := range []struct{ follows, want, msg string }{
		{"a check changed state during the apply, and the route follows it", "level=INFO", "after apply, the kernel follows a change of our own"},
		{"", "level=WARN", "drift after apply"},
	} {
		sub.mu.Lock()
		sub.drift, sub.driftFollows = true, c.follows
		sub.mu.Unlock()
		set(true, "")
		before := len(buf.String())
		cand := b.Candidate(a)
		b.Add(a, cand, fake.Route.Path, testbox.F{"dst": "2001:db8:" + strconv.Itoa(before%9000+10) + "::/48", "via": "tun0"})
		b.MustApply(a, cand)
		lines := linesWith(buf.String()[before:], "after apply")
		if len(lines) != 1 || !strings.Contains(lines[0], c.want) || !strings.Contains(lines[0], c.msg) {
			t.Errorf("follows %q: %q, want one %s line %q", c.follows, lines, c.want, c.msg)
		}
	}
}