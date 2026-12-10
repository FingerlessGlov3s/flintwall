package commit_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// setTokenRate commits the api service's per-token request rate and burst.
func (x *tokenBox) setTokenRate(rate, burst int) {
	x.T.Helper()
	c := x.Candidate(x.root)
	if !x.Set(x.root, c, system.APIServicePath, schema.SingletonID, F{"token-request-rate": rate, "token-request-burst": burst}) {
		x.T.Fatal("set the token rate")
	}
	x.MustApply(x.root, c)
}

// A-5711: a valid token is held to the per-token request rate. The expected results come from the rate and
// burst set here: burst requests pass at once, the next is refused with ErrRateLimited (429) and E-TOKEN-10
// with the seconds to wait, another token is not held by the first's bucket, the same token is served again
// once the window has refilled one, the refusal is no refused use and no lockout, it is counted on the token
// and in all, and audited at most once a minute for each source of a token. Over IPv4 and IPv6 sources.
func TestTokenRequestRate(t *testing.T) {
	x := newAPIBox(t)
	tokA, _ := x.token("a", nil)
	tokB, _ := x.token("b", nil)
	x.setTokenRate(60, 3) // one a second, three at once
	if r, b := x.Engine.TokenRate(); r != 60 || b != 3 {
		t.Fatalf("the rate in force: %d %d, want 60 and 3", r, b)
	}
	for _, src := range []string{"192.0.2.10", "2001:db8::10"} {
		a := x.mustWork(tokA, src)
		if a.TokenID == "" {
			t.Fatal("the token's actor carries no token id")
		}
		for i := 0; i < 3; i++ {
			if _, err := x.Engine.TokenRequest(a); err != nil {
				t.Fatalf("%s: request %d within the burst of 3 refused: %v", src, i+1, err)
			}
		}
		wait, err := x.Engine.TokenRequest(a)
		var ce *commit.Error
		if !errors.As(err, &ce) || ce.Kind != commit.ErrRateLimited || ce.Problems[0].Code != "E-TOKEN-10" {
			t.Fatalf("%s: the fourth request at once: %v, want ErrRateLimited E-TOKEN-10", src, err)
		}
		if wait != time.Second {
			t.Errorf("%s: Retry-After %v, want 1s at one a second", src, wait)
		}
		if !strings.Contains(ce.Problems[0].Message, "60 a minute") {
			t.Errorf("%s: the message does not name the rate: %q", src, ce.Problems[0].Message)
		}
		// Another token is not held by the first's bucket: the control.
		b := x.mustWork(tokB, src)
		if _, err := x.Engine.TokenRequest(b); err != nil {
			t.Errorf("%s: control: another token was refused by the first's rate: %v", src, err)
		}
		// Not a refused use and no lockout: the token still authenticates from the same source, many times
		// over the lockout threshold of 5.
		for i := 0; i < 8; i++ {
			x.Engine.TokenRequest(a)
		}
		x.mustWork(tokA, src)
		// After the window, the same token is served again.
		x.Clock.Advance(time.Second)
		if _, err := x.Engine.TokenRequest(a); err != nil {
			t.Errorf("%s: a second later, one request should have refilled: %v", src, err)
		}
		if _, err := x.Engine.TokenRequest(a); err == nil {
			t.Errorf("%s: two requests passed after one second at one a second", src)
		}
		x.Clock.Advance(time.Minute)
	}
	st, _ := x.Engine.RowStatus(context.Background(), x.root, system.TokenPath, "a")
	if st["refused-uses"] != 0 {
		t.Errorf("rate refusals were counted as refused uses: %v", st["refused-uses"])
	}
	// Each family: 1 + 8 + 1 refused.
	if st["rate-limited-requests"] != int64(20) || st["last-rate-limited-at"] == nil {
		t.Errorf("the token's rate-limited-requests %v (%T), last %v, want 20", st["rate-limited-requests"], st["rate-limited-requests"], st["last-rate-limited-at"])
	}
	if stB, _ := x.Engine.RowStatus(context.Background(), x.root, system.TokenPath, "b"); stB["rate-limited-requests"] != int64(0) {
		t.Errorf("token b, never over, shows %v", stB["rate-limited-requests"])
	}
	if n := x.Engine.TokenRateLimited(); n != 20 {
		t.Errorf("all tokens: %d, want 20", n)
	}
	// Audited once a minute for each source: the IPv4 burst, then the IPv6 one a minute later.
	var entries []string
	for _, e := range x.Audit() {
		if e.Event == "token.rate-limited" {
			entries = append(entries, e.Source+" "+e.Token+" "+e.Detail)
			if e.Via != "api" || e.User != "olga" || e.Result != "denied" || e.Token != "olga/a" {
				t.Errorf("entry: %+v", e)
			}
		}
		if e.Event == "token.refused" {
			t.Errorf("a rate refusal was audited as a refused token: %+v", e)
		}
	}
	if len(entries) != 2 || !strings.HasPrefix(entries[0], "192.0.2.10 ") || !strings.HasPrefix(entries[1], "2001:db8::10 ") {
		t.Errorf("token.rate-limited entries: %q, want one for each family's burst", entries)
	}
	// Each source family has its own mark: the IPv6 burst is audited though the IPv4 one a minute earlier was.
	// Back to IPv4 a minute on: its entry counts the 9 left out of its first.
	x.Clock.Advance(time.Minute)
	a4 := x.mustWork(tokA, "192.0.2.10")
	for i := 0; i < 4; i++ {
		x.Engine.TokenRequest(a4)
	}
	var again string
	n := 0
	for _, e := range x.Audit() {
		if e.Event == "token.rate-limited" {
			n++
			again = e.Source + " " + e.Detail
		}
	}
	if n != 3 || !strings.HasPrefix(again, "192.0.2.10 ") || !strings.Contains(again, "9 more refused") {
		t.Errorf("a minute later the IPv4 source's next entry (%d entries): %q, want a third counting 9 left out", n, again)
	}
	// Both families inside one minute: each gets its own entry (the control is the one-a-minute limit per source).
	b2 := newAPIBox(t)
	tok2, _ := b2.token("a", nil)
	b2.setTokenRate(60, 1)
	for _, src := range []string{"192.0.2.10", "2001:db8::10"} {
		ac := b2.mustWork(tok2, src)
		b2.Engine.TokenRequest(ac)
		for i := 0; i < 3; i++ {
			b2.Engine.TokenRequest(ac)
		}
		b2.Clock.Advance(2 * time.Second)
	}
	var srcs []string
	for _, e := range b2.Audit() {
		if e.Event == "token.rate-limited" {
			srcs = append(srcs, e.Source)
		}
	}
	if len(srcs) != 2 || srcs[0] != "192.0.2.10" || srcs[1] != "2001:db8::10" {
		t.Errorf("both families inside a minute: entries for %q, want one for each", srcs)
	}
}

// 0 is no limit, and an actor with no token id (a session, the local socket) is never held.
func TestTokenRequestRateOffAndNotTokens(t *testing.T) {
	x := newAPIBox(t)
	tok, _ := x.token("a", nil)
	x.setTokenRate(0, 1)
	a := x.mustWork(tok, "192.0.2.10")
	for i := 0; i < 500; i++ {
		if _, err := x.Engine.TokenRequest(a); err != nil {
			t.Fatalf("rate 0 refused request %d: %v", i+1, err)
		}
	}
	x.setTokenRate(60, 1)
	if _, err := x.Engine.TokenRequest(a); err != nil {
		t.Fatalf("control: the first request at rate 60: %v", err)
	}
	if _, err := x.Engine.TokenRequest(a); err == nil {
		t.Error("control: the second at once, burst 1, passed")
	}
	for i := 0; i < 5; i++ {
		if _, err := x.Engine.TokenRequest(x.root); err != nil {
			t.Fatalf("a session's request was held by the token rate: %v", err)
		}
	}
}

// The default is the catalogue's, high enough that a busy client is not refused: 1000 at once pass.
func TestTokenRequestRateDefault(t *testing.T) {
	x := newAPIBox(t)
	tok, _ := x.token("a", nil)
	if r, b := x.Engine.TokenRate(); r != 6000 || b != 1000 {
		t.Fatalf("defaults %d %d, want 6000 and 1000", r, b)
	}
	a := x.mustWork(tok, "2001:db8::10")
	for i := 0; i < 1000; i++ {
		if _, err := x.Engine.TokenRequest(a); err != nil {
			t.Fatalf("request %d of the default burst refused: %v", i+1, err)
		}
	}
	if _, err := x.Engine.TokenRequest(a); err == nil {
		t.Error("the 1001st at once passed the default burst of 1000")
	}
}

// A-5746: a token's own rate-limit is ahead of the service's token-request-rate. The service is at 6000 a
// minute (100 a second) with a burst of 1: a token with rate-limit 1 is refused its second request a second
// after its first, where a token with none set (following the service) is served again; a token with `none` is
// held by no rate at all; a refused one waits about a minute. Over IPv4 and IPv6 sources.
func TestTokenOwnRateLimitOverridesTheService(t *testing.T) {
	x := newAPIBox(t)
	low, _ := x.token("low", F{"rate-limit": 1})
	follows, _ := x.token("follows", nil)
	free, _ := x.token("free", F{"rate-limit": "none"})
	x.setTokenRate(6000, 1)
	for _, src := range []string{"192.0.2.10", "2001:db8::10"} {
		al, af, an := x.mustWork(low, src), x.mustWork(follows, src), x.mustWork(free, src)
		for name, a := range map[string]commit.Actor{"low": al, "follows": af, "free": an} {
			if _, err := x.Engine.TokenRequest(a); err != nil {
				t.Fatalf("%s %s: the first request: %v", src, name, err)
			}
		}
		x.Clock.Advance(time.Second)
		wait, err := x.Engine.TokenRequest(al)
		var ce *commit.Error
		if !errors.As(err, &ce) || ce.Kind != commit.ErrRateLimited || ce.Problems[0].Code != "E-TOKEN-10" {
			t.Errorf("%s: the low token a second later: %v, want ErrRateLimited", src, err)
		}
		if wait < 50*time.Second || wait > 61*time.Second {
			t.Errorf("%s: the low token waits %v, want about a minute", src, wait)
		}
		if !strings.Contains(ce.Problems[0].Message, "1 a minute") {
			t.Errorf("%s: the message does not name the token's own rate: %q", src, ce.Problems[0].Message)
		}
		if _, err := x.Engine.TokenRequest(af); err != nil {
			t.Errorf("%s: control, the token that follows the service was refused: %v", src, err)
		}
		for i := 0; i < 50; i++ {
			if _, err := x.Engine.TokenRequest(an); err != nil {
				t.Fatalf("%s: a token with rate-limit none was refused on request %d: %v", src, i+1, err)
			}
		}
		x.Clock.Advance(time.Minute)
		if _, err := x.Engine.TokenRequest(al); err != nil {
			t.Errorf("%s: the low token a minute later: %v", src, err)
		}
		x.Clock.Advance(time.Minute) // its bucket full again for the next family
	}
}
