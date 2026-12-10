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
// and in all, and audited at most once a minute per token. Over IPv4 and IPv6 sources.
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
	// Audited once a minute per token: the IPv4 burst, then the IPv6 one more than a minute later.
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
	if len(entries) == 2 && !strings.Contains(entries[1], "9 more refused") {
		t.Errorf("the second entry does not count the ones left out: %q", entries[1])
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
