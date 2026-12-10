package commit_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/login"
)

// MCP-12: the audit wrote a link-local source zoned in token.refused and zoneless in commit entries, so one
// client looked like two. Now every kind of entry for one source records it the same way: a link-local IPv6
// source with its zone as it was given (the interface index form), and IPv4, IPv4-mapped and global IPv6
// as before. The expected strings are written out here, not made by the code under test.
func TestEveryAuditEntryRecordsASourceInTheSameForm(t *testing.T) {
	x := newTokenBox(t)
	rw, _ := x.token("rw", F{"scope": strs("/test:read,write"), "permissions": strs("commit"),
		"allowed-from": strs("192.0.2.0/24", "2001:db8::/32", "fe80::/64%lan0")})
	cases := []struct{ name, in, want string }{
		{"IPv4", "192.0.2.10", "192.0.2.10"},
		{"IPv4-mapped", "::ffff:192.0.2.10", "192.0.2.10"},
		{"global IPv6", "2001:db8::10", "2001:db8::10"},
		{"link-local, by index", "fe80::1%2", "fe80::1%2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := len(x.Audit())
			// A good use: the actor's source, and a commit by it.
			a := x.mustWork(rw, c.in)
			if a.Source != c.want {
				t.Errorf("the actor's source is %q, want %q", a.Source, c.want)
			}
			cand, err := x.Engine.NewCandidate(a)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := x.Engine.Add(a, cand.ID, "/test/link", F{"name": "l" + strings.NewReplacer(":", "", ".", "", "%", "").Replace(c.in)}, commit.Placement{}); err != nil {
				t.Fatal(err)
			}
			if rep, err := x.Engine.Commit(context.Background(), commit.Request{Actor: a, Candidate: cand.ID, Message: "by token"}); err != nil || rep.Status != commit.StatusApplied {
				t.Fatalf("commit: %v %+v", err, rep)
			}
			// Refusals from the same source: a wrong secret, and a token sent where none is taken.
			x.mustRefuseKeep(wrongOf(rw), c.in, "wrong secret")
			x.Clock.Advance(2 * time.Minute)
			if err := x.Engine.TokenMisuse(c.in, "a token in the query string"); err == nil {
				t.Error("a misused token was not refused")
			}
			seen := map[string]bool{}
			for _, e := range x.Audit()[before:] {
				switch e.Event {
				case "commit.start", "commit.applied", "token.refused":
					seen[e.Event] = true
					if e.Source != c.want {
						t.Errorf("%s records the source %q, want %q: %+v", e.Event, e.Source, c.want, e)
					}
				}
			}
			for _, ev := range []string{"commit.start", "commit.applied", "token.refused"} {
				if !seen[ev] {
					t.Errorf("no %s entry to check", ev)
				}
			}
			x.Clock.Advance(20 * time.Minute)
		})
	}
}

// The web's own entries take the same form: a session's source in its login entry and a refused request's.
func TestSourceStringIsOneFormForEveryKind(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.10": "192.0.2.10", "::ffff:192.0.2.10": "192.0.2.10", "2001:db8::10": "2001:db8::10",
		"fe80::1%2": "fe80::1%2", "fe80::1%lan0": "fe80::1%lan0", "fe80::1": "fe80::1",
		"2001:db8::1%2": "2001:db8::1", // a zone on any other address is not recorded
		"not an address": "not an address",
	} {
		if got := login.SourceText(in); got != want {
			t.Errorf("SourceText(%q) = %q, want %q", in, got, want)
		}
	}
}

// audit verify must pass on a log that holds both forms, the old entries without a zone and the new ones
// with, as nothing already written is changed.
func TestAuditVerifyPassesOnMixedSourceForms(t *testing.T) {
	x := newTokenBox(t)
	tok, _ := x.token("mon", F{"allowed-from": strs("192.0.2.0/24", "fe80::/64%lan0")})
	// An entry as an older build wrote it: a link-local commit source with no zone.
	old := commit.Actor{User: "olga", Via: "api", Source: "fe80::1", Token: "olga/old", Perms: commit.AllPerms()}
	c, err := x.Engine.NewCandidate(old)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.Engine.Add(old, c.ID, "/test/link", F{"name": "oldl"}, commit.Placement{}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Engine.Commit(context.Background(), commit.Request{Actor: old, Candidate: c.ID, Message: "old form"}); err != nil {
		t.Fatal(err)
	}
	x.mustRefuse(wrongOf(tok), "fe80::1%2", "wrong secret")
	forms := map[string]bool{}
	for _, e := range x.Audit() {
		if strings.HasPrefix(e.Source, "fe80::1") {
			forms[e.Source] = true
		}
	}
	if !forms["fe80::1"] || !forms["fe80::1%2"] {
		t.Fatalf("the log should hold both forms: %v", forms)
	}
	in, err := x.Engine.VerifyIntegrity(x.root)
	if err != nil || !in.OK() {
		t.Errorf("audit verify on a mixed log: %v %+v", err, in)
	}
}
