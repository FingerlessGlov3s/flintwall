package commit_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/store"
)

// A-5717 (MCP-24): one rule for a failed commit's reason, the report's: an actor that may read every path is
// shown it, in the report, in the revision's history (list, page and one revision) and in the audit log's
// entry for the failure (read, filtered read and export); an actor that may not is given the same held text,
// which says where the reason is read, in all of them. The stored outcome and entry keep the full text.
// The expected result comes from that policy, with root's own reads as the control that the reason is there to
// be shown at all.
func TestAFailedCommitsReasonIsHeldTheSameInEveryReader(t *testing.T) {
	b, root, _ := p5Box(t)
	ann := p5Group(t, b, root, "ops", "ann", []string{"/:read,write"}, []string{"commit"})
	olga := p5Group(t, b, root, "linkers", "olga", []string{"/test/link:read,write", "/system/logging/audit:read"}, []string{"commit"})

	b.Kernel.Inject(fake.Fault{Kind: fake.SilentDrop, KeyPrefix: "link/wan0", Op: "update"})
	c := b.Candidate(root)
	b.Set(root, c, fake.Link.Path, "wan0", F{"mtu": num(1411)})
	rep := b.Commit(root, c)
	b.Kernel.ClearFaults()
	if rep.Status != commit.StatusReverted || rep.Failed == nil {
		t.Fatalf("want a revert: %s %+v", rep.Status, rep.Failed)
	}
	full := rep.Failed.Error
	if full == "" || !strings.Contains(full, "wan0") || strings.HasPrefix(full, "withheld") {
		t.Fatalf("control: root's reason is not the full text: %q", full)
	}
	rev := rep.Rev

	// reasons reads the failure's reason out of every reader, by name.
	reasons := func(a commit.Actor) map[string]string {
		t.Helper()
		out := map[string]string{}
		l, err := b.Engine.HistoryFor(a, 0, "")
		if err != nil {
			t.Fatalf("%s: history list: %v", a.User, err)
		}
		for _, h := range l {
			if h.Rev == rev {
				out["history list"] = h.Reason
			}
		}
		pg, err := b.Engine.HistoryPageFor(a, rev+1, 5, "")
		if err != nil {
			t.Fatalf("%s: history page: %v", a.User, err)
		}
		for _, h := range pg {
			if h.Rev == rev {
				out["history page"] = h.Reason
			}
		}
		one, err := b.Engine.HistoryAtFor(a, rev)
		if err != nil {
			t.Fatalf("%s: history revision: %v", a.User, err)
		}
		out["history revision"] = one.Reason
		look := func(name string, es []store.AuditEntry, err error) {
			t.Helper()
			if err != nil {
				t.Fatalf("%s: %s: %v", a.User, name, err)
			}
			for _, en := range es {
				if en.Event == "commit.reverted" && en.Commit == rev {
					out[name] = en.Detail
				}
			}
		}
		es, err := b.Engine.AuditEntries(a, 0, 0)
		look("audit read", es, err)
		es, err = b.Engine.AuditEntriesFiltered(a, store.AuditFilter{Event: "commit.reverted"})
		look("audit filtered read", es, err)
		return out
	}
	names := []string{"history list", "history page", "history revision", "audit read", "audit filtered read"}

	// Controls: root and a reader of every path are shown the reason, the same text, in every reader.
	for _, a := range []commit.Actor{root, ann} {
		got := reasons(a)
		for _, n := range names {
			if got[n] != full && !strings.Contains(got[n], full) {
				t.Errorf("%s is not shown the reason in the %s: %q, want %q", a.User, n, got[n], full)
			}
		}
	}
	// A path-limited reader is given the held text, which says where to read it, and not the reason.
	held := reasons(olga)
	for _, n := range names {
		g, ok := held[n]
		if !ok || g == "" {
			t.Errorf("olga: the %s has no entry for the failure at all", n)
			continue
		}
		if strings.Contains(g, "wan0") || !strings.HasPrefix(g, "withheld") {
			t.Errorf("olga is shown the reason in the %s: %q", n, g)
		}
		for _, w := range []string{"may read every path", "history", "audit log"} {
			if !strings.Contains(g, w) {
				t.Errorf("the held text in the %s does not say where it is read (%q): %q", n, w, g)
			}
		}
		if g != held["history list"] {
			t.Errorf("the held text differs between readers: %s %q, history list %q", n, g, held["history list"])
		}
	}
	// The report's held text for the same fault is the same one.
	b.Kernel.Inject(fake.Fault{Kind: fake.SilentDrop, KeyPrefix: "link/wan0", Op: "update"})
	c2 := b.Candidate(olga)
	b.Set(olga, c2, fake.Link.Path, "wan0", F{"mtu": num(1412)})
	rep2 := b.Commit(olga, c2)
	b.Kernel.ClearFaults()
	if rep2.Failed == nil || rep2.Failed.Error != held["history list"] {
		t.Errorf("the report's held text %v is not the history's %q", rep2.Failed, held["history list"])
	}
	// The stored entries keep the whole reason: the unfiltered read root makes is the log's own.
	if h, err := b.Engine.History(0); err != nil {
		t.Fatal(err)
	} else {
		for _, e := range h {
			if e.Rev == rev && !strings.Contains(e.Reason, "wan0") {
				t.Errorf("the stored outcome lost its reason: %q", e.Reason)
			}
		}
	}
}
