package commit_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
)

type F = testbox.F

var num = testbox.Num

func mtuOf(t *testing.T, b *testbox.Box, link string) string {
	t.Helper()
	o, ok := b.Kernel.Object("link/" + link)
	if !ok {
		t.Fatalf("link %s isn't in the kernel", link)
	}
	return o.Attrs["mtu"]
}

// T-COMMIT-1: different fields merge.
func TestTwoSessionsDifferentFieldsMerge(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	ids := b.Base(alice)

	ca, cb := b.Candidate(alice), b.Candidate(bob)
	b.Set(alice, ca, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.Set(bob, cb, fake.Link.Path, "wan0", F{"alias": "uplink"})

	b.MustApply(alice, ca)
	rep := b.MustApply(bob, cb)

	if got := mtuOf(t, b, "wan0"); got != "1400" {
		t.Errorf("alice's mtu was lost: %s", got)
	}
	o, _ := b.Kernel.Object("link/wan0")
	if o.Attrs["alias"] != "uplink" {
		t.Errorf("bob's alias was lost: %q", o.Attrs["alias"])
	}
	// Bob's commit carries only Bob's change, even though his base was older.
	if len(rep.Rows) != 1 || rep.Rows[0].ID != ids["wan0"] || len(rep.Rows[0].Fields) != 1 || rep.Rows[0].Fields[0].Name != "alias" {
		t.Errorf("bob's commit should carry only alias: %+v", rep.Rows)
	}
}

// T-COMMIT-1: the same field conflicts, listing both values, and nothing changes.
func TestTwoSessionsSameFieldConflict(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	b.Base(alice)

	ca, cb := b.Candidate(alice), b.Candidate(bob)
	b.Set(alice, ca, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.Set(bob, cb, fake.Link.Path, "wan0", F{"mtu": num(1300)})
	b.MustApply(alice, ca)

	head := b.Engine.StatusNow().Head
	before := b.Kernel.LogLen()
	rep := b.Commit(bob, cb)
	if rep.Status != commit.StatusRejected || len(rep.Conflicts) != 1 {
		t.Fatalf("want one conflict, got %s: %+v", rep.Status, rep.Conflicts)
	}
	cf := rep.Conflicts[0]
	if cf.Field != "mtu" || cf.Yours.String() != "1300" || cf.Theirs.String() != "1400" || !cf.Base.IsZero() {
		t.Errorf("conflict should list both values: %+v", cf)
	}
	if !strings.Contains(rep.Problems[0].Message, "1300") || !strings.Contains(rep.Problems[0].Message, "1400") {
		t.Errorf("the problem text should show both values: %s", rep.Problems[0].Message)
	}
	if b.Engine.StatusNow().Head != head || b.Kernel.LogLen() != before {
		t.Error("a conflict must apply nothing and record nothing")
	}
	if got := mtuOf(t, b, "wan0"); got != "1400" {
		t.Errorf("mtu changed by a refused commit: %s", got)
	}
	// The candidate survives, so its owner can resolve it.
	if _, err := b.Engine.Rebase(bob, cb, "theirs"); err != nil {
		t.Fatal(err)
	}
	info, _ := b.Engine.CandidateInfoOf(bob, cb)
	if info.Pending != 0 {
		t.Errorf("resolving with theirs should leave nothing pending: %+v", info)
	}
}

func TestRebaseOursWinsAndRefusesWithoutAChoice(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	b.Base(alice)
	ca, cb := b.Candidate(alice), b.Candidate(bob)
	b.Set(alice, ca, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.Set(bob, cb, fake.Link.Path, "wan0", F{"mtu": num(1300), "alias": "x"})
	b.MustApply(alice, ca)

	if _, err := b.Engine.Rebase(bob, cb, ""); err == nil {
		t.Fatal("rebase with conflicts and no choice should refuse")
	}
	if _, err := b.Engine.Rebase(bob, cb, "ours"); err != nil {
		t.Fatal(err)
	}
	b.MustApply(bob, cb)
	if got := mtuOf(t, b, "wan0"); got != "1300" {
		t.Errorf("ours should win after rebase: %s", got)
	}
	if o, _ := b.Kernel.Object("link/wan0"); o.Attrs["alias"] != "x" {
		t.Errorf("a non-conflicting field was lost: %+v", o.Attrs)
	}
}

// Both sessions making the same change isn't a conflict: and IPv6 spellings of one
// address are the same change.
func TestSameValueDifferentSpellingIsNotAConflict(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	b.Base(alice)
	ca, cb := b.Candidate(alice), b.Candidate(bob)
	b.Set(alice, ca, fake.Route.Path, "2001:db8:1::/48", F{"gateway": "2001:DB8::1"})
	b.Set(bob, cb, fake.Route.Path, "2001:db8:1::/48", F{"gateway": "2001:db8:0::1"})
	b.MustApply(alice, ca)
	rep := b.Commit(bob, cb)
	if rep.Status != commit.StatusNoChange {
		t.Fatalf("one address in two spellings should merge to nothing: %s %+v %+v", rep.Status, rep.Conflicts, rep.Rows)
	}
	// Positive control: a really different address does conflict.
	cc, cd := b.Candidate(alice), b.Candidate(bob)
	b.Set(alice, cc, fake.Route.Path, "2001:db8:1::/48", F{"gateway": "2001:db8::a"})
	b.Set(bob, cd, fake.Route.Path, "2001:db8:1::/48", F{"gateway": "2001:db8::b"})
	b.MustApply(alice, cc)
	if rep := b.Commit(bob, cd); rep.Status != commit.StatusRejected || len(rep.Conflicts) != 1 {
		t.Fatalf("different addresses should conflict: %s", rep.Status)
	}
}

func TestRespellingAnAddressIsNoDiff(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	if b.Set(a, c, fake.Tunnel.Path, "tun0", F{"peer-endpoint": "[2001:DB8:0::2]:51820"}) {
		t.Error("a respelt endpoint counted as a change")
	}
	if b.Set(a, c, fake.Route.Path, "2001:DB8:1:0::/48", F{"dst": "2001:0DB8:0001::/48"}) {
		t.Error("a respelt prefix counted as a change, or its selector didn't resolve")
	}
	d, err := b.Engine.Diff(a, c)
	if err != nil {
		t.Fatal(err)
	}
	if d.Pending != 0 || len(d.Rows) != 0 {
		t.Fatalf("respelling should give no diff: %+v", d)
	}
	// Positive control: a different address is a change.
	if !b.Set(a, c, fake.Tunnel.Path, "tun0", F{"peer-endpoint": "[2001:db8::3]:51820"}) {
		t.Error("a real change wasn't seen")
	}
}

func TestTwoSpellingsOfOneKeyAreADuplicate(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Add(a, c, fake.Route.Path, F{"dst": "2001:DB8:0001::/48", "via": "tun0"})
	rep := b.Commit(a, c)
	if rep.Status != commit.StatusRejected {
		t.Fatalf("a duplicate key in another spelling should be rejected: %s", rep.Status)
	}
	if !slices.ContainsFunc(rep.Problems, func(p schema.Problem) bool { return p.Rule == "unique" && p.Field == "dst" }) {
		t.Fatalf("want a unique problem on dst: %+v", rep.Problems)
	}
}

// T-COMMIT-1: rules inserted by two sessions at once both land, in a defined order,
// and neither moves any other row.
func TestTwoSessionsInsertRules(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	c0 := b.Candidate(alice)
	first := b.Add(alice, c0, fake.Policy.Path, F{"name": "first", "action": "drop"})
	last := b.Add(alice, c0, fake.Policy.Path, F{"name": "last", "action": "drop"})
	b.MustApply(alice, c0)
	_, cfg := b.Engine.Running()
	posFirst, _ := cfg.Row(fake.Policy.Path, first)
	posLast, _ := cfg.Row(fake.Policy.Path, last)

	ca, cb := b.Candidate(alice), b.Candidate(bob)
	if _, _, err := b.Engine.Add(alice, ca, fake.Policy.Path, F{"name": "from-alice", "action": "drop"}, commit.Placement{Before: "last"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Engine.Add(bob, cb, fake.Policy.Path, F{"name": "from-bob", "action": "drop"}, commit.Placement{Before: "last"}); err != nil {
		t.Fatal(err)
	}
	b.MustApply(alice, ca)
	b.MustApply(bob, cb)

	_, cfg = b.Engine.Running()
	var names []string
	for _, r := range cfg.Rows(fake.Policy.Path) {
		names = append(names, r.Get("name").Str())
	}
	if len(names) != 4 || names[0] != "first" || names[3] != "last" {
		t.Fatalf("both inserts should sit between first and last: %v", names)
	}
	if !slices.Contains(names, "from-alice") || !slices.Contains(names, "from-bob") {
		t.Fatalf("an insert was lost: %v", names)
	}
	if r, _ := cfg.Row(fake.Policy.Path, first); r.Pos != posFirst.Pos {
		t.Error("an insert moved the first row's key")
	}
	if r, _ := cfg.Row(fake.Policy.Path, last); r.Pos != posLast.Pos {
		t.Error("an insert moved the last row's key")
	}
}

func TestTwoSessionsMovingOneRowConflict(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	c0 := b.Candidate(alice)
	for _, n := range []string{"a", "b", "c"} {
		b.Add(alice, c0, fake.Policy.Path, F{"name": n, "action": "drop"})
	}
	b.MustApply(alice, c0)
	ca, cb := b.Candidate(alice), b.Candidate(bob)
	if _, err := b.Engine.Move(alice, ca, fake.Policy.Path, "c", commit.Placement{Before: "a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Engine.Move(bob, cb, fake.Policy.Path, "c", commit.Placement{Before: "b"}); err != nil {
		t.Fatal(err)
	}
	b.MustApply(alice, ca)
	rep := b.Commit(bob, cb)
	if rep.Status != commit.StatusRejected || len(rep.Conflicts) != 1 || rep.Conflicts[0].Field != "pos" {
		t.Fatalf("two moves of one row should conflict: %s %+v", rep.Status, rep.Conflicts)
	}
}

func TestRemoveConflicts(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	c0 := b.Candidate(alice)
	b.Add(alice, c0, fake.Link.Path, F{"name": "spare"})
	b.Add(alice, c0, fake.Link.Path, F{"name": "other"})
	b.MustApply(alice, c0)

	// You removed it, they changed it.
	ca, cb := b.Candidate(alice), b.Candidate(bob)
	if _, err := b.Engine.Remove(alice, ca, fake.Link.Path, "spare"); err != nil {
		t.Fatal(err)
	}
	b.Set(bob, cb, fake.Link.Path, "spare", F{"mtu": num(1400)})
	b.MustApply(bob, cb)
	if rep := b.Commit(alice, ca); rep.Status != commit.StatusRejected || len(rep.Conflicts) != 1 {
		t.Fatalf("remove against a change should conflict: %s %+v", rep.Status, rep.Conflicts)
	}
	if err := b.Engine.Discard(alice, ca); err != nil {
		t.Fatal(err)
	}

	// You changed it, they removed it.
	cc, cd := b.Candidate(alice), b.Candidate(bob)
	b.Set(alice, cc, fake.Link.Path, "other", F{"mtu": num(1400)})
	if _, err := b.Engine.Remove(bob, cd, fake.Link.Path, "other"); err != nil {
		t.Fatal(err)
	}
	b.MustApply(bob, cd)
	if rep := b.Commit(alice, cc); rep.Status != commit.StatusRejected || len(rep.Conflicts) != 1 {
		t.Fatalf("a change against a remove should conflict: %s %+v", rep.Status, rep.Conflicts)
	}
}

// R-03: a half-finished edit in one session never blocks another's commit.
func TestAStrayCandidateBlocksNobody(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	b.Base(alice)
	stray := b.Candidate(bob)
	b.Add(bob, stray, fake.Tunnel.Path, F{"name": "half-done"}) // no parent: won't validate
	ca := b.Candidate(alice)
	b.Set(alice, ca, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	rep := b.MustApply(alice, ca)
	if len(rep.Rows) != 1 {
		t.Errorf("alice's commit carried someone else's edit: %+v", rep.Rows)
	}
	if rep := b.Commit(bob, stray); rep.Status != commit.StatusRejected {
		t.Errorf("the stray candidate should fail on its own: %s", rep.Status)
	}
}

func TestCandidateSurvivesReconnectionAndRestart(t *testing.T) {
	b := testbox.New(t)
	alice := b.Session("alice")
	b.Base(alice)
	c := b.Candidate(alice)
	b.Set(alice, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.Add(alice, c, fake.Route.Path, F{"dst": "2001:DB8:2::/48", "via": "tun0"})

	// A new connection by the same user: a different session, the same candidate.
	again := b.Session("alice")
	list := b.Engine.Candidates(again)
	if len(list) != 1 || list[0].ID != c || list[0].Pending != 2 {
		t.Fatalf("reattach should find the candidate: %+v", list)
	}

	// The daemon restarting doesn't lose it, or reshape its values.
	b.Restart()
	list = b.Engine.Candidates(testbox.Admin("alice"))
	if len(list) != 1 || list[0].ID != c || list[0].Pending != 2 {
		t.Fatalf("restart lost the candidate: %+v", list)
	}
	view, err := b.Engine.View(testbox.Admin("alice"), c)
	if err != nil {
		t.Fatal(err)
	}
	rows := view.Rows(fake.Route.Path)
	if !slices.ContainsFunc(rows, func(r schema.Row) bool { return r.Get("dst").Str() == "2001:db8:2::/48" }) {
		t.Fatalf("the IPv6 route didn't survive in canonical form: %+v", rows)
	}
	b.MustApply(testbox.Admin("alice"), c)
	if got := mtuOf(t, b, "wan0"); got != "1400" {
		t.Errorf("the reattached candidate's change didn't apply: %s", got)
	}
}

func TestCandidateIsPrivateToItsOwner(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	b.Base(alice)
	c := b.Candidate(alice)
	b.Set(alice, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	if _, _, err := b.Engine.Set(bob, c, fake.Link.Path, "wan0", F{"mtu": num(1300)}, false); err == nil {
		t.Error("another user edited a candidate")
	}
	if err := b.Engine.Discard(bob, c); err == nil {
		t.Error("another user discarded a candidate")
	}
	if rep := b.Commit(bob, c); rep.Status != commit.StatusRefused {
		t.Errorf("another user committed a candidate: %s", rep.Status)
	}
	if len(b.Engine.Candidates(bob)) != 0 {
		t.Error("another user could list a candidate")
	}
	// Positive control: its owner can.
	b.MustApply(alice, c)
}

func TestCandidateExpires(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	c := b.Candidate(a)
	b.Clock.Advance(6 * 24 * time.Hour)
	b.Engine.Tick(context.Background())
	if len(b.Engine.Candidates(a)) != 1 {
		t.Fatal("a candidate expired early")
	}
	b.Clock.Advance(25 * time.Hour)
	b.Engine.Tick(context.Background())
	if len(b.Engine.Candidates(a)) != 0 {
		t.Fatal("a candidate outlived its 7 days")
	}
	if !b.HasAudit("candidate.expire") {
		t.Error("expiry wasn't audited")
	}
	_ = c
}

// T-COMMIT-2: opening and saving a form with no changes makes no diff, in any of the
// ways a form can do it.
func TestSavingAFormWithNoChangesMakesNoDiff(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)

	// A form that sends only what changed, with nothing changed.
	if changed, _, err := b.Engine.Set(a, c, fake.Link.Path, "wan0", F{}, false); err != nil || changed {
		t.Errorf("an empty save: changed=%v err=%v", changed, err)
	}
	// A bad form that writes every default back.
	if b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1500), "speed": "auto", "vlan-id": num(0), "disabled": false}) {
		t.Error("writing defaults back counted as a change")
	}
	// A whole-form save of what's already stored.
	if changed, _, err := b.Engine.Set(a, c, fake.Link.Path, "wan0", F{"name": "wan0"}, true); err != nil || changed {
		t.Errorf("a PUT of the current row: changed=%v err=%v", changed, err)
	}
	// Singleton defaults.
	if b.Set(a, c, "/system/identity", "", F{"name": "flintwall"}) {
		t.Error("the identity's default counted as a change")
	}
	// Sending a duration in another spelling.
	if b.Set(a, c, fake.Daemon.Path, "", F{"timeout": "30s", "buffer": "64K", "rate": "100M", "listen": "[2001:DB8::53]:53"}) {
		t.Error("defaults in other spellings counted as a change")
	}

	d, err := b.Engine.Diff(a, c)
	if err != nil {
		t.Fatal(err)
	}
	if d.Pending != 0 {
		t.Fatalf("no real change should mean no diff: %+v", d.Rows)
	}
	if rep := b.Commit(a, c); rep.Status != commit.StatusNoChange {
		t.Fatalf("committing no change: %s", rep.Status)
	}

	// Sparse storage: nothing went into the row but what's explicitly set.
	_, cfg := b.Engine.Running()
	r, _ := schema.FindRow(b.Registry.Object(fake.Link.Path), cfg, "wan0")
	if names := r.Names(); len(names) != 1 || names[0] != "name" {
		t.Errorf("only explicitly set fields should be stored: %v", names)
	}
}

func TestChangingBackLeavesNothingPending(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	if !b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)}) {
		t.Fatal("a real change wasn't seen")
	}
	if info, _ := b.Engine.CandidateInfoOf(a, c); info.Pending != 1 {
		t.Fatalf("pending: %+v", info)
	}
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1500)})
	if info, _ := b.Engine.CandidateInfoOf(a, c); info.Pending != 0 {
		t.Fatalf("changing back should leave nothing: %+v", info)
	}
}

func TestSparseStorageAcrossADefaultChange(t *testing.T) {
	// An unset field follows the schema's default. That's why a release changing a
	// default needs a migration pinning the old value: this is what that protects.
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	_, cfg := b.Engine.Running()
	r, _ := schema.FindRow(b.Registry.Object(fake.Link.Path), cfg, "wan0")
	if !r.Get("mtu").IsZero() {
		t.Fatal("mtu shouldn't be stored")
	}
	if got := mtuOf(t, b, "wan0"); got != "1500" {
		t.Fatalf("the kernel should have the default: %s", got)
	}
}

// R-06, at the engine: unknown fields are errors, and the value isn't repeated.
func TestUnknownFieldIsAnErrorNamingPathAndField(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	_, _, err := b.Engine.Set(a, c, fake.Link.Path, "wan0", F{"mut": num(1400), "mtu": num(1400)}, false)
	var ce *commit.Error
	if !errors.As(err, &ce) || ce.Problems[0].Field != "mut" || ce.Problems[0].Rule != "unknown-field" || ce.Problems[0].Path != fake.Link.Path {
		t.Fatalf("want an unknown-field error naming path and field: %v", err)
	}
	if info, _ := b.Engine.CandidateInfoOf(a, c); info.Pending != 0 {
		t.Fatal("a refused edit must change nothing, even its valid fields")
	}
}

func TestProblemsNamePathFieldAndRule(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	_, _, err := b.Engine.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(99999)}, false)
	var ce *commit.Error
	if !errors.As(err, &ce) {
		t.Fatal(err)
	}
	p := ce.Problems[0]
	if p.Path != fake.Link.Path || p.Field != "mtu" || p.Rule != "type" {
		t.Errorf("%+v", p)
	}
	got := p.Error()
	if !strings.Contains(got, "/test/link") || !strings.Contains(got, "mtu=99999") || !strings.Contains(got, "must be between 68 and 9000") {
		t.Errorf("message: %s", got)
	}
}

func TestReferencesAreCheckedBothWays(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	ids := b.Base(a)
	c := b.Candidate(a)

	// Removing something referenced lists who refers to it.
	_, err := b.Engine.Remove(a, c, fake.Link.Path, "wan0")
	if err == nil || !strings.Contains(err.Error(), ids["tun0"]) || !strings.Contains(err.Error(), "parent") {
		t.Fatalf("want an error listing the referrer: %v", err)
	}
	// A reference to nothing is refused when staged.
	if _, _, err := b.Engine.Add(a, c, fake.Tunnel.Path, F{"name": "x", "parent": "no-such-link"}, commit.Placement{}); err == nil {
		t.Fatal("a reference to a missing row was accepted")
	}

	// Two sessions: one removes a row while another starts referring to it. Only the
	// merge can see that, so commit-time validation must catch it.
	alice2, bob := b.Session("alice"), b.Session("bob")
	c0 := b.Candidate(alice2)
	b.Add(alice2, c0, fake.Link.Path, F{"name": "spare"})
	b.MustApply(alice2, c0)
	cr, cu := b.Candidate(alice2), b.Candidate(bob)
	if _, err := b.Engine.Remove(alice2, cr, fake.Link.Path, "spare"); err != nil {
		t.Fatal(err)
	}
	b.Add(bob, cu, fake.Tunnel.Path, F{"name": "tun1", "parent": "spare"})
	b.MustApply(alice2, cr)
	rep := b.Commit(bob, cu)
	if rep.Status != commit.StatusRejected || !slices.ContainsFunc(rep.Problems, func(p schema.Problem) bool { return p.Rule == "reference" }) {
		t.Fatalf("a dangling reference after a merge: %s %+v", rep.Status, rep.Problems)
	}
}

func TestRenameKeepsReferences(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	ids := b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"name": "wan1"})
	b.MustApply(a, c)
	_, cfg := b.Engine.Running()
	tun, _ := cfg.Row(fake.Tunnel.Path, ids["tun0"])
	if tun.Get("parent").Str() != ids["wan0"] {
		t.Errorf("references are by id, so a rename shouldn't touch them: %s", tun.Get("parent"))
	}
	o, ok := b.Kernel.Object("tunnel/tun0")
	if !ok || o.Attrs["parent"] != "link/wan1" {
		t.Errorf("the tunnel should now be on the renamed link: %+v", o)
	}
}

func TestSingletonRules(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	c := b.Candidate(a)
	if _, _, err := b.Engine.Add(a, c, "/system/identity", F{"name": "x"}, commit.Placement{}); err == nil {
		t.Error("add on a singleton")
	}
	if _, err := b.Engine.Remove(a, c, "/system/identity", ""); err == nil {
		t.Error("remove on a singleton")
	}
	b.Set(a, c, "/system/identity", "", F{"name": "fw1"})
	b.MustApply(a, c)
	if b.Hostname.Name != "fw1" {
		t.Errorf("identity reached the backend as %q", b.Hostname.Name)
	}
	// Back to the default: the row goes away, as it holds nothing.
	c2 := b.Candidate(a)
	b.Set(a, c2, "/system/identity", "", F{"name": nil})
	b.MustApply(a, c2)
	_, cfg := b.Engine.Running()
	if _, ok := cfg.Row("/system/identity", schema.SingletonID); ok {
		t.Error("an all-default singleton should store nothing")
	}
	if b.Hostname.Name != "flintwall" {
		t.Errorf("default name: %q", b.Hostname.Name)
	}
}

func TestWhenConditionRefusesAFieldThatWouldBeIgnored(t *testing.T) {
	// R-08: a setting that would be accepted and then have no effect is an error.
	b := testbox.New(t)
	a := b.Session("alice")
	c := b.Candidate(a)
	b.Add(a, c, fake.Policy.Path, F{"name": "p", "action": "drop", "table-size": num(10)})
	rep := b.Commit(a, c)
	if rep.Status != commit.StatusRejected || !slices.ContainsFunc(rep.Problems, func(p schema.Problem) bool { return p.Rule == "when" && p.Field == "table-size" }) {
		t.Fatalf("%s %+v", rep.Status, rep.Problems)
	}
	// Positive control: with the condition met, it's fine.
	c2 := b.Candidate(a)
	b.Add(a, c2, fake.Policy.Path, F{"name": "q", "action": "lookup", "table-size": num(10)})
	b.MustApply(a, c2)
}

func TestWarningsNeedAcknowledging(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"disabled": true})
	rep := b.Commit(a, c)
	if rep.Status != commit.StatusNeedsAck || !slices.ContainsFunc(rep.Problems, func(p schema.Problem) bool { return p.Code == "L-T01" }) {
		t.Fatalf("%s %+v", rep.Status, rep.Problems)
	}
	if b.Kernel.Dump()["link/wan0"] == nil {
		t.Fatal("an unacknowledged warning must apply nothing")
	}
	if rep := b.Commit(a, c, func(r *commit.Request) { r.Acknowledge = []string{"L-NOPE"} }); rep.Status != commit.StatusNeedsAck {
		t.Fatalf("the wrong code shouldn't count: %s", rep.Status)
	}
	b.MustApply(a, c, func(r *commit.Request) { r.Acknowledge = []string{"L-T01"} })
	if b.Kernel.Dump()["link/wan0"] != nil {
		t.Fatal("the link should be gone")
	}
}

// Failed validation, or a failed daemon check, applies nothing.
func TestCheckFailureAppliesNothing(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	b.Kernel.Inject(fake.Fault{Kind: fake.FailCheck, KeyPrefix: "link/wan0"})
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	before, head := b.Kernel.LogLen(), b.Engine.StatusNow().Head
	rep := b.Commit(a, c)
	if rep.Status != commit.StatusRejected || rep.Failed == nil || rep.Failed.Step != "check" || rep.Failed.Subsystem != "fake-link" {
		t.Fatalf("%s %+v", rep.Status, rep.Failed)
	}
	if b.Kernel.LogLen() != before || b.Engine.StatusNow().Head != head {
		t.Error("a failed check must change nothing")
	}
}

// A commit that fails verify reverts. These are the failures only reading back finds.
func TestVerifyFailureReverts(t *testing.T) {
	cases := []struct {
		name  string
		fault fake.Fault
	}{
		{"op silently dropped", fake.Fault{Kind: fake.SilentDrop, KeyPrefix: "link/wan0", Op: "update"}},
		{"attribute silently dropped", fake.Fault{Kind: fake.DropAttr, KeyPrefix: "link/wan0", Attr: "mtu", Op: "update"}},
		{"object vanished right after", fake.Fault{Kind: fake.Vanish, KeyPrefix: "link/wan0", Op: "update", Times: 1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := testbox.New(t)
			a := b.Session("alice")
			b.Base(a)
			rev, _ := b.Engine.Running()
			want := testbox.Dump(b.Kernel.Dump())
			b.Kernel.Inject(c.fault)
			cand := b.Candidate(a)
			b.Set(a, cand, fake.Link.Path, "wan0", F{"mtu": num(1400)})
			rep := b.Commit(a, cand)
			if rep.Status != commit.StatusReverted || rep.Failed == nil {
				t.Fatalf("want a revert: %s %+v", rep.Status, rep.Failed)
			}
			if got, _ := b.Engine.Running(); got != rev {
				t.Errorf("running moved to %d after a failed verify", got)
			}
			b.Kernel.ClearFaults()
			if got := testbox.Dump(b.Kernel.Dump()); got != want {
				t.Errorf("the kernel wasn't restored\n got %s\nwant %s", got, want)
			}
			h, err := b.Engine.History(1)
			if err != nil {
				t.Fatal(err)
			}
			if h[0].Status != store.Reverted || h[0].Reason == "" {
				t.Errorf("history should show the revert and why: %+v", h[0])
			}
			if !b.HasAudit("commit.reverted") {
				t.Error("the revert wasn't audited")
			}
			// The candidate survives a failed apply, so the work isn't lost.
			if _, err := b.Engine.CandidateInfoOf(a, cand); err != nil {
				t.Errorf("the candidate was lost: %v", err)
			}
		})
	}
}

func TestSoftDriftIsReportedAndKept(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	b.Kernel.Inject(fake.Fault{Kind: fake.DropAttr, KeyPrefix: "link/wan0", Attr: "alias"})
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"alias": "x"})
	rep := b.MustApply(a, c)
	if len(rep.Drift) != 1 || rep.Drift[0].Field != "alias" || rep.Drift[0].MustHold {
		t.Fatalf("soft drift should be reported and not revert: %+v", rep.Drift)
	}
	if !b.HasAudit("commit.drift") {
		t.Error("drift must never be silent")
	}
}

func TestApplyFailureReverts(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	want := testbox.Dump(b.Kernel.Dump())
	// Two subsystems change, and the later one fails: the earlier must be undone.
	b.Kernel.Inject(fake.Fault{Kind: fake.FailApply, KeyPrefix: "route/2001:db8:9::/48", Times: 1})
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.Add(a, c, fake.Route.Path, F{"dst": "2001:db8:9::/48", "via": "tun0"})
	rep := b.Commit(a, c)
	if rep.Status != commit.StatusReverted || rep.Failed.Subsystem != "fake-route" {
		t.Fatalf("%s %+v", rep.Status, rep.Failed)
	}
	if got := testbox.Dump(b.Kernel.Dump()); got != want {
		t.Errorf("the earlier subsystem's change wasn't undone\n got %s\nwant %s", got, want)
	}
}

func TestPlanReadFailureAppliesNothing(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	b.Kernel.Inject(fake.Fault{Kind: fake.FailActual, KeyPrefix: "tunnel/"})
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	head := b.Engine.StatusNow().Head
	rep := b.Commit(a, c)
	if rep.Status != commit.StatusRejected || rep.Failed == nil || rep.Failed.Step != "plan" {
		t.Fatalf("%s %+v", rep.Status, rep.Failed)
	}
	if b.Engine.StatusNow().Head != head {
		t.Error("a failed read must not reach the commit log")
	}
}

// A commit that touches nothing in a subsystem makes no calls to it (R-01).
func TestUnrelatedCommitTouchesNothingElse(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	tun, _ := b.Kernel.Object("tunnel/tun0")
	wan, _ := b.Kernel.Object("link/wan0")
	before := b.Kernel.LogLen()
	c := b.Candidate(a)
	b.Set(a, c, fake.Daemon.Path, "", F{"timeout": "1m"})
	rep := b.MustApply(a, c)
	if got := testbox.WitnessDelta(b.Kernel.Log(), before); len(got) != 1 || got[0] != "update daemon/main" {
		t.Fatalf("only the daemon should be touched: %v", got)
	}
	if len(rep.Plan) != 1 || rep.Plan[0].Subsystem != "fake-daemon" {
		t.Fatalf("plan: %+v", rep.Plan)
	}
	if o, _ := b.Kernel.Object("tunnel/tun0"); o.Index != tun.Index || o.PeerResets != tun.PeerResets {
		t.Error("an unrelated commit disturbed the tunnel")
	}
	if o, _ := b.Kernel.Object("link/wan0"); o.Index != wan.Index || o.Flaps != wan.Flaps {
		t.Error("an unrelated commit disturbed the link")
	}
	// A comment reaches no kernel object at all, and still commits.
	before = b.Kernel.LogLen()
	c2 := b.Candidate(a)
	b.Set(a, c2, fake.Link.Path, "wan0", F{"comment": "just a note"})
	rep = b.MustApply(a, c2)
	if len(rep.Plan) != 0 || b.Kernel.LogLen() != before {
		t.Fatalf("a comment should touch nothing: %+v", rep.Plan)
	}
}

// T-COMMIT-4: for each impact class, the preview says what really happens. The
// expected disturbance is written by hand per class, and read from the kernel.
func TestPreviewMatchesRealityForEachImpactClass(t *testing.T) {
	type disturbance struct {
		sameIndex               bool
		flaps, resets, restarts int
	}
	cases := []struct {
		class  schema.Impact
		kind   string
		path   string
		sel    string
		f      F
		key    string
		expect disturbance
	}{
		{schema.Live, "update", fake.Link.Path, "wan0", F{"mtu": num(1400)}, "link/wan0", disturbance{sameIndex: true}},
		{schema.Peer, "peer-reset", fake.Tunnel.Path, "tun0", F{"peer-endpoint": "[2001:db8::99]:51820"}, "tunnel/tun0", disturbance{sameIndex: true, resets: 1}},
		{schema.Flap, "flap", fake.Link.Path, "wan0", F{"speed": "1g"}, "link/wan0", disturbance{sameIndex: true, flaps: 1}},
		{schema.Restart, "restart", fake.Daemon.Path, "", F{"log-level": "debug"}, "daemon/main", disturbance{sameIndex: true, restarts: 1}},
		{schema.Recreate, "recreate", fake.Link.Path, "wan0", F{"vlan-id": num(7)}, "link/wan0", disturbance{sameIndex: false}},
	}
	for _, c := range cases {
		t.Run(c.class.String(), func(t *testing.T) {
			b := testbox.New(t)
			a := b.Session("alice")
			b.Base(a)
			was, ok := b.Kernel.Object(c.key)
			if !ok {
				t.Fatalf("%s should exist", c.key)
			}
			cand := b.Candidate(a)
			b.Set(a, cand, c.path, c.sel, c.f)

			dry := b.Commit(a, cand, func(r *commit.Request) { r.DryRun = true })
			if dry.Status != commit.StatusOK {
				t.Fatalf("preview: %s %+v", dry.Status, dry.Problems)
			}
			if dry.Impact.Max != c.class {
				t.Errorf("the preview says %s, want %s", dry.Impact.Max, c.class)
			}
			if i := slices.IndexFunc(dry.Plan, func(op opView) bool { return op.Object == c.key }); i < 0 || dry.Plan[i].Kind != c.kind || dry.Plan[i].Impact != c.class {
				t.Errorf("the preview's op for %s is wrong: %+v", c.key, dry.Plan)
			}
			if len(dry.Rows) != 1 || dry.Rows[0].Impact != c.class {
				t.Errorf("the per-object impact is wrong: %+v", dry.Rows)
			}

			before := b.Kernel.LogLen()
			rep := b.MustApply(a, cand)
			now, ok := b.Kernel.Object(c.key)
			if !ok {
				t.Fatalf("%s should exist after", c.key)
			}
			got := disturbance{now.Index == was.Index, now.Flaps - was.Flaps, now.PeerResets - was.PeerResets, now.Restarts - was.Restarts}
			if got != c.expect {
				t.Errorf("the kernel saw %+v, want %+v", got, c.expect)
			}
			if err := testbox.SameOps(testbox.PlanOps(rep.Plan), testbox.WitnessDelta(b.Kernel.Log(), before)); err != nil {
				t.Error(err)
			}
		})
	}
}

// T-COMMIT-5: every derived change is in the preview.
func TestDerivedChangesAppearInThePreview(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)

	// A policy derives a table with a terminal blackhole, which no row names.
	c := b.Candidate(a)
	b.Add(a, c, fake.Policy.Path, F{"name": "vpn-only", "action": "lookup", "source-range": "2001:DB8::1-2001:db8::ff"})
	dry := b.Commit(a, c, func(r *commit.Request) { r.DryRun = true })
	derived := slices.IndexFunc(dry.Plan, func(op opView) bool { return strings.HasPrefix(op.Object, "table/") })
	if derived < 0 || dry.Plan[derived].Because == "" {
		t.Fatalf("the derived table must be in the preview, with a reason: %+v", dry.Plan)
	}
	if rule := slices.IndexFunc(dry.Plan, func(op opView) bool { return op.Object == "rule/vpn-only" }); rule < derived {
		t.Errorf("the terminal blackhole must come before the rule that needs it: %+v", dry.Plan)
	}
	before := b.Kernel.LogLen()
	rep := b.MustApply(a, c)
	if err := testbox.SameOps(testbox.PlanOps(rep.Plan), testbox.WitnessDelta(b.Kernel.Log(), before)); err != nil {
		t.Error(err)
	}
	if rule, ok := b.Kernel.Object("rule/vpn-only"); !ok || rule.Attrs["source"] != "2001:db8::1-2001:db8::ff" {
		t.Errorf("the rule should carry the canonical range: %+v", rule)
	}

	// Recreating a link destroys what's on it. Nobody edited the tunnel or route, and
	// the preview has to say they're coming back.
	c2 := b.Candidate(a)
	b.Set(a, c2, fake.Link.Path, "wan0", F{"vlan-id": num(5)})
	dry = b.Commit(a, c2, func(r *commit.Request) { r.DryRun = true })
	for _, key := range []string{"tunnel/tun0", "route/2001:db8:1::/48"} {
		i := slices.IndexFunc(dry.Plan, func(op opView) bool { return op.Object == key })
		if i < 0 || dry.Plan[i].Because == "" {
			t.Errorf("%s comes back because of the recreate, and the preview must say so: %+v", key, dry.Plan)
		}
	}
	tun, _ := b.Kernel.Object("tunnel/tun0")
	before = b.Kernel.LogLen()
	rep = b.MustApply(a, c2)
	if err := testbox.SameOps(testbox.PlanOps(rep.Plan), testbox.WitnessDelta(b.Kernel.Log(), before)); err != nil {
		t.Error(err)
	}
	if now, _ := b.Kernel.Object("tunnel/tun0"); now.Index == tun.Index {
		t.Error("control: the tunnel really should have been remade")
	}
}

// Positive control for the two tests above: if a subsystem did something the preview
// didn't say, the comparison must notice. Otherwise those tests prove nothing.
func TestPreviewComparisonCatchesAHiddenChange(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	b.Kernel.Inject(fake.Fault{Kind: fake.HiddenChange, KeyPrefix: "link/wan0"})
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	before := b.Kernel.LogLen()
	rep := b.Commit(a, c)
	if err := testbox.SameOps(testbox.PlanOps(rep.Plan), testbox.WitnessDelta(b.Kernel.Log(), before)); err == nil {
		t.Fatal("a hidden kernel change went unnoticed by the comparison")
	}
}

// Ordering: a subsystem's dependency applies first, and removal runs in reverse. The
// fake kernel enforces this: applied the wrong way round, these fail with no-such-device.
func TestApplyOrderFollowsTheGraph(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	before := b.Kernel.LogLen()
	ids := b.Base(a)
	log := testbox.WitnessDelta(b.Kernel.Log(), before)
	idx := func(s string) int { return slices.Index(log, s) }
	if !(idx("create link/wan0") < idx("create tunnel/tun0") && idx("create tunnel/tun0") < idx("create route/2001:db8:1::/48")) {
		t.Errorf("wrong create order: %v", log)
	}
	before = b.Kernel.LogLen()
	c := b.Candidate(a)
	for _, s := range []struct{ path, id string }{{fake.Route.Path, ids["route"]}, {fake.Tunnel.Path, ids["tun0"]}, {fake.Link.Path, ids["wan0"]}} {
		if _, err := b.Engine.Remove(a, c, s.path, s.id); err != nil {
			t.Fatal(err)
		}
	}
	b.MustApply(a, c)
	log = testbox.WitnessDelta(b.Kernel.Log(), before)
	if !(idx("delete route/2001:db8:1::/48") < idx("delete tunnel/tun0") && idx("delete tunnel/tun0") < idx("delete link/wan0")) {
		t.Errorf("wrong removal order: %v", log)
	}
}

func TestMoveBeforeRemoveKeepsATunnelCovered(t *testing.T) {
	// Moving a route between tunnels: the new path goes in before the old one goes.
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Add(a, c, fake.Tunnel.Path, F{"name": "tun1", "parent": "wan0"})
	b.Set(a, c, fake.Route.Path, "2001:db8:1::/48", F{"via": "tun1"})
	before := b.Kernel.LogLen()
	b.MustApply(a, c)
	log := testbox.WitnessDelta(b.Kernel.Log(), before)
	if slices.Index(log, "create tunnel/tun1") > slices.Index(log, "update route/2001:db8:1::/48") {
		t.Errorf("wrong order: %v", log)
	}
	if o, _ := b.Kernel.Object("route/2001:db8:1::/48"); o.Attrs["via"] != "tunnel/tun1" {
		t.Errorf("%+v", o)
	}
}

func TestHistoryAndRollback(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a) // rev 1
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c) // rev 2
	c = b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1300)})
	b.MustApply(a, c) // rev 3

	d, err := b.Engine.HistoryDiff(2, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(d) != 1 || d[0].Fields[0].Old.String() != "1400" || d[0].Fields[0].New.String() != "1300" {
		t.Fatalf("history diff: %+v", d)
	}

	dry, err := b.Engine.Rollback(context.Background(), a, 1, "", nil, true)
	if err != nil || dry.Status != commit.StatusOK {
		t.Fatalf("rollback check: %v %+v", err, dry)
	}
	if rev, _ := b.Engine.Running(); rev != 3 {
		t.Fatalf("a rollback check moved running to %d", rev)
	}
	rep, err := b.Engine.Rollback(context.Background(), a, 1, "back", nil, false)
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("rollback: %v %+v", err, rep)
	}
	if rep.Rev != 4 {
		t.Errorf("a rollback is a new commit, numbered next, not %d", rep.Rev)
	}
	if got := mtuOf(t, b, "wan0"); got != "1500" {
		t.Errorf("mtu after rollback: %s", got)
	}
	h, err := b.Engine.HistoryAt(4)
	if err != nil {
		t.Fatal(err)
	}
	if h.Source != store.SourceRollback || h.Parent != 3 || h.Status != store.Applied {
		t.Errorf("%+v", h)
	}
	// History is never rewritten: revision 3 is still there, as it was.
	h3, err := b.Engine.HistoryAt(3)
	if err != nil || h3.Status != store.Applied || len(h3.Diff) != 1 {
		t.Errorf("revision 3: %v %+v", err, h3)
	}
	// A rollback to where we already are is no change.
	rep, err = b.Engine.Rollback(context.Background(), a, 4, "", nil, false)
	if err != nil || rep.Status != commit.StatusNoChange {
		t.Fatalf("%v %+v", err, rep)
	}
	// And to something that doesn't exist, a clean refusal.
	rep, err = b.Engine.Rollback(context.Background(), a, 99, "", nil, false)
	if err != nil || rep.Status != commit.StatusRejected {
		t.Fatalf("%v %+v", err, rep)
	}
}

func TestRollbackGoesThroughValidation(t *testing.T) {
	// The pipeline reports it as a normal validation error when a rollback's target
	// is no longer valid: a secret it needs has been removed, here.
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Tunnel.Path, "tun0", F{"peer-key": "correct horse battery"})
	b.MustApply(a, c) // rev 2 has a key
	c = b.Candidate(a)
	b.Set(a, c, fake.Tunnel.Path, "tun0", F{"peer-key": nil})
	b.MustApply(a, c) // rev 3 doesn't
	_, cfg := b.Engine.Running()
	if len(cfg.SecretRefs(b.Registry)) != 0 {
		t.Fatal("rev 3 should have no secret")
	}
	rep, err := b.Engine.Rollback(context.Background(), a, 2, "", nil, false)
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("a rollback to a commit whose secret is retained must work: %v %+v", err, rep)
	}
}

func TestCommitsAreSerialisedAndReadsDontBlock(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)

	entered := make(chan struct{})
	release := make(chan struct{})
	var once bool
	b.Kernel.Gate = func(op, key string) {
		if key == "link/wan0" && !once {
			once = true
			close(entered)
			<-release
		}
	}
	defer func() { b.Kernel.Gate = nil }()

	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	other := b.Candidate(a)
	done := make(chan *commit.Report, 1)
	go func() { done <- b.Commit(a, c) }()
	<-entered

	// While an apply is held open, everything that isn't a commit still works, and
	// reads show running, not the half-applied state.
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		if rev, _ := b.Engine.Running(); rev != 1 {
			t.Errorf("running during an apply: %d", rev)
		}
		if st := b.Engine.StatusNow(); st.InFlight == nil || *st.InFlight != 2 {
			t.Errorf("status should show revision 2 in flight: %+v", st)
		}
		if _, err := b.Engine.History(0); err != nil {
			t.Error(err)
		}
		if _, _, err := b.Engine.Set(a, other, fake.Link.Path, "wan0", F{"alias": "x"}, false); err != nil {
			t.Errorf("editing another candidate during an apply: %v", err)
		}
		if _, err := b.Engine.Diff(a, other); err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("a read blocked on an apply")
	}

	// Editing the candidate being committed is refused.
	if _, _, err := b.Engine.Set(a, c, fake.Link.Path, "wan0", F{"alias": "y"}, false); err == nil {
		t.Error("the candidate being committed accepted an edit")
	}

	// A second commit waits, and gives up if its caller does.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := b.Engine.Commit(ctx, commit.Request{Actor: a, Candidate: other}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a second commit should wait on the first: %v", err)
	}

	close(release)
	if rep := <-done; rep.Status != commit.StatusApplied {
		t.Fatalf("%s", rep.Status)
	}
	b.MustApply(a, other)
	if rev, _ := b.Engine.Running(); rev != 3 {
		t.Errorf("running: %d", rev)
	}
}

func TestAClientLeavingDoesNotStopAnApply(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	ctx, cancel := context.WithCancel(context.Background())
	var once bool
	b.Kernel.Gate = func(op, key string) {
		if !once {
			once = true
			cancel() // the client goes away just as the apply starts
		}
	}
	defer func() { b.Kernel.Gate = nil }()
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.Add(a, c, fake.Route.Path, F{"dst": "2001:db8:5::/48", "via": "tun0"})
	rep, err := b.Engine.Commit(ctx, commit.Request{Actor: a, Candidate: c})
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("%v %+v", err, rep)
	}
	if _, ok := b.Kernel.Object("route/2001:db8:5::/48"); !ok {
		t.Error("the apply stopped halfway")
	}
}

func TestPermissionsAreChecked(t *testing.T) {
	b := testbox.New(t)
	admin := b.Session("alice")
	b.Base(admin)
	reader := commit.Actor{User: "mon", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true}}
	if _, err := b.Engine.NewCandidate(reader); err == nil {
		t.Error("a read-only user started a candidate")
	}
	c := b.Candidate(admin)
	writer := commit.Actor{User: "alice", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true}}
	if rep := b.Commit(writer, c); rep.Status != commit.StatusRefused {
		t.Errorf("a user without commit committed: %s", rep.Status)
	}
	if rep, err := b.Engine.Rollback(context.Background(), writer, 0, "", nil, false); err != nil || rep.Status != commit.StatusRefused {
		t.Errorf("a user without rollback rolled back: %v %+v", err, rep)
	}
	if _, err := b.Engine.SafeModeOn(context.Background(), writer, commit.SafeModeOptions{}); err == nil {
		t.Error("a user without safe-mode turned it on")
	}
}

// The commit record has what the spec lists, and is plain JSON on disk.
func TestCommitRecordContents(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c, func(r *commit.Request) { r.Message = "lower mtu" })
	h, err := b.Engine.HistoryAt(2)
	if err != nil {
		t.Fatal(err)
	}
	if h.Rev != 2 || h.Parent != 1 || h.Author != "alice" || h.Session != a.Session || h.Message != "lower mtu" || h.Status != store.Applied || h.Time.IsZero() || h.Hash == "" {
		t.Errorf("%+v", h)
	}
	if len(h.Diff) != 1 || h.Diff[0].Fields[0].Name != "mtu" {
		t.Errorf("%+v", h.Diff)
	}
}

func TestEventsArePublished(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	sub, stop := b.Engine.Subscribe()
	defer stop()
	b.Base(a)
	// The candidate the commit was made from is on the bus too, for the event socket: the commit's own
	// event is the one this is about.
	for {
		select {
		case ev := <-sub.C:
			if strings.HasPrefix(ev.Kind, "candidate.") {
				continue
			}
			if ev.Kind != "commit.applied" || ev.Rev != 1 {
				t.Errorf("%+v", ev)
			}
		case <-time.After(time.Second):
			t.Fatal("no event")
		}
		break
	}
}

func TestHousekeepPrunesHistoryAndSecrets(t *testing.T) {
	b := testbox.New(t, func(o *commit.Options) { o.HistoryRetention = 3 })
	a := b.Session("alice")
	b.Base(a)
	setKey := func(v any) {
		t.Helper()
		c := b.Candidate(a)
		b.Set(a, c, fake.Tunnel.Path, "tun0", F{"peer-key": v})
		b.MustApply(a, c)
	}
	refOf := func() string {
		t.Helper()
		_, cfg := b.Engine.Running()
		r, ok := schema.FindRow(b.Registry.Object(fake.Tunnel.Path), cfg, "tun0")
		if !ok {
			t.Fatal("no tun0")
		}
		return r.Get("peer-key").Str()
	}
	setKey("first-key-value")
	first := refOf()
	setKey("second-key-value")
	second := refOf()
	setKey("third-key-value")
	third := refOf()

	// Revisions 1 to 4 exist, and history keeps 3.
	b.Clock.Advance(2 * time.Hour)
	if err := b.Engine.Housekeep(bg, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Engine.HistoryAt(1); err == nil {
		t.Error("revision 1 should be pruned")
	}
	if _, err := b.Engine.HistoryAt(2); err != nil {
		t.Errorf("revision 2 should stay: %v", err)
	}
	res, err := b.Engine.CheckIntegrity()
	if err != nil || res.CommitLog != nil {
		t.Errorf("the chain should still hold after a prune: %v %+v", err, res.CommitLog)
	}
	if !b.HasAudit("history.prune") {
		t.Error("pruning must be on record")
	}
	// Each of these is used by a retained revision.
	for _, ref := range []string{first, second, third} {
		if !b.Engine.Secrets().Has(ref) {
			t.Errorf("%s is still needed by retained history", ref)
		}
	}
	// A rollback to the oldest retained revision still has its key.
	if rep, err := b.Engine.Rollback(bg, a, 2, "", nil, false); err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("%v %+v", err, rep)
	}
	// Now push revisions out, until nothing uses the first key: then it can go.
	setKey("fourth-key-value")
	setKey("fifth-key-value")
	setKey("sixth-key-value")
	b.Clock.Advance(2 * time.Hour)
	if err := b.Engine.Housekeep(bg, time.Hour); err != nil {
		t.Fatal(err)
	}
	if b.Engine.Secrets().Has(first) {
		t.Error("a secret only pruned history used should go with it")
	}
	if !b.Engine.Secrets().Has(refOf()) {
		t.Error("the running secret was removed")
	}
	if !b.HasAudit("secret.remove") {
		t.Error("removing a secret must be on record")
	}
	// A rollback past the pruned edge is a clean refusal.
	if rep, err := b.Engine.Rollback(bg, a, 1, "", nil, false); err != nil || rep.Status != commit.StatusRejected {
		t.Errorf("%v %+v", err, rep)
	}
}

func TestHousekeepKeepsWhatCandidatesAndGuardsNeed(t *testing.T) {
	b := testbox.New(t, func(o *commit.Options) { o.HistoryRetention = 1 })
	a := b.Session("alice")
	b.Base(a)           // rev 1
	c := b.Candidate(a) // based on rev 1
	b.Set(a, c, fake.Tunnel.Path, "tun0", F{"peer-key": "held-by-a-candidate"})
	for _, mtu := range []int{1400, 1300} {
		c2 := b.Candidate(a)
		b.Set(a, c2, fake.Link.Path, "wan0", F{"mtu": num(mtu)})
		b.MustApply(a, c2)
	}
	b.Clock.Advance(2 * time.Hour)
	if err := b.Engine.Housekeep(bg, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Engine.HistoryAt(1); err != nil {
		t.Errorf("a candidate's base must stay: %v", err)
	}
	// So it still merges and commits, secret and all.
	b.MustApply(a, c)
	o, _ := b.Kernel.Object("tunnel/tun0")
	if o.Attrs["key-hash"] != fake.KeyHash([]byte("held-by-a-candidate")) {
		t.Errorf("%+v", o)
	}
	on(t, b, a)
	checkpoint := b.Engine.SafeModeStatus().Checkpoint
	for _, mtu := range []int{1200, 1100} {
		c2 := b.Candidate(a)
		b.Set(a, c2, fake.Link.Path, "wan0", F{"mtu": num(mtu)})
		b.MustApply(a, c2)
	}
	if err := b.Engine.Housekeep(bg, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Engine.HistoryAt(checkpoint); err != nil {
		t.Errorf("the guard's checkpoint must stay: %v", err)
	}
}

// A secret a candidate's redo step names is kept by housekeeping, so the redo after an hour
// still commits. Control: the secret of an edit that stands is kept (the test above).
func TestHousekeepKeepsTheSecretsOfUndoAndRedoSteps(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Tunnel.Path, "tun0", F{"peer-key": "set-then-undone"})
	if _, err := b.Engine.Undo(a, c, false); err != nil {
		t.Fatal(err)
	}
	b.Clock.Advance(3 * time.Hour)
	if err := b.Engine.Housekeep(bg, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Engine.Undo(a, c, true); err != nil {
		t.Fatal(err)
	}
	b.MustApply(a, c)
	o, _ := b.Kernel.Object("tunnel/tun0")
	if o.Attrs["key-hash"] != fake.KeyHash([]byte("set-then-undone")) {
		t.Errorf("the redone secret did not reach the kernel: %+v", o)
	}
}

func TestTamperedHistoryRaisesAnAlarm(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c)
	if res, err := b.Engine.CheckIntegrity(); err != nil || !res.OK() {
		t.Fatalf("control: %v %+v", err, res)
	}
	p := filepath.Join(b.Dir, "config", "commits", "00000001.commit.json")
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(data), "alice", "mallo", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := b.Engine.CheckIntegrity()
	if err != nil {
		t.Fatal(err)
	}
	if res.CommitLog == nil || res.CommitLog.Rev != 2 {
		t.Fatalf("%+v", res)
	}
	if alarms := b.Engine.Alarms(); len(alarms) == 0 || alarms[0].Kind != "integrity" {
		t.Errorf("%+v", alarms)
	}
}

// A chain can't show its own last link being deleted. The audit log can.
func TestDeletedNewestCommitIsDetected(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c)
	if err := b.Engine.Close(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"00000002.commit.json", "00000002.outcome.json"} {
		if err := os.Remove(filepath.Join(b.Dir, "config", "commits", n)); err != nil {
			t.Fatal(err)
		}
	}
	b.Start()
	res, err := b.Engine.CheckIntegrity()
	if err != nil {
		t.Fatal(err)
	}
	if res.TailMissing == "" {
		t.Fatalf("a deleted newest commit went unnoticed: %+v", res)
	}
}

func TestFailedAuditWriteFailsClosed(t *testing.T) {
	// If the audit file can't be written, configuration changes must fail. Closing it
	// is the way to force that on any OS.
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	before, head := b.Kernel.LogLen(), b.Engine.StatusNow().Head
	if err := b.Engine.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Engine.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)}, false); err == nil {
		t.Error("a candidate edit went through with no audit log")
	}
	if _, err := b.Engine.NewCandidate(a); err == nil {
		t.Error("a new candidate went through with no audit log")
	}
	if _, err := b.Engine.SafeModeOn(bg, a, commit.SafeModeOptions{}); err == nil {
		t.Error("safe mode went on with no audit log")
	}
	if rep := b.Commit(a, c); rep.Status != commit.StatusNoChange {
		t.Errorf("control: an empty candidate has nothing to fail on: %s", rep.Status)
	}
	if b.Kernel.LogLen() != before || b.Engine.StatusNow().Head != head {
		t.Error("something changed with no audit log")
	}
	b.Start() // so cleanup has an open engine to close
}

func TestAuditRecordsSecretWritesByReferenceOnly(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Tunnel.Path, "tun0", F{"peer-key": "a-plain-secret-value"})
	var sawWrite, sawSet bool
	for _, e := range b.Audit() {
		data := e.Old + e.New + e.Detail
		if strings.Contains(data, "a-plain-secret-value") {
			t.Errorf("%+v", e)
		}
		if e.Event == "secret.write" && schema.ValidSecretRef(e.New) {
			sawWrite = true
		}
		if e.Event == "candidate.set" && e.Field == "peer-key" && e.New == "(set)" && e.Old == "(unset)" {
			sawSet = true
		}
	}
	if !sawWrite || !sawSet {
		t.Errorf("write %v, set %v", sawWrite, sawSet)
	}
}

func TestIdentityAllocatedThroughCommits(t *testing.T) {
	// R-12 end to end: numbers survive edits to other rows, and rollback, and never move.
	b := testbox.New(t)
	a := b.Session("alice")
	c := b.Candidate(a)
	p1 := b.Add(a, c, fake.Policy.Path, F{"name": "p1", "action": "lookup"})
	p2 := b.Add(a, c, fake.Policy.Path, F{"name": "p2", "action": "lookup"})
	dry := b.Commit(a, c, func(r *commit.Request) { r.DryRun = true })
	if dry.Status != commit.StatusOK {
		t.Fatalf("%s", dry.Status)
	}
	if _, ok := b.Kernel.Object("rule/p1"); ok {
		t.Fatal("control: a dry run applies nothing")
	}
	b.MustApply(a, c)
	rule := func(name string) map[string]string {
		t.Helper()
		o, ok := b.Kernel.Object("rule/" + name)
		if !ok {
			t.Fatalf("no rule %s", name)
		}
		return o.Attrs
	}
	m1, t1, m2, t2 := rule("p1")["mark"], rule("p1")["table"], rule("p2")["mark"], rule("p2")["table"]
	if m1 == m2 || t1 == t2 {
		t.Fatalf("two policies share a number: %s %s %s %s", m1, m2, t1, t2)
	}
	// Add one before them, and reorder: nothing moves.
	c = b.Candidate(a)
	if _, _, err := b.Engine.Add(a, c, fake.Policy.Path, F{"name": "p0", "action": "lookup"}, commit.Placement{Before: "p1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Engine.Move(a, c, fake.Policy.Path, "p2", commit.Placement{Before: "p1"}); err != nil {
		t.Fatal(err)
	}
	b.MustApply(a, c)
	if rule("p1")["mark"] != m1 || rule("p2")["mark"] != m2 || rule("p1")["table"] != t1 || rule("p2")["table"] != t2 {
		t.Error("an edit to other rows moved a number")
	}
	// Rename: the number stays.
	c = b.Candidate(a)
	b.Set(a, c, fake.Policy.Path, p1, F{"name": "renamed"})
	b.MustApply(a, c)
	if rule("renamed")["mark"] != m1 {
		t.Error("a rename moved a number")
	}
	// Remove one: its number isn't reused by the next new row.
	c = b.Candidate(a)
	if _, err := b.Engine.Remove(a, c, fake.Policy.Path, p2); err != nil {
		t.Fatal(err)
	}
	b.Add(a, c, fake.Policy.Path, F{"name": "new", "action": "lookup"})
	b.MustApply(a, c)
	if m := rule("new")["mark"]; m == m1 || m == m2 {
		t.Errorf("a retired number was reused: %s", m)
	}
	if rule("renamed")["mark"] != m1 {
		t.Error("a removal moved a number")
	}
	// Roll back to when it existed: it gets its own number back.
	rep, err := b.Engine.Rollback(bg, a, 1, "", nil, false)
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("%v %+v", err, rep)
	}
	if rule("p2")["mark"] != m2 || rule("p2")["table"] != t2 {
		t.Error("a rollback gave a row a new number")
	}
	// Numbers outlive a restart.
	b.Restart()
	if rule("p2")["mark"] != m2 {
		t.Error("a restart moved a number")
	}
}

// A session edits what it can see. Having looked at a newer commit's value and changed
// it, that's not a conflict: the session knew.
func TestEditingAValueYouCanSeeIsNotAConflict(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	b.Base(alice)
	stale := b.Candidate(alice) // an empty candidate, on an old base
	other := b.Candidate(alice)
	b.Set(alice, other, fake.Link.Path, "wan0", F{"alias": "keep-me"}) // and one with an edit
	cb := b.Candidate(bob)
	b.Set(bob, cb, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(bob, cb)

	b.Set(alice, stale, fake.Link.Path, "wan0", F{"mtu": num(1300)})
	b.MustApply(alice, stale)
	if got := mtuOf(t, b, "wan0"); got != "1300" {
		t.Errorf("mtu: %s", got)
	}

	// The candidate with an edit moves forward too, and keeps its edit.
	b.Set(alice, other, fake.Link.Path, "wan0", F{"mtu": num(1200)})
	b.MustApply(alice, other)
	o, _ := b.Kernel.Object("link/wan0")
	if o.Attrs["mtu"] != "1200" || o.Attrs["alias"] != "keep-me" {
		t.Errorf("%+v", o.Attrs)
	}
	if rep := b.Engine.StatusNow(); rep.Running != 4 {
		t.Errorf("%+v", rep)
	}
}

// Moving forward never hides a conflict that's real: the field you staged and someone
// else then changed is still reported, even if you edited something else in between.
func TestMovingForwardStillFindsRealConflicts(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	b.Base(alice)
	ca := b.Candidate(alice)
	b.Set(alice, ca, fake.Link.Path, "wan0", F{"mtu": num(1400)})

	cb := b.Candidate(bob)
	b.Set(bob, cb, fake.Link.Path, "wan0", F{"mtu": num(1300)})
	b.MustApply(bob, cb)

	// Alice edits something else: with a conflict present, her base must stay put.
	b.Set(alice, ca, fake.Link.Path, "wan0", F{"alias": "x"})
	rep := b.Commit(alice, ca)
	if rep.Status != commit.StatusRejected || len(rep.Conflicts) != 1 || rep.Conflicts[0].Field != "mtu" {
		t.Fatalf("%s %+v", rep.Status, rep.Conflicts)
	}
	if rep.Conflicts[0].Yours.String() != "1400" || rep.Conflicts[0].Theirs.String() != "1300" {
		t.Errorf("%+v", rep.Conflicts[0])
	}

	// A later conflict, after moving forward cleanly, is caught as well.
	alice2 := b.Session("alice")
	c2 := b.Candidate(alice2)
	b.Set(alice2, c2, fake.Link.Path, "wan0", F{"speed": "1g"})
	cb2 := b.Candidate(bob)
	b.Set(bob, cb2, fake.Tunnel.Path, "tun0", F{"peer-endpoint": "[2001:db8::7]:1"})
	b.MustApply(bob, cb2)
	b.Set(alice2, c2, fake.Tunnel.Path, "tun0", F{"address": "2001:db8::1/64"}) // moves c2 forward
	cb3 := b.Candidate(bob)
	b.Set(bob, cb3, fake.Link.Path, "wan0", F{"speed": "100m"})
	b.MustApply(bob, cb3)
	rep = b.Commit(alice2, c2)
	if rep.Status != commit.StatusRejected || len(rep.Conflicts) != 1 || rep.Conflicts[0].Field != "speed" {
		t.Fatalf("%s %+v", rep.Status, rep.Conflicts)
	}
}

// With a conflict stopping the base moving up, an edit to a row newer than the base can't
// be merged safely, so it's refused rather than becoming a silent last-writer-wins.
func TestEditToARowNewerThanABaseThatCantMove(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	b.Base(alice)
	ca := b.Candidate(alice)
	b.Set(alice, ca, fake.Link.Path, "wan0", F{"mtu": num(1400)})

	cb := b.Candidate(bob)
	b.Set(bob, cb, fake.Link.Path, "wan0", F{"mtu": num(1300)}) // the conflict
	b.Add(bob, cb, fake.Link.Path, F{"name": "newer"})          // a row Alice's base lacks
	b.MustApply(bob, cb)

	for name, try := range map[string]func() error{
		"set": func() error {
			_, _, err := b.Engine.Set(alice, ca, fake.Link.Path, "newer", F{"mtu": num(1200)}, false)
			return err
		},
		"remove": func() error {
			_, err := b.Engine.Remove(alice, ca, fake.Link.Path, "newer")
			return err
		},
	} {
		err := try()
		var ce *commit.Error
		if !errors.As(err, &ce) || ce.Problems[0].Rule != "rebase-first" {
			t.Errorf("%s: want a refusal saying to rebase first: %v", name, err)
		}
	}
	// A row the base has is still editable, and rebasing clears the way.
	b.Set(alice, ca, fake.Link.Path, "wan0", F{"alias": "x"})
	if _, err := b.Engine.Rebase(alice, ca, "ours"); err != nil {
		t.Fatal(err)
	}
	b.Set(alice, ca, fake.Link.Path, "newer", F{"mtu": num(1200)})
	b.MustApply(alice, ca)
	if got := mtuOf(t, b, "newer"); got != "1200" {
		t.Errorf("mtu: %s", got)
	}
}

// A box restored without its key finds out at boot, not in the middle of a revert.
func TestLostMasterKeyRaisesAnAlarmAtBoot(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Tunnel.Path, "tun0", F{"peer-key": "a key that will be stranded"})
	b.MustApply(a, c)
	b.Restart()
	if len(b.Engine.Alarms()) != 0 {
		t.Fatalf("control: the right key raises nothing: %+v", b.Engine.Alarms())
	}
	if err := b.Engine.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(b.Dir, "keys", "master.key")); err != nil {
		t.Fatal(err)
	}
	b.Start()
	if !slices.ContainsFunc(b.Engine.Alarms(), func(al commit.Alarm) bool { return al.Kind == "secrets" }) {
		t.Fatalf("a lost key went unnoticed: %+v", b.Engine.Alarms())
	}
}

// An edit that was waiting while its candidate finished mustn't bring it back to life.
func TestAnEditCantReviveAFinishedCandidate(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c)
	if _, _, err := b.Engine.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1300)}, false); err == nil {
		t.Error("an edit went through on a committed candidate")
	}
	if _, err := os.Stat(filepath.Join(b.Dir, "candidates", c+".json")); !os.IsNotExist(err) {
		t.Errorf("the candidate's file should be gone: %v", err)
	}
	b.Restart()
	if len(b.Engine.Candidates(a)) != 0 {
		t.Error("a committed candidate came back at boot")
	}
}

// update-pair's freeze refuses a commit with E-HA-51 and its reason; a dry run still runs; with the
// hold lifted the same commit goes (A-654).
func TestCommitHold(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	why := "update-pair, started by bob, has frozen commits on this pair until it ends"
	b.Engine.SetCommitHold(func() string { return why })
	c := b.Candidate(a)
	b.Set(a, c, fake.Tunnel.Path, "tun0", F{"peer-key": "correct horse battery"})
	ctx := context.Background()
	rep, err := b.Engine.Commit(ctx, commit.Request{Actor: a, Candidate: c, DryRun: true})
	if err != nil || rep.Status != commit.StatusOK {
		t.Fatalf("a dry run under the freeze: %v %+v", err, rep)
	}
	rep, err = b.Engine.Commit(ctx, commit.Request{Actor: a, Candidate: c})
	if err != nil || rep.Status != commit.StatusRefused || len(rep.Problems) != 1 || rep.Problems[0].Code != "E-HA-51" || rep.Problems[0].Message != why {
		t.Fatalf("a commit under the freeze: %v %+v", err, rep)
	}
	why = ""
	b.MustApply(a, c)
}

// A lowered history-retention takes effect soon after a start, not an hour later: Run tidies once
// shortly after it begins. The control is the same engine before Run, which still holds every revision.
func TestRunTidiesHistorySoonAfterStart(t *testing.T) {
	b := testbox.New(t, func(o *commit.Options) { o.HistoryRetention = 3; o.FirstHousekeep = 50 * time.Millisecond })
	a := b.Session("alice")
	b.Base(a)
	for i := 0; i < 6; i++ {
		c := b.Candidate(a)
		b.Set(a, c, fake.Tunnel.Path, "tun0", F{"peer-key": "key-value-" + string(rune(0x61+i))})
		b.MustApply(a, c)
	}
	if _, err := b.Engine.HistoryAt(1); err != nil {
		t.Fatalf("control: revision 1 should be there before Run: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Engine.Run(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := b.Engine.HistoryAt(1); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("history was not tidied after the first housekeeping delay")
}

// A field with KeepDefault keeps a value equal to its default, as a row's own: a BGP peer that says yes to
// what its template says no to has to keep its yes (BGP-REQROUTE-1). Another field, without it, still
// stores nothing for its default (the control).
func TestKeepDefaultFieldStaysSet(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	if !b.Set(a, c, fake.Daemon.Path, "", F{"inherit-me": true}) {
		t.Error("a value equal to a KeepDefault field's default counted as no change")
	}
	if b.Set(a, c, fake.Daemon.Path, "", F{"log-level": "info"}) {
		t.Error("control: a default of an ordinary field counted as a change")
	}
	b.MustApply(a, c)
	_, cfg := b.Engine.Running()
	row, ok := cfg.Row(fake.Daemon.Path, schema.SingletonID)
	if !ok || row.Get("inherit-me").IsZero() {
		t.Fatalf("inherit-me=true was not stored: %v %v", row, ok)
	}
	if !row.Get("log-level").IsZero() {
		t.Error("control: log-level=info (its default) was stored")
	}
}

// The same on a row that is added: a collection's new row keeps a KeepDefault field's default, and drops an
// ordinary field's (the control).
func TestKeepDefaultFieldStaysSetOnAnAddedRow(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1500)}) // the control, equal to its default
	id, _, err := b.Engine.Add(a, c, fake.Tunnel.Path, F{"name": "t9", "parent": "wan0", "inherit-me": true}, commit.Placement{})
	if err != nil {
		t.Fatal(err)
	}
	b.MustApply(a, c)
	_, cfg := b.Engine.Running()
	row, ok := cfg.Row(fake.Tunnel.Path, id)
	if !ok || row.Get("inherit-me").IsZero() {
		t.Fatalf("inherit-me=true was not stored on the added row: %v %v", row, ok)
	}
	if l, _ := cfg.Row(fake.Link.Path, "wan0"); !l.Get("mtu").IsZero() {
		t.Error("control: mtu=1500, its default, was stored")
	}
}

// A candidate's update of a row that a newer commit removed, rebased with ours, becomes an
// add of the row with its other fields, and the conflict is gone.
func TestRebaseOursReAddsARowANewerCommitRemoved(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	b.Base(alice)
	c0 := b.Candidate(alice)
	b.Add(alice, c0, fake.Link.Path, F{"name": "spare0", "mtu": num(1400)})
	b.MustApply(alice, c0)
	ca, cb := b.Candidate(alice), b.Candidate(bob)
	b.Set(bob, cb, fake.Link.Path, "spare0", F{"alias": "x"})
	if _, err := b.Engine.Remove(alice, ca, fake.Link.Path, "spare0"); err != nil {
		t.Fatal(err)
	}
	b.MustApply(alice, ca)
	if rep := b.Commit(bob, cb); rep.Status != commit.StatusRejected || len(rep.Conflicts) == 0 {
		t.Fatalf("positive control: the removed row should conflict: %s", rep.Status)
	}
	if _, err := b.Engine.Rebase(bob, cb, "ours"); err != nil {
		t.Fatal(err)
	}
	rep := b.Commit(bob, cb)
	if rep.Status == commit.StatusRejected || len(rep.Conflicts) != 0 {
		t.Fatalf("after ours the conflict should be gone: %s %+v", rep.Status, rep.Conflicts)
	}
	if o, ok := b.Kernel.Object("link/spare0"); !ok || o.Attrs["alias"] != "x" || o.Attrs["mtu"] != "1400" {
		t.Errorf("the row should be back with the alias: %+v %v", o, ok)
	}
}

// A-4057: a walk cut short by a stop raises no alarm: it is not a walk that failed. Control: the
// same walk with a live context completes and clears nothing it should not.
func TestIntegrityWalkStoppedByItsContextRaisesNothing(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := b.Engine.CheckIntegrityCtx(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("a walk whose context had ended answered %v", err)
	}
	for _, al := range b.Engine.Alarms() {
		if al.Kind == "integrity-unchecked" || al.Kind == "integrity" {
			t.Errorf("a stopped walk raised %+v", al)
		}
	}
	if res, err := b.Engine.CheckIntegrityCtx(context.Background()); err != nil || !res.OK() {
		t.Errorf("control: %+v %v", res, err)
	}
}
