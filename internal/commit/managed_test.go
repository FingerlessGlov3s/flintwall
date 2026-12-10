package commit_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
)

func owner(name string) commit.Actor {
	return commit.Actor{User: name, Via: "api", Owner: name, Perms: commit.AllPerms()}
}

// grantBox has a tunnel with a committed grant: vpn owns its address.
func grantBox(t *testing.T, extra F) (*testbox.Box, commit.Actor, map[string]string) {
	t.Helper()
	b := testbox.New(t)
	a := b.Session("alice")
	ids := b.Base(a)
	c := b.Candidate(a)
	f := F{"name": "g", "owner": "vpn", "tunnel": "tun0", "fields": []any{"address", "dns"}}
	for k, v := range extra {
		f[k] = v
	}
	ids["grant"] = b.Add(a, c, fake.Grant.Path, f)
	b.MustApply(a, c)
	return b, a, ids
}

func tunnelAddress(t *testing.T, b *testbox.Box) string {
	t.Helper()
	o, ok := b.Kernel.Object("tunnel/tun0")
	if !ok {
		t.Fatal("tun0 should exist")
	}
	return o.Attrs["address"]
}

func TestManagedWriteAppliesWithNoCommit(t *testing.T) {
	b, a, _ := grantBox(t, nil)
	head := b.Engine.StatusNow().Head
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"alias": "someone's pending edit"})
	tun, _ := b.Kernel.Object("tunnel/tun0")
	wan, _ := b.Kernel.Object("link/wan0")
	before := b.Kernel.LogLen()

	res, err := b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"address": "2001:DB8::5/64"})
	if err != nil {
		t.Fatal(err)
	}
	if got := tunnelAddress(t, b); got != "2001:db8::5/64" {
		t.Errorf("address, canonical: %q", got)
	}
	if len(res.Ops) != 1 || res.Ops[0].Object != "tunnel/tun0" {
		t.Errorf("only the tunnel should be touched: %+v", res.Ops)
	}
	if got := testbox.WitnessDelta(b.Kernel.Log(), before); len(got) != 1 {
		t.Errorf("the kernel saw: %v", got)
	}
	if b.Engine.StatusNow().Head != head {
		t.Error("a managed write reached the commit log")
	}
	if info, _ := b.Engine.CandidateInfoOf(a, c); info.Pending != 1 {
		t.Errorf("a managed write touched someone's candidate: %+v", info)
	}
	if o, _ := b.Kernel.Object("tunnel/tun0"); o.Index != tun.Index {
		t.Error("the tunnel was disturbed")
	}
	if o, _ := b.Kernel.Object("link/wan0"); o.Flaps != wan.Flaps || o.Index != wan.Index {
		t.Error("the link was disturbed")
	}
	if !b.HasAudit("managed.write") {
		t.Error("not audited")
	}
	// Reads show who owns it.
	_, cfg := b.Engine.Running()
	er, ok := b.Engine.EffectiveView(cfg).Row(fake.Tunnel.Path, tunID(t, b))
	if !ok {
		t.Fatal("no effective row")
	}
	if v, prov := er.Lookup("address"); v.Str() != "2001:db8::5/64" || prov != schema.FromManaged("vpn") {
		t.Errorf("effective address: %s from %s", v, prov)
	}
	if _, prov := er.Lookup("peer-endpoint"); prov != schema.FromConfig {
		t.Errorf("an unclaimed field's provenance: %s", prov)
	}
	if _, prov := er.Lookup("comment"); prov != schema.FromDefault {
		t.Errorf("an unset field's provenance: %s", prov)
	}
}

func tunID(t *testing.T, b *testbox.Box) string {
	t.Helper()
	_, cfg := b.Engine.Running()
	r, ok := schema.FindRow(b.Registry.Object(fake.Tunnel.Path), cfg, "tun0")
	if !ok {
		t.Fatal("no tun0")
	}
	return r.ID
}

func TestManagedSurvivesCommitRollbackAndReboot(t *testing.T) {
	b, a, _ := grantBox(t, nil)
	if _, err := b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"address": "2001:db8::5/64"}); err != nil {
		t.Fatal(err)
	}
	before := b.Kernel.LogLen()

	// An unrelated commit doesn't disturb it, or even touch it.
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c)
	if got := tunnelAddress(t, b); got != "2001:db8::5/64" {
		t.Errorf("a commit disturbed managed state: %q", got)
	}
	for _, e := range b.Kernel.Log()[before:] {
		if e.Key == "tunnel/tun0" {
			t.Errorf("a commit touched the tunnel: %+v", e)
		}
	}

	// Nor does a rollback (D-03).
	rev := b.Engine.StatusNow().Running
	if rep, err := b.Engine.Rollback(bg, a, rev-1, "", nil, false); err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("%v %+v", err, rep)
	}
	if got := tunnelAddress(t, b); got != "2001:db8::5/64" {
		t.Errorf("a rollback disturbed managed state: %q", got)
	}

	// Nor a restart, nor a power cut: the store comes back, and is reapplied.
	b.Restart()
	if got := tunnelAddress(t, b); got != "2001:db8::5/64" {
		t.Errorf("after restart: %q", got)
	}
	b.PowerCycle()
	if got := tunnelAddress(t, b); got != "2001:db8::5/64" {
		t.Errorf("after power loss: %q", got)
	}
}

func TestManagedWriteIsChecked(t *testing.T) {
	b, _, _ := grantBox(t, nil)
	cases := []struct {
		name   string
		actor  commit.Actor
		fields F
		rule   string
	}{
		{"no owner", testbox.Admin("alice"), F{"address": "2001:db8::5/64"}, "owner"},
		{"someone else's claim", owner("other"), F{"address": "2001:db8::5/64"}, "claim"},
		{"a field it didn't claim", owner("vpn"), F{"peer-endpoint": "[2001:db8::9]:51820"}, "claim"},
		{"an unknown field", owner("vpn"), F{"addres": "2001:db8::5/64"}, "unknown-field"},
		{"a bad value", owner("vpn"), F{"address": "not an address"}, "type"},
		{"a zone where none is allowed", owner("vpn"), F{"address": "fe80::1%eth0/64"}, "type"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := b.Engine.ManagedWrite(bg, c.actor, fake.Tunnel.Path, "tun0", c.fields)
			var ce *commit.Error
			if !errors.As(err, &ce) || ce.Problems[0].Rule != c.rule {
				t.Fatalf("want rule %s: %v", c.rule, err)
			}
			if got := tunnelAddress(t, b); got != "" {
				t.Errorf("a refused write took effect: %q", got)
			}
		})
	}
	// Positive control, on the same path.
	if _, err := b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"address": "2001:db8::5/64"}); err != nil {
		t.Fatal(err)
	}
}

// A managed write is never half in effect.
func TestManagedWriteFailureIsUndone(t *testing.T) {
	b, _, _ := grantBox(t, nil)
	if _, err := b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"address": "2001:db8::5/64"}); err != nil {
		t.Fatal(err)
	}
	b.Kernel.Inject(fake.Fault{Kind: fake.FailApply, KeyPrefix: "tunnel/tun0", Times: 1})
	if _, err := b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"address": "2001:db8::6/64"}); err == nil {
		t.Fatal("a failed apply should fail the write")
	}
	if got := tunnelAddress(t, b); got != "2001:db8::5/64" {
		t.Errorf("should be back to the last good value: %q", got)
	}
	b.Restart()
	if got := tunnelAddress(t, b); got != "2001:db8::5/64" {
		t.Errorf("the store should hold the last good value too: %q", got)
	}
}

func TestOperatorCantEditAClaimedField(t *testing.T) {
	b, a, _ := grantBox(t, nil)
	c := b.Candidate(a)
	_, _, err := b.Engine.Set(a, c, fake.Tunnel.Path, "tun0", F{"address": "2001:db8::7/64"}, false)
	if err == nil || !strings.Contains(err.Error(), "managed by vpn") {
		t.Fatalf("the error should name the owner: %v", err)
	}
	// Unclaimed fields stay with the operator.
	b.Set(a, c, fake.Tunnel.Path, "tun0", F{"peer-endpoint": "[2001:db8::9]:51820"})
	b.MustApply(a, c)
}

func TestClaimArrivingAfterAnEditBlocksTheCommit(t *testing.T) {
	// The edit was staged before the claim existed. Only commit-time validation can
	// catch that, and it has to name the owner.
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	stale := b.Candidate(a)
	b.Set(a, stale, fake.Tunnel.Path, "tun0", F{"address": "2001:db8::7/64"})
	c := b.Candidate(a)
	b.Add(a, c, fake.Grant.Path, F{"name": "g", "owner": "vpn", "tunnel": "tun0", "fields": []any{"address"}})
	b.MustApply(a, c)
	rep := b.Commit(a, stale)
	if rep.Status != commit.StatusRejected || !slices.ContainsFunc(rep.Problems, func(p schema.Problem) bool {
		return p.Rule == "managed" && strings.Contains(p.Message, "vpn")
	}) {
		t.Fatalf("%s %+v", rep.Status, rep.Problems)
	}
}

// F2: a row and the claim on its field arriving in one commit is no edit of a claimed field: the claim
// is the committer's own, made in the same breath, and the owner's value wins at apply. Two commits worked
// already. Control: once the claim is committed, an edit of the field is still refused.
func TestRowAndItsClaimInOneCommit(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	ids := b.Base(a)
	c := b.Candidate(a)
	id := b.Add(a, c, fake.Tunnel.Path, F{"name": "tun1", "parent": "wan0", "peer-endpoint": "[2001:db8::3]:51820", "address": "2001:db8::7/64"})
	b.Add(a, c, fake.Grant.Path, F{"name": "g1", "owner": "vpn", "tunnel": id, "fields": []any{"address"}})
	rep := b.Commit(a, c)
	if rep.Status == commit.StatusRejected && slices.ContainsFunc(rep.Problems, func(p schema.Problem) bool { return p.Code == "E-MANAGED" }) {
		t.Fatalf("a row and its claim in one commit was refused: %+v", rep.Problems)
	}
	if rep.Status == commit.StatusRejected {
		t.Fatalf("%s %+v", rep.Status, rep.Problems)
	}
	_ = ids
	c2 := b.Candidate(a)
	if _, _, err := b.Engine.Set(a, c2, fake.Tunnel.Path, id, F{"address": "2001:db8::8/64"}, false); err == nil || !strings.Contains(err.Error(), "managed by vpn") {
		t.Fatalf("an edit of the claimed field after the claim stands should be refused: %v", err)
	}
}

func TestOverlayClaimHoldsAndLetsConfigEdit(t *testing.T) {
	// A trigger holding a value: config can still change, and takes effect after.
	b, a, _ := grantBox(t, F{"overlay": true})
	if _, err := b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"address": "2001:db8::5/64"}); err != nil {
		t.Fatal(err)
	}
	c := b.Candidate(a)
	if !b.Set(a, c, fake.Tunnel.Path, "tun0", F{"address": "2001:db8::7/64"}) {
		t.Fatal("an overlay claim should let the operator edit")
	}
	rep := b.MustApply(a, c)
	if !slices.ContainsFunc(rep.Problems, func(p schema.Problem) bool { return p.Severity == schema.SevNotice && p.Rule == "held" }) {
		t.Errorf("the preview should say the edit is held back: %+v", rep.Problems)
	}
	if got := tunnelAddress(t, b); got != "2001:db8::5/64" {
		t.Errorf("the owner's value should still hold: %q", got)
	}
	if _, err := b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"address": nil}); err != nil {
		t.Fatal(err)
	}
	if got := tunnelAddress(t, b); got != "2001:db8::7/64" {
		t.Errorf("config should take effect once the owner lets go: %q", got)
	}
}

func TestClaimReleaseClearsOrKeeps(t *testing.T) {
	cases := []struct {
		release string
		want    string
	}{
		{"clear", ""},
		{"keep", "2001:db8::5/64"},
	}
	for _, c := range cases {
		t.Run(c.release, func(t *testing.T) {
			b, a, ids := grantBox(t, F{"on-release": c.release})
			if _, err := b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"address": "2001:db8::5/64"}); err != nil {
				t.Fatal(err)
			}
			cand := b.Candidate(a)
			if _, err := b.Engine.Remove(a, cand, fake.Grant.Path, ids["grant"]); err != nil {
				t.Fatal(err)
			}
			b.MustApply(a, cand)
			if got := tunnelAddress(t, b); got != c.want {
				t.Errorf("after release: %q, want %q", got, c.want)
			}
			// With the claim gone, the owner can't write any more.
			if _, err := b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"address": "2001:db8::6/64"}); err == nil {
				t.Error("a write with no claim was accepted")
			}
			// And restarting doesn't bring anything back.
			b.Restart()
			if got := tunnelAddress(t, b); got != c.want {
				t.Errorf("after restart: %q, want %q", got, c.want)
			}
		})
	}
}

func TestRollbackCantRestoreStaleManagedState(t *testing.T) {
	// Revoke the grant, which clears the value, then roll back to when it was granted.
	// The claim returns, and last week's value mustn't return with it (D-03).
	b, a, ids := grantBox(t, nil)
	if _, err := b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"address": "2001:db8::5/64"}); err != nil {
		t.Fatal(err)
	}
	granted := b.Engine.StatusNow().Running
	c := b.Candidate(a)
	if _, err := b.Engine.Remove(a, c, fake.Grant.Path, ids["grant"]); err != nil {
		t.Fatal(err)
	}
	b.MustApply(a, c)
	if rep, err := b.Engine.Rollback(bg, a, granted, "", nil, false); err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("%v %+v", err, rep)
	}
	if got := tunnelAddress(t, b); got != "" {
		t.Errorf("a rollback brought back stale managed state: %q", got)
	}
	// The claim itself is back, though: that's committed config.
	if _, err := b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"address": "2001:db8::6/64"}); err != nil {
		t.Fatal(err)
	}
}

func TestPublishedRows(t *testing.T) {
	b, a, _ := grantBox(t, F{"publish-routes": true})
	before := b.Kernel.LogLen()
	head := b.Engine.StatusNow().Head
	tid := tunID(t, b)
	res, err := b.Engine.ManagedPublish(bg, owner("vpn"), fake.Route.Path, F{"dst": "2001:DB8:AAAA::/48", "via": tid})
	if err != nil {
		t.Fatal(err)
	}
	if res.ID == "" {
		t.Fatal("publishing should return the row's id")
	}
	o, ok := b.Kernel.Object("route/2001:db8:aaaa::/48")
	if !ok || o.Attrs["via"] != "tunnel/tun0" {
		t.Fatalf("the published route isn't in the kernel: %+v", o)
	}
	if got := testbox.WitnessDelta(b.Kernel.Log(), before); len(got) != 1 {
		t.Errorf("only the new route should be touched: %v", got)
	}
	if b.Engine.StatusNow().Head != head {
		t.Error("publishing reached the commit log")
	}
	// It appears beside configured rows, showing its owner.
	_, cfg := b.Engine.Running()
	eff := b.Engine.EffectiveView(cfg)
	i := slices.IndexFunc(eff.Rows(fake.Route.Path), func(r schema.EffRow) bool { return r.ID == res.ID })
	if i < 0 || eff.Rows(fake.Route.Path)[i].Owner != "vpn" {
		t.Errorf("%+v", eff.Rows(fake.Route.Path))
	}
	// Commits and restarts keep it, as the reconciler treats it like any other route.
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c)
	b.PowerCycle()
	if _, ok := b.Kernel.Object("route/2001:db8:aaaa::/48"); !ok {
		t.Fatal("a published route didn't survive")
	}
	// Someone else can't publish, or withdraw it.
	if _, err := b.Engine.ManagedPublish(bg, owner("other"), fake.Route.Path, F{"dst": "2001:db8:b::/48", "via": tid}); err == nil {
		t.Error("publishing with no claim")
	}
	if _, err := b.Engine.ManagedRemove(bg, owner("other"), fake.Route.Path, res.ID); err == nil {
		t.Error("withdrawing someone else's row")
	}
	if _, err := b.Engine.ManagedRemove(bg, owner("vpn"), fake.Route.Path, res.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.Kernel.Object("route/2001:db8:aaaa::/48"); ok {
		t.Error("the route should be gone")
	}
}

// A trigger holding an object's disabled state: the same claim, on the uniform field.
func TestHoldingDisabledThroughTheManagedLayer(t *testing.T) {
	b, a, _ := grantBox(t, F{"overlay": true, "fields": []any{"disabled"}})
	wan, _ := b.Kernel.Object("link/wan0")
	head := b.Engine.StatusNow().Head
	if _, err := b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"disabled": true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.Kernel.Object("tunnel/tun0"); ok {
		t.Error("holding disabled should take the tunnel down")
	}
	if o, _ := b.Kernel.Object("link/wan0"); o.Index != wan.Index || o.Flaps != wan.Flaps {
		t.Error("it should disturb only its own object")
	}
	if b.Engine.StatusNow().Head != head {
		t.Error("a hold isn't a commit")
	}
	_, cfg := b.Engine.Running()
	r, _ := schema.FindRow(b.Registry.Object(fake.Tunnel.Path), cfg, "tun0")
	if !r.Get("disabled").IsZero() {
		t.Error("config keeps what was set: the hold is only the effective value")
	}
	// A commit in the meantime doesn't undo it.
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c)
	if _, ok := b.Kernel.Object("tunnel/tun0"); ok {
		t.Error("a commit undid a hold")
	}
	if _, err := b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"disabled": nil}); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.Kernel.Object("tunnel/tun0"); !ok {
		t.Error("clearing the hold should bring it back")
	}
}

// R-12 applies to published rows too: a number the kernel is using is one the allocator
// has saved, and no later row can be handed it.
func TestPublishedRowsKeepTheirNumbers(t *testing.T) {
	b, a, _ := grantBox(t, F{"publish-policies": true})
	res, err := b.Engine.ManagedPublish(bg, owner("vpn"), fake.Policy.Path, F{"name": "from-addon", "action": "lookup"})
	if err != nil {
		t.Fatal(err)
	}
	rule, ok := b.Kernel.Object("rule/from-addon")
	if !ok || rule.Attrs["mark"] == "" || rule.Attrs["table"] == "" {
		t.Fatalf("a published row needs its numbers: %+v", rule)
	}
	mark, table := rule.Attrs["mark"], rule.Attrs["table"]

	b.Restart()
	if o, _ := b.Kernel.Object("rule/from-addon"); o.Attrs["mark"] != mark || o.Attrs["table"] != table {
		t.Errorf("a restart moved its numbers: %+v", o.Attrs)
	}
	// A configured row that comes along later can't be handed the same ones.
	c := b.Candidate(a)
	b.Add(a, c, fake.Policy.Path, F{"name": "configured", "action": "lookup"})
	b.MustApply(a, c)
	o, ok := b.Kernel.Object("rule/configured")
	if !ok || o.Attrs["mark"] == mark || o.Attrs["table"] == table {
		t.Errorf("two rows share a number: %+v and %s %s", o.Attrs, mark, table)
	}
	if o, _ := b.Kernel.Object("rule/from-addon"); o.Attrs["mark"] != mark {
		t.Errorf("a commit moved its numbers: %+v", o.Attrs)
	}
	if res.ID == "" {
		t.Error("publishing should return an id")
	}
}

// A managed write whose apply kills the daemon every time. Before, the write was on disk
// before the apply, so every boot applied it again and died again: a boot loop no operator could
// reach in to end. Now the write is journalled with an attempt count, as a commit is: after
// MaxFinishAttempts (2) the boot undoes it, says so with an alarm and an audit entry, and comes up
// with the value from before. The expected count comes from that policy, not from the code: the
// in-process attempt is 1, the first boot is 2 and dies, the second boot undoes it.
func TestAManagedWriteThatKillsTheDaemonIsUndoneAtBoot(t *testing.T) {
	armed := false
	b := testbox.New(t, func(o *commit.Options) {
		o.Probe = func(p string) {
			if armed && strings.Contains(p, ":op:") && strings.Contains(p, "tunnel/tun0") {
				panic("killed while applying")
			}
		}
	})
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Add(a, c, fake.Grant.Path, F{"name": "g", "owner": "vpn", "tunnel": "tun0", "fields": []any{"address"}})
	b.MustApply(a, c)
	before := tunnelAddress(t, b)

	died := func(f func()) (panicked bool) {
		defer func() { panicked = recover() != nil }()
		f()
		return false
	}
	armed = true
	if !died(func() {
		b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"address": "2001:db8::5/64"})
	}) {
		t.Fatal("control: the apply didn't die")
	}
	deaths := 0
	up := false
	for boot := 1; boot <= 4 && !up; boot++ {
		b.Engine.Close()
		if died(func() {
			if _, err := b.TryStart(); err != nil {
				t.Fatalf("boot %d: %v", boot, err)
			}
		}) {
			deaths++
			continue
		}
		up = true
	}
	if !up {
		t.Fatalf("a managed write that kills the daemon is a boot loop: %d boots died", deaths)
	}
	if deaths != 1 {
		t.Errorf("%d boots died before the write was undone, want 1", deaths)
	}
	if got := tunnelAddress(t, b); got != before {
		t.Errorf("the address is %q after the write was undone, want %q", got, before)
	}
	var alarm string
	for _, al := range b.Engine.Alarms() {
		if al.Kind == "managed" {
			alarm = al.Detail
		}
	}
	if !strings.Contains(alarm, "undone") || !strings.Contains(alarm, "vpn") {
		t.Errorf("no alarm says the write was undone: %q", alarm)
	}
	if !b.HasAudit("managed.abandoned") {
		t.Error("the undo isn't audited")
	}
	// It stays undone: another boot is quiet, with the old value.
	armed = false
	b.Restart()
	if got := tunnelAddress(t, b); got != before {
		t.Errorf("after another boot: %q", got)
	}
	// Control: one death, then a boot that works, keeps the write: it was meant to happen.
	armed = true
	if !died(func() {
		b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"address": "2001:db8::7/64"})
	}) {
		t.Fatal("control: the second write's apply didn't die")
	}
	armed = false
	b.Engine.Close()
	b.Start()
	if got := tunnelAddress(t, b); got != "2001:db8::7/64" {
		t.Errorf("a write interrupted once, then booted fine, wasn't finished: %q", got)
	}
	b.Restart()
	if got := tunnelAddress(t, b); got != "2001:db8::7/64" {
		t.Errorf("a finished write was undone on a later boot: %q", got)
	}
}

// The managed store carries its format number, and a daemon that finds a newer one stops instead of
// loading what it half understands (stored formats, update flow). Control: the same file at the number
// it was written with, and with none (written before the numbers), loads.
func TestManagedStoreOfANewerFormatStopsTheStart(t *testing.T) {
	b, _, _ := grantBox(t, nil)
	if _, err := b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"address": "2001:db8::5/64"}); err != nil {
		t.Fatal(err)
	}
	if err := b.Engine.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(b.Dir, "managed", "state.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m["format"] != float64(1) {
		t.Fatalf("the file does not carry its format: %s", raw)
	}
	set := func(v any) {
		if v == nil {
			delete(m, "format")
		} else {
			m["format"] = v
		}
		out, _ := json.Marshal(m)
		if err := os.WriteFile(p, out, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	set(nil)
	if _, err := b.TryStart(); err != nil {
		t.Fatalf("control, no number: %v", err)
	}
	b.Engine.Close()
	set(2)
	if _, err := b.TryStart(); !errors.Is(err, store.ErrNewerFormat) {
		t.Fatalf("format 2: %v", err)
	}
	set(1)
	b.Start() // the box's cleanup closes the engine
}
