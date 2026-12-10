package commit_test

import (
	"context"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// A replicated shared tree becomes a commit on the secondary, laid over its own overlay, in the
// audit log as the replicator's with the original author.
func TestApplyReplica(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	zone := schema.NewRow(schema.NewID(), "")
	v, _ := reg.Object("/firewall/zone").Field("name").Type.Normalize("LAN")
	zone = zone.With("name", v)
	b := schema.EmptyConfig().Edit()
	b.Put("/firewall/zone", zone)
	rep, err := e.ApplyReplica(context.Background(), commit.Actor{User: "alice"}, b.Done(), "replicated from the primary, seq 7")
	if err != nil {
		t.Fatalf("%v %+v", err, rep)
	}
	_, running := e.Running()
	if rows := running.Rows("/firewall/zone"); len(rows) != 1 || rows[0].Get("name").Str() != "LAN" {
		t.Fatalf("running: %v", rows)
	}
	h, err := e.History(1)
	if err != nil || len(h) != 1 {
		t.Fatal(err, h)
	}
	if h[0].Author != "alice" || h[0].Via != "replica" {
		t.Errorf("the commit isn't recorded as alice's through the replicator: %+v", h[0])
	}
}

// A replicated tree the secondary can't commit is an error with the reason, nothing of it is
// applied, and its candidate doesn't stay behind (A-778): Commit reports a rejected commit in its
// report, so before this the replicator took it as applied and acked it. The positive control: the
// same tree made valid applies.
func TestApplyReplicaRejected(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	tree := func(names ...string) *schema.Config {
		b := schema.EmptyConfig().Edit()
		for _, n := range names {
			v, _ := reg.Object("/firewall/zone").Field("name").Type.Normalize(n)
			b.Put("/firewall/zone", schema.NewRow(schema.NewID(), "").With("name", v))
		}
		return b.Done()
	}
	actor := commit.Actor{User: "alice"}
	// Two zones of one name: the commit is rejected.
	rep, err := e.ApplyReplica(context.Background(), actor, tree("LAN", "LAN"), "replicated from the primary, seq 8")
	if err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("a tree that doesn't validate: %v %+v", err, rep)
	}
	if _, running := e.Running(); len(running.Rows("/firewall/zone")) != 0 {
		t.Fatalf("some of it applied: %v", running.Rows("/firewall/zone"))
	}
	if c := e.Candidates(actor); len(c) != 0 {
		t.Fatalf("its candidate stayed: %+v", c)
	}
	if _, err := e.ApplyReplica(context.Background(), actor, tree("LAN", "WAN"), "replicated from the primary, seq 9"); err != nil {
		t.Fatalf("the control: %v", err)
	}
	if _, running := e.Running(); len(running.Rows("/firewall/zone")) != 2 {
		t.Fatalf("the control didn't apply: %v", running.Rows("/firewall/zone"))
	}
}

// A replicated tree with a user in the full group applies on the secondary. The primary checked the
// author's rights (A-1491); the replicator's own permissions are write and commit, and checking the
// tree against those refused every pair whose first config has an administrator (E-GROUP-5, found by
// OS test 47 on two boxes, 2026-11-17).
func TestApplyReplicaWithAUserInFull(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	u := reg.Object("/system/user")
	name, _ := u.Field("name").Type.Normalize("admin")
	group, _ := u.Field("group").Type.Normalize("full")
	b := schema.EmptyConfig().Edit()
	allowed, err := u.Field("allowed-address").Type.Normalize([]any{"192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	b.Put("/system/user", schema.NewRow(schema.NewID(), "").With("name", name).With("group", group).With("allowed-address", allowed))
	rep, err := e.ApplyReplica(context.Background(), commit.Actor{User: "admin"}, b.Done(), "replicated from the primary, seq 4")
	if err != nil {
		t.Fatalf("%v %+v", err, rep)
	}
	_, running := e.Running()
	if rows := running.Rows("/system/user"); len(rows) != 1 || rows[0].Get("group").Str() != "full" {
		t.Fatalf("running: %v", rows)
	}
}

// A replicated tree that changes how management is reached applies on the secondary, with no confirm:
// nobody on the secondary can confirm it, and refusing it (E-CONFIRM-1) blocked sync on every real
// pair, whose two first configs each made their own management zone (OS test 47, 2026-11-17). The
// primary's commit was held to the confirm there.
func TestApplyReplicaChangingManagementNeedsNoConfirm(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	z := reg.Object("/firewall/zone")
	zone := func(name, iface string, mgmt bool) schema.Row {
		n, _ := z.Field("name").Type.Normalize(name)
		ifs, _ := z.Field("interfaces").Type.Normalize([]any{iface})
		r := schema.NewRow(schema.NewID(), "").With("name", n).With("interfaces", ifs)
		if mgmt {
			m, err := z.Field("management").Type.Normalize([]any{"ssh"})
			if err != nil {
				t.Fatal(err)
			}
			r = r.With("management", m)
		}
		return r
	}
	lan := zone("LAN", "eth1", false)
	b := schema.EmptyConfig().Edit()
	b.Put("/firewall/zone", lan)
	if _, err := e.ApplyReplica(context.Background(), commit.Actor{User: "admin"}, b.Done(), "seq 1"); err != nil {
		t.Fatalf("control, a first tree: %v", err)
	}
	b = schema.EmptyConfig().Edit()
	b.Put("/firewall/zone", lan)
	b.Put("/firewall/zone", zone("MGMT", "eth0", true))
	if rep, err := e.ApplyReplica(context.Background(), commit.Actor{User: "admin"}, b.Done(), "seq 2"); err != nil {
		t.Fatalf("a tree that changes management: %v %+v", err, rep)
	}
	if _, running := e.Running(); len(running.Rows("/firewall/zone")) != 2 {
		t.Fatalf("it didn't apply: %v", running.Rows("/firewall/zone"))
	}
}

// The secondary applies the shared half of what it is sent and refuses a tree that carries more
// (S-6): a node object, a node field of a shared row, an object nobody reviewed. Nothing of the tree
// is applied. The control is the same tree without them, which applies; the pair-wide IPv4 and IPv6
// rows are the shared half and go in.
func TestApplyReplicaRefusesWhatIsNotShared(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	zone := func(b *schema.Builder, name string) {
		v, _ := reg.Object("/firewall/zone").Field("name").Type.Normalize(name)
		b.Put("/firewall/zone", schema.NewRow(schema.NewID(), "").With("name", v))
	}
	// A node field of a shared row: the primary's name for itself.
	name, _ := reg.Object("/system/identity").Field("name").Type.Normalize("primary-box")
	b := schema.EmptyConfig().Edit()
	zone(b, "LAN")
	b.Put("/system/identity", schema.NewRow(schema.SingletonID, "").With("name", name))
	_, err = e.ApplyReplica(context.Background(), commit.Actor{User: "alice"}, b.Done(), "seq 1")
	if err == nil || !strings.Contains(err.Error(), "/system/identity name") {
		t.Fatalf("a node field was applied or the refusal doesn't name it: %v", err)
	}
	_, running := e.Running()
	if len(running.Rows("/firewall/zone")) != 0 || running.Rows("/system/identity") != nil && len(running.Rows("/system/identity")) != 0 {
		t.Errorf("part of a refused tree was applied: %v", running.Rows("/firewall/zone"))
	}
	// A node object whole.
	b = schema.EmptyConfig().Edit()
	zone(b, "LAN")
	keep, err := reg.Object("/system/backup").Field("local-keep").Type.Normalize(3)
	if err != nil {
		t.Fatal(err)
	}
	b.Put("/system/backup", schema.NewRow(schema.SingletonID, "").With("local-keep", keep))
	if _, err = e.ApplyReplica(context.Background(), commit.Actor{User: "alice"}, b.Done(), "seq 2"); err == nil || !strings.Contains(err.Error(), "/system/backup") {
		t.Errorf("a node object was applied: %v", err)
	}
	// Control: the shared half alone.
	b = schema.EmptyConfig().Edit()
	zone(b, "LAN")
	if rep, err := e.ApplyReplica(context.Background(), commit.Actor{User: "alice"}, b.Done(), "seq 3"); err != nil {
		t.Fatalf("control: %v %+v", err, rep)
	}
}

// A-4090: a replicated tree that changes nothing leaves no candidate and no audit entry,
// however many times it is sent; at the per-user bound of open candidates replication stopped.
// The positive control: a tree that changes a row applies, and the same tree again is still silent.
func TestApplyReplicaNoChangeLeavesNothingOpen(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	zone := schema.NewRow(schema.NewID(), "")
	v, _ := reg.Object("/firewall/zone").Field("name").Type.Normalize("LAN")
	zone = zone.With("name", v)
	b := schema.EmptyConfig().Edit()
	b.Put("/firewall/zone", zone)
	tree := b.Done()
	ctx := context.Background()
	actor := commit.Actor{User: "replica"}
	rep, err := e.ApplyReplica(ctx, actor, tree, "first")
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("the changing tree did not apply: %v %+v", err, rep)
	}
	audit := func() int {
		n, err := e.AuditEntries(commit.Actor{User: "root", Perms: map[commit.Perm]bool{commit.PermRead: true}}, 0, 100000)
		if err != nil {
			t.Fatal(err)
		}
		return len(n)
	}
	before := audit()
	for i := 0; i < 80; i++ {
		rep, err := e.ApplyReplica(ctx, actor, tree, "again")
		if err != nil {
			t.Fatalf("apply %d: %v", i+1, err)
		}
		if rep.Status != commit.StatusNoChange {
			t.Fatalf("apply %d: status %q, want no-change", i+1, rep.Status)
		}
	}
	if n := len(e.Candidates(actor)); n != 0 {
		t.Errorf("%d candidates left open by trees that changed nothing", n)
	}
	if after := audit(); after != before {
		t.Errorf("a tree that changes nothing wrote %d audit entries", after-before)
	}
	// Control: a real change after the repeats still applies.
	z2 := schema.NewRow(schema.NewID(), "")
	n2, _ := reg.Object("/firewall/zone").Field("name").Type.Normalize("DMZ")
	b2 := tree.Edit()
	b2.Put("/firewall/zone", z2.With("name", n2))
	if rep, err := e.ApplyReplica(ctx, actor, b2.Done(), "real"); err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("the changing tree after the repeats did not apply: %v %+v", err, rep)
	}
	if n := len(e.Candidates(actor)); n != 0 {
		t.Errorf("%d candidates open after a real apply", n)
	}
}
