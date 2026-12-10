package commit_test

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// stager stands in for the certificate and backup subsystems: it answers what candidate it was given.
type stager struct {
	got  []string
	fail bool
}

func (*stager) Name() string                                      { return "stager" }
func (*stager) DependsOn() []string                               { return nil }
func (*stager) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (*stager) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (*stager) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (*stager) Check(context.Context, []recon.Op) error           { return nil }
func (*stager) Apply(context.Context, []recon.Op) error           { return nil }
func (*stager) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (*stager) ActionPaths() []string                             { return []string{system.CertPath, system.BackupPath} }
func (s *stager) Action(_ context.Context, _, _ string, _ *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	c, _ := args["candidate"].(string)
	s.got = append(s.got, c)
	if s.fail {
		return nil, errors.New("it failed")
	}
	return map[string]any{"staged": "x"}, nil
}

// The certificate and backup actions that stage into a candidate make a new one when given none, and
// name it (DESC-3). A candidate that is given is used as it is, and one made for an action that failed
// is taken away again, so a failure leaves nothing open.
func TestEmptyCandidateMakesANewOne(t *testing.T) {
	st := &stager{}
	b := testbox.NewWith(t, testbox.With{Objects: objectsFor(), Subsystems: []recon.Subsystem{st}})
	root := testbox.Admin("root")
	ctx := context.Background()
	count := func() int { return len(b.Engine.Candidates(root)) }
	cert := certRowForTest(t, b, root) // import-signed is a row action, and the engine asks for its row
	for _, c := range []struct {
		path, sel, action string
		args              map[string]any
	}{
		{system.CertPath, "", "import", map[string]any{"name": "a"}},
		{system.CertPath, "", "create-csr", map[string]any{"name": "a"}},
		{system.CertPath, cert, "import-signed", map[string]any{"certificate": "x"}},
		{system.BackupPath, "", "restore-preview", map[string]any{"file": "f.fwbak", "passphrase": "x"}},
	} {
		st.got, st.fail = nil, false
		before := count()
		args := map[string]any{}
		for k, v := range c.args {
			args[k] = v
		}
		out, err := b.Engine.RunAction(ctx, root, c.path, c.sel, c.action, args)
		if err != nil {
			t.Fatalf("%s %s: %v", c.path, c.action, err)
		}
		id, _ := out["candidate"].(string)
		if id == "" || len(st.got) != 1 || st.got[0] != id || count() != before+1 {
			t.Fatalf("%s %s: result %v, action was given %v, candidates %d -> %d", c.path, c.action, out, st.got, before, count())
		}
		// Control: a candidate that is named is the one used, and no other is made.
		st.got = nil
		args["candidate"] = id
		out, err = b.Engine.RunAction(ctx, root, c.path, c.sel, c.action, args)
		if err != nil || st.got[0] != id || out["candidate"] != nil || count() != before+1 {
			t.Fatalf("%s %s with a candidate: %v %v %v", c.path, c.action, out, st.got, err)
		}
		// A failure takes the new candidate away.
		st.fail = true
		delete(args, "candidate")
		n := count()
		if _, err := b.Engine.RunAction(ctx, root, c.path, "", c.action, args); err == nil || count() != n {
			t.Fatalf("%s %s failed and left a candidate: %v %d -> %d", c.path, c.action, err, n, count())
		}
	}
}

// objectsFor are the real objects, less those the test box already has.
func objectsFor() []*schema.Object {
	base, err := testbox.Registry()
	if err != nil {
		panic(err)
	}
	var out []*schema.Object
	for _, o := range all.Objects() {
		if base.Object(o.Path) == nil {
			out = append(out, o)
		}
	}
	return out
}

// certRowForTest commits an imported certificate and returns its name, for a row action to name.
func certRowForTest(t *testing.T, b *testbox.Box, a commit.Actor) string {
	t.Helper()
	c := b.Candidate(a)
	b.Add(a, c, system.CertPath, F{"name": "c1", "source": "imported", "certificate": system.SamplePEM, "trusted": true})
	b.MustApply(a, c, func(r *commit.Request) {
		r.Acknowledge = []string{"W-AUDIT-1", "W-CERT-1", "W-CERT-2", "W-CERT-3", "W-CERT-4", "W-CERT-5"}
	})
	return "c1"
}
