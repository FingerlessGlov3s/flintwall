package commit_test

import (
	"context"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	q "flintwall.org/flintwall/internal/schema/qos"
	"flintwall.org/flintwall/internal/testbox"
)

// classIDs stands in for the queue subsystem: its compile action answers the number the row was
// given from the class-id pool, which is what the real action builds its tree from (QOS-3).
type classIDs struct{}

func (classIDs) Name() string                                      { return "classids" }
func (classIDs) DependsOn() []string                               { return nil }
func (classIDs) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (classIDs) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (classIDs) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (classIDs) Check(context.Context, []recon.Op) error           { return nil }
func (classIDs) Apply(context.Context, []recon.Op) error           { return nil }
func (classIDs) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (classIDs) ActionPaths() []string                             { return []string{q.HTBPath} }
func (classIDs) Action(_ context.Context, _, _ string, row *schema.EffRow, _ string, _ map[string]any) (map[string]any, error) {
	n, ok := row.Effective().ID(schema.PoolHTBClass, row.ID)
	return map[string]any{"minor": int(n), "found": ok}, nil
}

// An action on a row sees the numbers the running config was given, as its status does. Without
// them, compile on an HTB class answered "this row isn't carried out" (QOS-3).
func TestActionRowHasAllocatedIDs(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&q.HTB}, Subsystems: []recon.Subsystem{classIDs{}}})
	root := testbox.Admin("root")
	c := b.Candidate(root)
	b.Add(root, c, q.HTBPath, testbox.F{"kind": "root", "name": "r", "interface": "eth0", "default-class": "c1"})
	b.Add(root, c, q.HTBPath, testbox.F{"kind": "class", "name": "c1", "parent": "root", "rate": "10M"})
	b.MustApply(root, c)
	for _, sel := range []string{"c1", "r"} {
		out, err := b.Engine.RunAction(context.Background(), root, q.HTBPath, sel, "compile", nil)
		if err != nil {
			t.Fatal(sel, err)
		}
		if out["found"] != true || out["minor"].(int) < 2 {
			t.Errorf("%s: the action's row has no class id: %v", sel, out)
		}
	}
}
