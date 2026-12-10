package commit_test

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	q "flintwall.org/flintwall/internal/schema/qos"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// answerWith stands in for a subsystem whose action answers as it is told.
type answerWith struct{ err error }

func (answerWith) Name() string                                      { return "answerwith" }
func (answerWith) DependsOn() []string                               { return nil }
func (answerWith) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (answerWith) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (answerWith) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (answerWith) Check(context.Context, []recon.Op) error           { return nil }
func (answerWith) Apply(context.Context, []recon.Op) error           { return nil }
func (answerWith) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (answerWith) ActionPaths() []string                             { return []string{q.HTBPath} }

var nextAnswer error

func (answerWith) Action(context.Context, string, string, *schema.EffRow, string, map[string]any) (map[string]any, error) {
	return nil, nextAnswer
}

// The one code E-ACTION had five meanings. Each is a code of its own now, with the status it had:
// no such action, declared and not built, a fault inside the action, a refusal that named no code (which keeps a
// code the refusal did name), and an action told the wrong scope. Each case is a different answer from the same
// call, and the controls are the ones a code of its own keeps.
func TestEachMeaningOfAnActionRefusalHasItsOwnCode(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&q.HTB}, Subsystems: []recon.Subsystem{answerWith{}}})
	root := testbox.Admin("root")
	run := func(path, sel, name string, answer error) string {
		t.Helper()
		nextAnswer = answer
		_, err := b.Engine.RunAction(context.Background(), root, path, sel, name, nil)
		var ce *commit.Error
		if !errors.As(err, &ce) {
			t.Fatalf("%s %s: %v is not a commit error", path, name, err)
		}
		return problemCode(err)
	}
	for _, c := range []struct {
		what, path, sel, name string
		answer                error
		want                  string
	}{
		{"no such action", q.HTBPath, "", "no-such-action", nil, "E-ACTION"},
		{"declared and not built", q.HTBPath, "", "compile", recon.ErrNoAction, "E-ACTION-NOT-BUILT"},
		{"a fault inside the action", q.HTBPath, "", "compile", errors.New("tc: exit status 2"), "E-ACTION-FAILED"},
		{"a refusal with no code", q.HTBPath, "", "compile", recon.BadArg("class", "", "no such class"), "E-ACTION-REFUSED"},
		{"a state refusal with no code", q.HTBPath, "", "compile", recon.Refused("", "not now"), "E-ACTION-REFUSED"},
		{"a refusal that named its code", q.HTBPath, "", "compile", recon.BadArg("class", "E-QOS-9", "no such class"), "E-QOS-9"},
		{"an object action given a row", system.UserSettingsPath, "x", "clear-lockouts", nil, "E-ACTION-SCOPE"},
	} {
		got := run(c.path, c.sel, c.name, c.answer)
		if got != c.want {
			t.Errorf("%s: code %s, want %s", c.what, got, c.want)
		}
	}
}
