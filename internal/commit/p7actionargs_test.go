package commit_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// An action the engine handles itself is held to its declaration like the rest. A wrong type
// or an argument it does not name is refused; a boolean given as text is refused, not read as no; and the
// schema document shows the argument's default. Controls: a real yes runs, and false is refused by the
// pending confirm.
func TestHandledActionsAreHeldToTheirArguments(t *testing.T) {
	var did []string
	b := testbox.New(t, func(o *commit.Options) {
		o.Power = func(_ context.Context, what string) error { did = append(did, what); return nil }
	})
	root := testbox.Admin("root")
	ctx := context.Background()
	c := b.Candidate(root)
	b.Set(root, c, system.SSHServicePath, "", testbox.F{"port": []any{testbox.Num(2222)}})
	b.MustApply(root, c, func(r *commit.Request) { r.Confirm = 5 * time.Minute })

	code := func(err error) string {
		var ce *commit.Error
		if errors.As(err, &ce) && len(ce.Problems) > 0 {
			return ce.Problems[0].Code
		}
		return ""
	}
	run := func(args map[string]any) error {
		_, err := b.Engine.RunAction(ctx, root, system.RebootPath, "", "reboot", args)
		return err
	}
	if err := run(map[string]any{"force": false}); code(err) != "E-REBOOT-1" {
		t.Fatalf("force=false with a confirm pending: %v", err)
	}
	if err := run(map[string]any{"force": "yes"}); code(err) != "E-TYPE" {
		t.Errorf("force=yes (not a boolean): %v", err)
	}
	if err := run(map[string]any{"forse": true}); code(err) != "E-UNKNOWN" {
		t.Errorf("an undeclared argument: %v", err)
	}
	if len(did) != 0 {
		t.Fatalf("a refused reboot ran: %v", did)
	}
	if err := run(map[string]any{"force": true}); err != nil || len(did) != 1 {
		t.Errorf("force as the text true: %v %v", err, did)
	}

	for _, o := range b.Registry.Meta() {
		if o.Path != system.RebootPath {
			continue
		}
		for _, a := range o.Actions {
			if a.Name == "reboot" {
				if len(a.Args) != 1 || a.Args[0].Default == nil || a.Args[0].Default.Bool() {
					t.Errorf("the schema's reboot argument shows no default of no: %+v", a.Args)
				}
				return
			}
		}
	}
	t.Error("no reboot action in the schema")
}
