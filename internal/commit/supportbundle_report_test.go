package commit_test

import (
	"context"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/supportbundle"
	"flintwall.org/flintwall/internal/testbox"
)

// A support bundle says which file it is collecting, out of how many; with nobody listening the same
// action is not changed (the control).
func TestSupportBundleReportsProgress(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&system.Health, &system.HealthHistory, &system.HealthSettings}}, func(o *commit.Options) {
		o.SupportSources = func(context.Context) []supportbundle.Source {
			return []supportbundle.Source{{Name: "commands/extra.txt", Fn: func(context.Context) ([]byte, error) { return []byte("extra"), nil }}}
		}
	})
	admin := testbox.Admin("alice")
	var seen []recon.ActionProgress
	ctx := recon.WithReport(context.Background(), func(p recon.ActionProgress) { seen = append(seen, p) })
	if _, err := b.Engine.RunAction(ctx, admin, system.HealthPath, "", "support-bundle", nil); err != nil {
		t.Fatal(err)
	}
	if len(seen) < 2 || seen[0].Done != 0 || seen[0].Unit != "files" || seen[len(seen)-1].Done != int64(len(seen)-1) || seen[0].Total < int64(len(seen)) {
		t.Errorf("progress %+v", seen)
	}
	if _, err := b.Engine.RunAction(context.Background(), admin, system.HealthPath, "", "support-bundle", nil); err != nil {
		t.Errorf("with nobody listening: %v", err)
	}
}
