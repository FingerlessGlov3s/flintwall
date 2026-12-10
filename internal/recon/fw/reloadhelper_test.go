package fw

import (
	"context"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// Reload-helper's steps run under a context the request doesn't cancel, so a caller that
// goes away after the first leaves the table whole again. The control: with the caller still there,
// the same two passes run.
func TestReloadHelperSurvivesACallerWhoGoesAway(t *testing.T) {
	for _, goAway := range []bool{false, true} {
		f, err := New(Options{Root: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		cfg := failsafeConfig(t, nil, map[string]any{"name": "LAN", "interfaces": []any{"eth1"}})
		var causes []string
		var errsAt []error
		ctx, cancel := context.WithCancel(t.Context())
		f.env = &recon.ActionEnv{
			Running: func() *schema.Effective { return cfg },
			Reconcile: func(c context.Context, cause string) error {
				causes = append(causes, cause)
				if len(causes) == 1 && goAway {
					cancel() // the session ends after the first pass
				}
				errsAt = append(errsAt, c.Err())
				return nil
			},
		}
		// A real engine's pass begins by looking at its context; this stands in for that.
		_, _ = f.reloadHelper(ctx, map[string]any{"type": "ftp", "confirm": true})
		cancel()
		if len(causes) != 2 {
			t.Fatalf("goAway=%v: %d passes %v, want 2", goAway, len(causes), causes)
		}
		for i, e := range errsAt {
			if e != nil {
				t.Errorf("goAway=%v: pass %d ran with a cancelled context: %v", goAway, i+1, e)
			}
		}
	}
}
