package commit_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	q "flintwall.org/flintwall/internal/schema/qos"
	"flintwall.org/flintwall/internal/testbox"
)

// viewSays is a subsystem whose view answers what its err and rows say.
type viewSays struct {
	classIDs
	err  error
	rows []map[string]any
}

func (v *viewSays) Name() string          { return "viewsays" }
func (v *viewSays) ViewPaths() []string   { return []string{q.HTBPath} }
func (v *viewSays) ActionPaths() []string { return nil }
func (v *viewSays) View(context.Context, string, map[string]string) ([]map[string]any, error) {
	return v.rows, v.err
}

// ROUTE-READ-CHURN-1 (A-2838): a view that could not make a consistent read because what it reads kept
// changing is a conflict the caller can retry (E-VIEW-CHANGING, 409), said in the view's own words, and
// it is not taken for a view that is too big (E-VIEW-SIZE, 400) or for a failure. Controls: a view that
// answers gives its rows, and the other two errors keep their own codes.
func TestViewChangingIsAConflictTheCallerCanRetry(t *testing.T) {
	v := &viewSays{rows: []map[string]any{{"name": "a"}}}
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&q.HTB}, Subsystems: []recon.Subsystem{v}})
	root := testbox.Admin("root")
	read := func() ([]map[string]any, error) {
		return b.Engine.ViewRows(context.Background(), root, q.HTBPath, nil)
	}
	if rows, err := read(); err != nil || len(rows) != 1 {
		t.Fatalf("control: a view that answers: %v %v", rows, err)
	}
	for _, c := range []struct {
		err  error
		code string
		kind commit.ErrorKind
	}{
		{fmt.Errorf("%w: the table moved all through the 15s", recon.ErrViewChanging), "E-VIEW-CHANGING", commit.ErrConflict},
		{fmt.Errorf("%w: 9 routes", recon.ErrViewTooBig), "E-VIEW-SIZE", commit.ErrInvalid},
	} {
		v.err = c.err
		_, err := read()
		if problemCodeOf(err) != c.code {
			t.Errorf("%v: code %q, want %s", c.err, problemCodeOf(err), c.code)
			continue
		}
		if k := kind(err); k != c.kind {
			t.Errorf("%s: kind %v, want %v", c.code, k, c.kind)
		}
	}
	// Any other failure is not dressed as a retry.
	v.err = fmt.Errorf("the kernel said no")
	if _, err := read(); err == nil || problemCodeOf(err) != "" {
		t.Errorf("another failure: %v (code %q)", err, problemCodeOf(err))
	}
}

// A-3780: a view whose source is not running (logd not answering a log read) is unavailable, 503, with
// the view's own code and words, and not an internal error. Control: a plain failure stays one.
func TestAViewWhoseSourceIsNotRunningIsUnavailable(t *testing.T) {
	v := &viewSays{rows: []map[string]any{{"name": "a"}}}
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&q.HTB}, Subsystems: []recon.Subsystem{v}})
	root := testbox.Admin("root")
	v.err = fmt.Errorf("wrapped: %w", recon.Unavailable("E-LOG-9", "flintwall-logd isn't answering: i/o timeout"))
	_, err := b.Engine.ViewRows(context.Background(), root, q.HTBPath, nil)
	if problemCodeOf(err) != "E-LOG-9" || kind(err) != commit.ErrUnavailable {
		t.Errorf("an unavailable source: code %q kind %v (%v)", problemCodeOf(err), kind(err), err)
	}
	v.err = fmt.Errorf("the kernel said no")
	if _, err := b.Engine.ViewRows(context.Background(), root, q.HTBPath, nil); err == nil || problemCodeOf(err) != "" {
		t.Errorf("control, a plain failure: %v (code %q)", err, problemCodeOf(err))
	}
}

// A-3890: a view whose reader says its caller is over their share is 429 with the view's code and words.
func TestAViewOverTheCallersShareIsRateLimited(t *testing.T) {
	v := &viewSays{rows: []map[string]any{{"name": "a"}}}
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&q.HTB}, Subsystems: []recon.Subsystem{v}})
	root := testbox.Admin("root")
	v.err = fmt.Errorf("wrapped: %w", recon.Busy("E-LOG-11", "alice already has 2 log reads running"))
	_, err := b.Engine.ViewRows(context.Background(), root, q.HTBPath, nil)
	if problemCodeOf(err) != "E-LOG-11" || kind(err) != commit.ErrRateLimited || !strings.Contains(err.Error(), "alice") {
		t.Errorf("a busy source: code %q kind %v (%v)", problemCodeOf(err), kind(err), err)
	}
}
