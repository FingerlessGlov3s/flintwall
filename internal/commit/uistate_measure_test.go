package commit_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// The number the web UI's state was "medium until measured" on: 200 writes of the layout by one
// user while four others hold near-full files, timed one by one, and what they add to the audit log. The
// same 200 writes to the preferences' views, which are audited, are the record of what the change saved.
// The numbers are logged for the results note; the test holds the audit growth, which must be none.
func TestUIStateTwoHundredWritesMeasured(t *testing.T) {
	b := testbox.New(t)
	uiUsers(t, b, "alice", "u1", "u2", "u3", "u4")
	for _, u := range []string{"u1", "u2", "u3", "u4"} {
		cols := make([]any, 64)
		for i := range cols {
			cols[i] = strings.Repeat("c", 4000)
		}
		if _, err := b.Engine.SetPersonal(testbox.Admin(u), system.UIStatePath, map[string]any{
			"layout": strings.Repeat("l", 262144), "dashboard": strings.Repeat("d", 65536), "columns": cols}); err != nil {
			t.Fatal(err)
		}
	}
	alice := testbox.Admin("alice")
	run := func(path, field string, value func(i int) any) (time.Duration, []time.Duration) {
		var each []time.Duration
		start := time.Now()
		for i := 0; i < 200; i++ {
			t0 := time.Now()
			if _, err := b.Engine.SetPersonal(alice, path, map[string]any{field: value(i)}); err != nil {
				t.Fatal(err)
			}
			each = append(each, time.Since(t0))
		}
		return time.Since(start), each
	}
	pct := func(d []time.Duration, p int) time.Duration {
		s := slices.Clone(d)
		slices.Sort(s)
		return s[len(s)*p/100-1]
	}

	before := auditCount(b)
	total, each := run(system.UIStatePath, "layout", func(i int) any { return strings.Repeat("x", 200000+i) })
	grew := auditCount(b) - before
	t.Logf("ui-state: 200 writes of a 200 kB layout, %s in all, median %s, p99 %s, audit entries added %d",
		total.Round(time.Millisecond), pct(each, 50).Round(time.Microsecond), pct(each, 99).Round(time.Microsecond), grew)
	if grew != 0 {
		t.Errorf("the UI state writes added %d audit entries", grew)
	}

	before = auditCount(b)
	total, each = run(system.PreferencesPath, "views", func(i int) any { return []any{fmt.Sprintf("%s%d", strings.Repeat("v", 60000), i)} })
	grew = auditCount(b) - before
	t.Logf("preferences views, for the record: 200 writes of a 60 kB view, %s in all, median %s, p99 %s, audit entries added %d",
		total.Round(time.Millisecond), pct(each, 50).Round(time.Microsecond), pct(each, 99).Round(time.Microsecond), grew)
	if grew != 200 {
		t.Errorf("control: 200 preferences writes added %d audit entries, want 200", grew)
	}
}
