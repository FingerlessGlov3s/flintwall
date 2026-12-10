package commit_test

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// keylessRule is an ordered path with no key, as firewall rules, NAT and alias entries are: a text
// import matches its rows by content.
var keylessRule = schema.Object{
	Path: "/test/keyless", Title: "Keyless rules", Help: "An ordered path with no key, for the text import's matching by content.",
	Kind: schema.Ordered,
	Fields: []schema.Field{
		{Name: "action", Type: schema.Enum("accept", "drop"), Required: true, Impact: schema.Live, Group: "General", Help: "What a match does."},
		{Name: "src", Type: schema.Prefix, Impact: schema.Live, Group: "General", Help: "Source prefix."},
		{Name: "comment", Type: schema.String(64), Impact: schema.Live, Group: "General", Help: "A note."},
	},
}

func keylessText(n int, comment string) string {
	var b strings.Builder
	b.WriteString("# Flintwall config, by test\n# subtree /test/keyless: importing this replaces only what's under it\n")
	for i := 0; i < n; i++ {
		src := fmt.Sprintf("2001:db8:%x::/48", i)
		if i%2 == 1 {
			src = fmt.Sprintf("%s.%d/32", []string{"192.0.2", "198.51.100", "203.0.113"}[i/256%3], i%256) // repeats past 768: rows may be the same
		}
		fmt.Fprintf(&b, "/test/keyless add action=drop src=%s comment=%s\n", src, comment)
	}
	return b.String()
}

// Rows with no key keep their ids when the file holds the same content, including two rows that are
// the same, and a changed row is a new one, in both families. The matching is by content, in order.
func TestTextImportMatchesKeylessRows(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&keylessRule}})
	root := b.Session("root")
	text := keylessText(6, "x") + "/test/keyless add action=accept src=192.0.2.0/24\n/test/keyless add action=accept src=192.0.2.0/24\n"
	c := b.Candidate(root)
	if _, err := b.Engine.ImportText(root, c, text, commit.TextImportOptions{}); err != nil {
		t.Fatal(err)
	}
	b.MustApply(root, c)
	_, run := b.Engine.Running()
	before := run.Rows(keylessRule.Path)
	if len(before) != 8 {
		t.Fatalf("%d rows", len(before))
	}
	// The same file again: no change at all, every id kept.
	_, d := importText(t, b, root, text, false)
	if len(d.Rows) != 0 {
		t.Fatalf("the same keyless rows again: %+v", d.Rows)
	}
	// One IPv6 row and one IPv4 row changed: each is one remove and one add, and nothing else moves.
	changed := strings.Replace(text, "src=2001:db8:2::/48 comment=x", "src=2001:db8:2::/48 comment=y", 1)
	changed = strings.Replace(changed, "src=192.0.2.3/32 comment=x", "src=192.0.2.3/32 comment=y", 1)
	_, d = importText(t, b, root, changed, false)
	ops := map[string]int{}
	for _, r := range d.Rows {
		ops[r.Op]++
	}
	if ops["remove"] != 2 || ops["add"] != 2 {
		t.Errorf("two rows changed: %+v", d.Rows)
	}
	// One of the two same rows left out: one remove.
	one := strings.Replace(text, "/test/keyless add action=accept src=192.0.2.0/24\n", "", 1)
	_, d = importText(t, b, root, one, false)
	if len(d.Rows) != 1 || d.Rows[0].Op != "remove" {
		t.Errorf("one of two same rows left out: %+v", d.Rows)
	}
}

// TestMeasureImportKeyless times a text import of keyless rows that each changed one field, so none
// matches. FLINTWALL_MEASURE=1 to run.
func TestMeasureImportKeyless(t *testing.T) {
	if os.Getenv("FLINTWALL_MEASURE") == "" {
		t.Skip("FLINTWALL_MEASURE=1 to measure")
	}
	for _, n := range []int{1000, 2000, 4000, 8000} {
		b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&keylessRule}})
		root := b.Session("root")
		c := b.Candidate(root)
		if _, err := b.Engine.ImportText(root, c, keylessText(n, "x"), commit.TextImportOptions{}); err != nil {
			t.Fatal(err)
		}
		b.MustApply(root, c)
		same, changed := keylessText(n, "x"), keylessText(n, "y")
		c = b.Candidate(root)
		start := time.Now()
		if _, err := b.Engine.ImportText(root, c, same, commit.TextImportOptions{}); err != nil {
			t.Fatal(err)
		}
		tSame := time.Since(start)
		c = b.Candidate(root)
		start = time.Now()
		if _, err := b.Engine.ImportText(root, c, changed, commit.TextImportOptions{}); err != nil {
			t.Fatal(err)
		}
		t.Logf("rows %d: the same file %v, every row changed %v", n, tSame.Round(time.Millisecond), time.Since(start).Round(time.Millisecond))
	}
}
