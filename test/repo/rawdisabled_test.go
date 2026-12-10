package repotest

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A trigger can hold any row on or off through the managed layer, and the config
// does not carry the hold. The firewall's compiler and its readers must read a row's `disabled`
// through the one accessor (the compiler's off, an effective row's Enabled, or a config made by
// Effective.HeldConfig) and never straight off a configured row. A raw read is allowed only where a
// comment on the same line or the line above says "raw-disabled:" and gives the reason, so every
// raw read has been looked at by a person and a new one is a failing test, not a silent gap.
var rawDisabled = regexp.MustCompile(`\.Get\("disabled"\)`)
var rawReason = regexp.MustCompile(`raw-disabled: \S+( \S+){2,}`)

// rawReads returns the 1-based lines of src that read `disabled` raw without a reason.
func rawReads(src string) []int {
	lines := strings.Split(src, "\n")
	var out []int
	for i, l := range lines {
		if !rawDisabled.MatchString(l) {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(l), "//") {
			continue // a comment about it
		}
		if rawReason.MatchString(l) || i > 0 && rawReason.MatchString(lines[i-1]) {
			continue
		}
		out = append(out, i+1)
	}
	return out
}

func TestRawDisabledReadsNeedAReason(t *testing.T) {
	// The detector can fail: a bare read is found, one with a reason, on its line or above, is not.
	if got := rawReads("x := r.Get(\"disabled\").Bool()\n"); len(got) != 1 {
		t.Fatalf("a bare raw read isn't found: %v", got)
	}
	if got := rawReads("// raw-disabled: a plain config row that nothing holds\nx := r.Get(\"disabled\").Bool()\n"); len(got) != 0 {
		t.Fatalf("a reason above isn't accepted: %v", got)
	}
	if got := rawReads("x := r.Get(\"disabled\").Bool() // raw-disabled: ok\n"); len(got) != 1 {
		t.Fatalf("a reason of one word is accepted: %v", got)
	}
	for _, dir := range []string{"internal/compile/nft", "internal/recon/fw", "internal/recon/qos"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, n := range rawReads(string(b)) {
				t.Errorf("%s:%d reads `disabled` off a configured row; use the accessor, or say why with a raw-disabled: comment", filepath.ToSlash(p), n)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
