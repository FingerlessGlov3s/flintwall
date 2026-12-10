package fw

import (
	"errors"
	"strings"
	"testing"
)

// A set that can't be read is not a set with no sources. A set that isn't loaded (the pair
// has no limit now) is the one case that counts as 0, as nft says so with ENOENT.
func TestEntriesFrom(t *testing.T) {
	full := `{"nftables": [{"set": {"name": "s", "elem": ["192.0.2.1", "192.0.2.2"]}}]}`
	empty := `{"nftables": [{"set": {"name": "s"}}]}`
	n, err := entriesFrom(full, nil, "s")
	if n != 2 || err != nil {
		t.Errorf("a set of two: %d %v", n, err)
	}
	n, err = entriesFrom(empty, nil, "s")
	if n != 0 || err != nil {
		t.Errorf("an empty set: %d %v", n, err)
	}
	n, err = entriesFrom("", errors.New("nft -j list set inet flintwall s: Error: No such file or directory"), "s")
	if n != 0 || err != nil {
		t.Errorf("a set that isn't loaded: %d %v", n, err)
	}
	for name, c := range map[string]struct {
		text string
		err  error
	}{
		"nft failed":   {"", errors.New("nft -j list set inet flintwall s: Operation not permitted")},
		"not json":     {"not json", nil},
		"truncated":    {`{"nftables": [{"set": {"elem": [`, nil},
		"wrong shape":  {`{"nftables": "x"}`, nil},
	} {
		n, err := entriesFrom(c.text, c.err, "s")
		if err == nil || !strings.Contains(err.Error(), "s") {
			t.Errorf("%s: %d %v, wanted an error", name, n, err)
		}
	}
}

// The status of a pair leaves a count out when it can't be read, and says so in "unreadable", where
// a 0 would read as nothing being tracked.
func TestUnreadableCountsAreLeftOut(t *testing.T) {
	out := map[string]any{}
	putCount(out, "a", 5, nil)
	putCount(out, "b", 0, errors.New("set x: boom"))
	if out["a"] != 5 {
		t.Errorf("a readable count: %v", out["a"])
	}
	if _, has := out["b"]; has {
		t.Errorf("an unreadable count is shown as %v", out["b"])
	}
	if got, _ := out["unreadable"].([]string); len(got) != 1 || got[0] != "b: set x: boom" {
		t.Errorf("unreadable: %v", out["unreadable"])
	}
}
