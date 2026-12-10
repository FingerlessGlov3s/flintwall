package all

import (
	"os"
	"strings"
	"testing"
)

// A-4071: a status field that a trigger may watch stays watchable. A box can hold a condition
// on one, and a field that loses its mark makes every commit of that config refuse. The list is a file; a
// field taken off it, or put on it, is a change somebody chose: set UPDATE_WATCHABLE=1 to rewrite it, then
// read the diff. Control: the list is not empty, and /system/addon state, the one once found lost, is on it.
func TestWatchableFieldsAreTheListedOnes(t *testing.T) {
	fields, keys := statusFieldKeys(t)
	var got []string
	for _, k := range keys {
		if fields[k].Watchable {
			got = append(got, k)
		}
	}
	text := strings.Join(got, "\n") + "\n"
	const file = "testdata/watchable.txt"
	if os.Getenv("UPDATE_WATCHABLE") != "" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, l := range strings.Fields(strings.ReplaceAll(string(want), " ", "|")) {
		have[l] = true
	}
	for _, k := range got {
		if !have[strings.ReplaceAll(k, " ", "|")] {
			t.Errorf("%s is watchable and not on the list (testdata/watchable.txt)", k)
		}
		delete(have, strings.ReplaceAll(k, " ", "|"))
	}
	for l := range have {
		t.Errorf("%s is on the list and no longer watchable: a config with a condition on it is refused at every commit", strings.ReplaceAll(l, "|", " "))
	}
	if len(got) < 100 || !strings.Contains(text, "/system/addon state\n") {
		t.Errorf("control: %d watchable fields, addon state on the list: %v", len(got), strings.Contains(text, "/system/addon state\n"))
	}
}
