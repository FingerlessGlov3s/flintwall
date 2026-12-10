package repotest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/all"
)

// iconFor is ui/src/shell/pathicons.ts's pathIconName: the longest entry that is the path or a parent of it.
func iconFor(icons map[string]string, path string) string {
	for p := path; p != ""; p = p[:max(0, strings.LastIndex(p, "/"))] {
		if n, ok := icons[p]; ok {
			return n
		}
	}
	return ""
}

// A-4550: every object the schema has opens in a window with an icon of its own kind, from the one mapping the web UI
// reads (ui/src/shell/pathicons.json), generated from the schema here so a new object cannot be missed: each path has
// a match, none falls back to the generic list or form icon, and every icon the mapping names is imported by name
// (so the bundle carries it, and only those). The control is a path no area has, which has no match.
func TestEveryObjectHasAWindowIcon(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "ui", "src", "shell", "pathicons.json"))
	if err != nil {
		t.Fatal(err)
	}
	icons := map[string]string{}
	if err := json.Unmarshal(raw, &icons); err != nil {
		t.Fatal(err)
	}
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, m := range reg.Meta() {
		n++
		switch got := iconFor(icons, m.Path); got {
		case "":
			t.Errorf("%s has no window icon in pathicons.json", m.Path)
		case "TableOutlined", "FormOutlined":
			t.Errorf("%s has the generic %s, which every list or form has", m.Path, got)
		}
	}
	if n < 100 {
		t.Fatalf("only %d objects", n)
	}
	if iconFor(icons, "/no-such-area/thing") != "" {
		t.Error("the control: a path of no area has an icon, so a missing one would never be found")
	}
	ts, err := os.ReadFile(filepath.Join(root, "ui", "src", "shell", "pathicons.ts"))
	if err != nil {
		t.Fatal(err)
	}
	imp := regexp.MustCompile(`(?s)^import \{(.*?)\} from '@ant-design/icons';`).FindSubmatch(ts)
	if imp == nil {
		t.Fatal("pathicons.ts imports no icons by name")
	}
	imported := map[string]bool{}
	for _, w := range strings.Split(string(imp[1]), ",") {
		imported[strings.TrimSpace(w)] = true
	}
	for p, name := range icons {
		if !imported[name] {
			t.Errorf("%s's icon %s is not imported in pathicons.ts", p, name)
		}
	}
}
