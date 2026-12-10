package repotest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The docs site in a browser (INT-DOCS-AXE): the built site, scanned by axe in light and dark on its home page, an
// object page and the search page, with the sidebar's toggles worked by keyboard and measured. The scan's own control
// is a planted summary holding a link, the fault the sidebar had, which it must find. Needs Hugo, Node and Edge, so it
// runs with FLINTWALL_UI_TOUR=1 and skips with a message otherwise.
func TestDocsSiteAxe(t *testing.T) {
	if os.Getenv("FLINTWALL_UI_TOUR") != "1" {
		t.Skip("the docs site's browser check runs with FLINTWALL_UI_TOUR=1 (needs Hugo, Node and Edge)")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("FLINTWALL_UI_TOUR=1 but there is no node on PATH")
	}
	out := buildDocsSite(t)
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, filepath.Join(abs, "ui", "e2e", "docsaxe.mjs"), out, docsTestBase)
	cmd.Dir = filepath.Join(abs, "ui")
	got, err := cmd.CombinedOutput()
	t.Logf("%s", got)
	if err != nil || !strings.Contains(string(got), "DOCSAXE PASSED") {
		t.Fatalf("the docs site's browser check failed: %v", err)
	}
}
