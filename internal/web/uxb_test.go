package web_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/testbox/reftopo"
	"flintwall.org/flintwall/internal/web"
)

// The checks (A-4500 to A-4505) on the reference topology: a box with the product's whole
// schema and the topology typed into its CLI, the web interface in front, on IPv4 and on IPv6, and ui/e2e/uxb.mjs
// driving it: reference columns by name, an address's network, values ruled out by family and action, names
// picked from lists, Add filled in from a zone (and nothing from the global list, the control), and the review's
// screenshots. It needs Node and Edge, so it runs only with FLINTWALL_UI_UXB=1.
func TestUIUXReview(t *testing.T) {
	if os.Getenv("FLINTWALL_UI_UXB") != "1" {
		t.Skip("the checks run with FLINTWALL_UI_UXB=1, and need Node and Edge: see ui/README.md")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("FLINTWALL_UI_UXB=1 but there is no node on PATH")
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	const user, pw = "topo", "Pw-webui-0123456789ab"
	keys, aliceKey := topoKeys(t)
	lines := reftopo.Lines(keys, "Lab-0123456789abcdef", "Lab-fedcba9876543210", aliceKey)
	out := os.Getenv("FLINTWALL_UI_TOUR_OUT")
	if out == "" {
		out = t.TempDir()
	}
	repo, _ := filepath.Abs(filepath.Join("..", ".."))
	for _, fam := range []string{"IPv4", "IPv6"} {
		t.Run(fam, func(t *testing.T) {
			box := startTopoBox(t, ctx, user, pw)
			if o, code := box.script(t, strings.Join(lines, "\n")+"\n"); code != 0 {
				t.Fatalf("the topology through the CLI: exit %d\n%s", code, o)
			}
			addr := map[string]string{"IPv4": "127.0.0.1:0", "IPv6": "[::1]:0"}[fam]
			urls := startWebFor(t, ctx, web.UnixCore(box.webSock), map[string]string{fam: addr}, "fw-uxb")
			if urls[fam] == "" {
				t.Skipf("no %s loopback here", fam)
			}
			cfg := map[string]any{"url": urls[fam], "family": fam, "user": user, "password": pw, "out": filepath.Join(out, "uxb-"+fam)}
			cfgFile := filepath.Join(t.TempDir(), "uxb.json")
			data, _ := json.Marshal(cfg)
			os.WriteFile(cfgFile, data, 0o600)
			run, stop := context.WithTimeout(ctx, 10*time.Minute)
			defer stop()
			cmd := exec.CommandContext(run, node, filepath.Join(repo, "ui", "e2e", "uxb.mjs"), cfgFile)
			cmd.Dir = filepath.Join(repo, "ui")
			got, err := cmd.CombinedOutput()
			t.Logf("uxb output:\n%s", got)
			if err != nil || !strings.Contains(string(got), "UXB PASSED") {
				t.Fatalf("the UX checks failed: %v", err)
			}
		})
	}
}
