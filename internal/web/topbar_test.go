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

	"flintwall.org/flintwall/internal/web"
)

// The top bar's live readings (A-4570 to A-4579): version, uptime, load, memory, temperature and the
// WANs, in the bar and in its overflow popover, on IPv4 and on IPv6, with ui/e2e/topbar.mjs driving the built page
// in headless Edge. The core is the real one for the login and everything else; the four reads the bar makes (the
// resource status, the sensors' view, the interface view and the zones) are answered by the script's own stand-in,
// so the values the bar must show are known independently and can be changed between checks. It needs Node and
// Edge, so it runs only with FLINTWALL_UI_TOPBAR=1.
func TestUITopBar(t *testing.T) {
	if os.Getenv("FLINTWALL_UI_TOPBAR") != "1" {
		t.Skip("the top bar's checks run with FLINTWALL_UI_TOPBAR=1, and need Node and Edge: see ui/README.md")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("FLINTWALL_UI_TOPBAR=1 but there is no node on PATH")
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	const user, pw = "topo", "Pw-webui-0123456789ab"
	out := os.Getenv("FLINTWALL_UI_TOUR_OUT")
	if out == "" {
		out = t.TempDir()
	}
	repo, _ := filepath.Abs(filepath.Join("..", ".."))
	for _, fam := range []string{"IPv4", "IPv6"} {
		t.Run(fam, func(t *testing.T) {
			box := startTopoBox(t, ctx, user, pw)
			addr := map[string]string{"IPv4": "127.0.0.1:0", "IPv6": "[::1]:0"}[fam]
			urls := startWebFor(t, ctx, web.UnixCore(box.webSock), map[string]string{fam: addr}, "fw-topbar")
			if urls[fam] == "" {
				t.Skipf("no %s loopback here", fam)
			}
			cfg := map[string]any{"url": urls[fam], "family": fam, "user": user, "password": pw, "out": filepath.Join(out, "topbar-"+fam), "full": fam == "IPv4"}
			cfgFile := filepath.Join(t.TempDir(), "topbar.json")
			data, _ := json.Marshal(cfg)
			os.WriteFile(cfgFile, data, 0o600)
			run, stop := context.WithTimeout(ctx, 10*time.Minute)
			defer stop()
			cmd := exec.CommandContext(run, node, filepath.Join(repo, "ui", "e2e", "topbar.mjs"), cfgFile)
			cmd.Dir = filepath.Join(repo, "ui")
			got, err := cmd.CombinedOutput()
			t.Logf("topbar output:\n%s", got)
			if err != nil || !strings.Contains(string(got), "TOPBAR PASSED") {
				t.Fatalf("the top bar's checks failed: %v", err)
			}
		})
	}
}
