package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/daemon"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
	"flintwall.org/flintwall/internal/web"
)

// scaleConns are 10,000 tracked connections of both families, each with a public far end, for T-UI-5 and the
// on-screen country lookups of T-UI-8. Their rates and counters change on every read, as a live table's do.
func scaleConns(n int) []map[string]any {
	out := make([]map[string]any, 0, n)
	for i := 0; i < n; i++ {
		src, dst := fmt.Sprintf("192.0.2.%d", 1+i%250), fmt.Sprintf("198.51.100.%d", 1+(i/250)%250)
		if i%2 == 1 {
			src, dst = fmt.Sprintf("2001:db8:1::%x", 1+i), fmt.Sprintf("2001:db8:ffff::%x", 1+i/7)
		}
		out = append(out, map[string]any{"connection-id": 100000 + i, "protocol": "tcp", "src-address": src, "src-port": 40000 + i%20000, "dst-address": dst, "dst-port": 443,
			"reply-src-address": dst, "reply-src-port": 443, "reply-dst-address": src, "reply-dst-port": 40000 + i%20000, "srcnat": false, "dstnat": false,
			"from-zone": "TRUST", "to-zone": "INTERNET", "rule": "web-out", "in-interface": "ether1", "out-interface": "ether2", "timeout": 431000, "age": 30, "flags": "AR",
			"orig-bytes": 2000, "repl-bytes": 90000, "orig-packets": 20, "repl-packets": 70, "total-bytes": 92000, "orig-rate": 16000, "repl-rate": 720000, "service": "https", "tcp-state": "established"})
	}
	return out
}

// scaleStandIn is the firewall stand-in with 10,000 connections whose numbers move on every read.
type scaleStandIn struct{ *fwStandIn }

func (s scaleStandIn) View(ctx context.Context, path string, q map[string]string) ([]map[string]any, error) {
	if path == firewall.ConnPath {
		s.mu.Lock()
		tick := time.Now().Unix()
		for i, c := range s.conns {
			c["orig-bytes"] = 2000 + int(tick%1000)*(i%13)
			c["repl-bytes"] = 90000 + int(tick%1000)*(i%31)
			c["total-bytes"] = c["orig-bytes"].(int) + c["repl-bytes"].(int)
			c["age"] = 30 + int(tick%100000)
		}
		s.mu.Unlock()
	}
	return s.fwStandIn.View(ctx, path, q)
}

// scaleIfaces is the interfaces' view with 10,000 rows, each with a rate that moves every second, as netdev's
// sampler gives: the generic list window's live table at T-UI-5's size.
type scaleIfaces struct{ n int }

func (scaleIfaces) Name() string                                      { return "scale-ifaces" }
func (scaleIfaces) DependsOn() []string                               { return nil }
func (scaleIfaces) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (scaleIfaces) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (scaleIfaces) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (scaleIfaces) Check(context.Context, []recon.Op) error           { return nil }
func (scaleIfaces) Apply(context.Context, []recon.Op) error           { return nil }
func (scaleIfaces) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (scaleIfaces) ViewPaths() []string                               { return []string{iface.Interface.Path} }

func (s scaleIfaces) View(context.Context, string, map[string]string) ([]map[string]any, error) {
	now := float64(time.Now().Unix())
	out := make([]map[string]any, 0, s.n)
	for i := 0; i < s.n; i++ {
		base := float64(1e5 + (i%97)*1e5)
		rx := uint64(base * (1.5 + math.Sin(now/7+float64(i))))
		out = append(out, map[string]any{"owner": "kernel", "name": fmt.Sprintf("veth%05d", i), "type": "veth", "running": "yes", "disabled": "no", "flags": "R", "rx-rate": rx, "tx-rate": rx / 4})
	}
	return out, nil
}

// T-UI-5: 10,000 rows updating live in the interfaces' list window, in headless Edge against the real web
// process and core, and the Firewall window's connections at 10,000: the frame rate while scrolling, at 60 fps's measure (the UI spike's method: a fixed scroll of
// 2,880 px/s for 10 s, with the table's updates running), with a planted 25 ms of work a frame as the control that
// must fail it; and the page's memory over a soak with live updates and scrolling, read after a forced collection
// every 30 s, judged by its trend, with a planted leak as the control. FLINTWALL_UI_SOAK is the soak's length (10m
// by default; the full hour is FLINTWALL_UI_SOAK=60m). T-UI-8's rule that only what is on screen is looked up is
// checked here too, from what the stand-in was asked.
//
// It needs Node and Edge, so it runs only with FLINTWALL_UI_SCALE=1.
func TestUIScale(t *testing.T) {
	if os.Getenv("FLINTWALL_UI_SCALE") != "1" {
		t.Skip("the 10,000-row run runs with FLINTWALL_UI_SCALE=1, and needs Node and Edge: see ui/README.md")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("FLINTWALL_UI_SCALE=1 but there is no node on PATH")
	}
	soak := 10 * time.Minute
	if v := os.Getenv("FLINTWALL_UI_SOAK"); v != "" {
		if soak, err = time.ParseDuration(v); err != nil {
			t.Fatal(err)
		}
	}
	fw := newFWStandIn()
	fw.conns = scaleConns(10000)
	objs := append([]*schema.Object{noCertRef(system.WebService), noCertRef(system.APIService), &firewall.Alias, &firewall.Entry, &iface.Interface}, fwTourObjects()...)
	b := testbox.NewWith(t, testbox.With{Objects: objs, Subsystems: []recon.Subsystem{scaleStandIn{fw}, scaleIfaces{n: 10000}}})
	b.Options.Now = time.Now
	b.Options.LoginDir = filepath.Join(b.Dir, "login")
	b.Restart()
	root := testbox.Admin("root")
	pw := "Pw-scale-0123456789ab"
	c := b.Candidate(root)
	b.Add(root, c, system.UserPath, testbox.F{"name": "alice", "group": "full", "password": pw, "allowed-address": []any{"127.0.0.0/8", "::1/128"}})
	for _, z := range []testbox.F{{"name": "TRUST", "color": "green"}, {"name": "INTERNET", "color": "red"}} {
		b.Add(root, c, firewall.ZonePath, z)
	}
	if rep := b.Commit(root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-FW-01"} }); rep.Status != commit.StatusApplied {
		codes := []string{}
		for _, p := range rep.Problems {
			codes = append(codes, p.Code)
		}
		if rep = b.Commit(root, c, func(r *commit.Request) { r.Acknowledge = codes }); rep.Status != commit.StatusApplied {
			t.Fatalf("commit: %s %v", rep.Status, rep.Problems)
		}
	}
	srv, err := api.New(b.Engine, func(*http.Request) (commit.Actor, error) { return commit.Actor{}, io.EOF }, nil)
	if err != nil {
		t.Fatal(err)
	}
	sdir, _ := os.MkdirTemp("", "fws")
	t.Cleanup(func() { os.RemoveAll(sdir) })
	sock := filepath.Join(sdir, "w")
	wl, err := daemon.ListenUnix(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go api.Serve(ctx, wl, srv.WebHandler(api.WebOptions{UID: 990, PeerUID: func(*http.Request) (int, bool) { return 990, true }}))
	urls := startWebFor(t, ctx, web.UnixCore(sock), map[string]string{"IPv4": "127.0.0.1:0", "IPv6": "[::1]:0"}, "fw-scale")
	out := os.Getenv("FLINTWALL_UI_TOUR_OUT")
	if out == "" {
		out = t.TempDir()
	}
	cfg := map[string]any{"urls": urls, "user": "alice", "password": pw, "out": out, "soakSeconds": int(soak.Seconds()), "rows": len(fw.conns)}
	cfgFile := filepath.Join(t.TempDir(), "scale.json")
	data, _ := json.Marshal(cfg)
	os.WriteFile(cfgFile, data, 0o600)
	repo, _ := filepath.Abs(filepath.Join("..", ".."))
	run, stop := context.WithTimeout(ctx, soak+20*time.Minute)
	defer stop()
	cmd := exec.CommandContext(run, node, filepath.Join(repo, "ui", "e2e", "scale.mjs"), cfgFile)
	cmd.Dir = filepath.Join(repo, "ui")
	got, err := cmd.CombinedOutput()
	t.Logf("scale output:\n%s", got)
	// The page's verdict is judged after the lookups below, so one failure does not hide the other's result.
	defer func() {
		if err != nil {
			t.Errorf("the scale run failed: %v", err)
		} else if !strings.Contains(string(got), "SCALE PASSED") {
			t.Error("the scale run ended without saying it passed")
		}
	}()
	// T-UI-8: a table of 10,000 rows looks up only what is on screen: each batch is at most a screen's worth and
	// all of them together far fewer than the table (the control: some were looked up, so the count is real).
	fw.mu.Lock()
	defer fw.mu.Unlock()
	asked := map[string]bool{}
	for _, batch := range fw.infos {
		if len(batch) > 200 {
			t.Errorf("a lookup of %d addresses at once, for a screen of rows", len(batch))
		}
		for _, a := range batch {
			asked[a] = true
		}
	}
	if len(asked) == 0 {
		t.Error("no address was looked up: the check below would pass on nothing")
	}
	if len(asked) > 2500 {
		t.Errorf("%d distinct addresses were looked up for a 10,000-row table scrolled through: not only what was on screen", len(asked))
	}
	t.Logf("T-UI-8: %d lookups, %d distinct addresses, for %d rows", len(fw.infos), len(asked), len(fw.conns))
}
