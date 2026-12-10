package web_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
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
	"flintwall.org/flintwall/internal/recon/accounts"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testenv"
	"flintwall.org/flintwall/internal/web"
)

// T-UI-REACH, "every field reachable" (M8's exit, A-4260): the generated windows against the product's whole
// schema, served by a real core with every object (schema/all) behind a real web process, on IPv4 and IPv6. For
// every object and field of /rest/schema, the interface's own form renders the field with the control the test's
// policy expects for its type, and a value goes through the form's own mapping and the real API into a candidate
// and back. Every status field renders with its type, and every action is offered where its scope says, with its
// arguments as fields. The test is ui/src/reach/reach.test.tsx, run by Vitest; this starts the box for it, and
// fails if it fails or does not say it passed.
//
// It needs Node and the UI's packages (cd ui; npm ci), so it runs only with FLINTWALL_UI_REACH=1.
func TestUIReach(t *testing.T) {
	if os.Getenv("FLINTWALL_UI_REACH") != "1" {
		t.Skip("the reach test runs with FLINTWALL_UI_REACH=1, and needs Node and ui/node_modules: see ui/README.md")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("FLINTWALL_UI_REACH=1 but there is no node on PATH")
	}
	repo, _ := filepath.Abs(filepath.Join("..", ".."))
	vitest := filepath.Join(repo, "ui", "node_modules", "vitest", "vitest.mjs")
	if _, err := os.Stat(vitest); err != nil {
		t.Fatal("FLINTWALL_UI_REACH=1 but the UI's packages are not installed: cd ui; npm ci")
	}

	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	// The accounts subsystem writes the login cache the web login reads, as on a box; nothing else is reconciled,
	// so the test reads what the API stages and keeps, not what a kernel does with it.
	key := store.KeyFile{Path: filepath.Join(root, "keys", "master.key")}
	secrets, err := store.OpenSecrets(filepath.Join(root, "secrets"), key, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	acc := accounts.New(accounts.Options{CacheDir: filepath.Join(root, "login"), AccountsDir: filepath.Join(root, "accounts"),
		BaseDir: filepath.Join(root, "accounts-base"), HomeDir: filepath.Join(root, "home"), HelperGID: -1, Secrets: secrets, Now: time.Now, Chown: testenv.Chown})
	g, err := recon.NewGraph(acc)
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: root, Registry: reg, Graph: g, KeySource: key, Secrets: secrets, LoginDir: filepath.Join(root, "login"),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), OnLogin: func(s commit.Session) { acc.RecordLogin(s.User, s.Via, s.Source, s.Key) }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	if _, err := e.Boot(context.Background()); err != nil {
		t.Fatal(err)
	}
	admin := commit.Actor{User: "root", Via: "api", Perms: commit.AllPerms()}
	pw := "Pw-walk-0123456789ab"
	c, err := e.NewCandidate(admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Add(admin, c.ID, system.UserPath, map[string]any{"name": "reach", "group": "full", "password": pw, "allowed-address": []any{"127.0.0.0/8", "::1/128"}}, commit.Placement{}); err != nil {
		t.Fatal(err)
	}
	if rep, err := commitAcknowledging(e, admin, c.ID); err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("the user: %v %+v", err, rep)
	}

	srv, err := api.New(e, func(*http.Request) (commit.Actor, error) { return commit.Actor{}, io.EOF }, nil)
	if err != nil {
		t.Fatal(err)
	}
	sdir, _ := os.MkdirTemp("", "fw")
	t.Cleanup(func() { os.RemoveAll(sdir) })
	sock := filepath.Join(sdir, "w")
	wl, err := daemon.ListenUnix(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go api.Serve(ctx, wl, srv.WebHandler(api.WebOptions{UID: 990, PeerUID: func(*http.Request) (int, bool) { return 990, true }}))
	urls := startWebFor(t, ctx, web.UnixCore(sock), map[string]string{"IPv4": "127.0.0.1:0", "IPv6": "[::1]:0"}, "fw-reach")
	sessions := map[string]map[string]string{}
	for fam, base := range urls {
		cookie, csrf := webLogin(t, base, "reach", pw)
		sessions[fam] = map[string]string{"base": base, "cookie": web.CookieName + "=" + cookie, "csrf": csrf}
	}
	if len(sessions) < 2 {
		t.Logf("only %d families listen here: %v", len(sessions), urls)
	}
	tmp := t.TempDir()
	cfgFile, outFile := filepath.Join(tmp, "reach.json"), filepath.Join(tmp, "reach.out")
	data, _ := json.Marshal(map[string]any{"sessions": sessions, "csrfHeader": web.HeaderCSRF, "candidateHeader": api.HeaderCandidate, "out": outFile})
	os.WriteFile(cfgFile, data, 0o600)

	run, stop := context.WithTimeout(context.Background(), 20*time.Minute)
	defer stop()
	cmd := exec.CommandContext(run, node, vitest, "run", "src/reach/")
	cmd.Dir = filepath.Join(repo, "ui")
	// The web process's certificate is made by the test; only this child trusts it unchecked.
	cmd.Env = append(os.Environ(), "FW_REACH="+cfgFile, "NODE_TLS_REJECT_UNAUTHORIZED=0", "NO_COLOR=1")
	got, err := cmd.CombinedOutput()
	t.Logf("vitest output:\n%s", got)
	report, _ := os.ReadFile(outFile)
	t.Logf("reach report:\n%s", report)
	if err != nil {
		t.Fatalf("the reach test failed: %v", err)
	}
	if !strings.Contains(string(report), "REACH PASSED") {
		t.Fatal("the reach test ended without saying it passed")
	}
}

// commitAcknowledging commits, accepting every warning a dry run raises.
func commitAcknowledging(e *commit.Engine, a commit.Actor, id string) (*commit.Report, error) {
	req := commit.Request{Actor: a, Candidate: id, Message: "reach", DryRun: true}
	dry, err := e.Commit(context.Background(), req)
	if err != nil {
		return dry, err
	}
	for _, p := range dry.Problems {
		if p.Severity == "warning" {
			req.Acknowledge = append(req.Acknowledge, p.Code)
		}
	}
	req.DryRun = false
	return e.Commit(context.Background(), req)
}
