package web_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/cli"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/daemon"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/accounts"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox/reftopo"
	"flintwall.org/flintwall/internal/testenv"
	"flintwall.org/flintwall/internal/web"
)

// topoBox is a core with the product's whole schema (schema/all), as the reach test has it: the commit pipeline,
// its checks and its warnings, and the accounts subsystem, with no kernel. Its API is served twice, to the CLI as
// root on one socket and to the web process on another.
type topoBox struct {
	e         *commit.Engine
	cliSock   string
	webSock   string
	loginUser string
}

func startTopoBox(t *testing.T, ctx context.Context, user, pw string) *topoBox {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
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
	if _, err := e.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	admin := commit.Actor{User: "root", Via: "api", Perms: commit.AllPerms()}
	// The same login user on every box, so the boxes' exports start the same.
	c, err := e.NewCandidate(admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Add(admin, c.ID, system.UserPath, map[string]any{"name": user, "group": "full", "password": pw, "allowed-address": []any{"127.0.0.0/8", "::1/128"}}, commit.Placement{}); err != nil {
		t.Fatal(err)
	}
	if rep, err := commitAcknowledging(e, admin, c.ID); err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("the login user: %v %+v", err, rep)
	}
	srvCLI, err := api.New(e, func(*http.Request) (commit.Actor, error) {
		return commit.Actor{User: "root", Via: "ssh", Source: "192.0.2.10", Perms: commit.AllPerms()}, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srvWeb, err := api.New(e, func(*http.Request) (commit.Actor, error) { return commit.Actor{}, io.EOF }, nil)
	if err != nil {
		t.Fatal(err)
	}
	sdir, _ := os.MkdirTemp("", "fwt")
	t.Cleanup(func() { os.RemoveAll(sdir) })
	b := &topoBox{e: e, cliSock: filepath.Join(sdir, "c"), webSock: filepath.Join(sdir, "w"), loginUser: user}
	lc, err := daemon.ListenUnix(b.cliSock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	lw, err := daemon.ListenUnix(b.webSock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	go api.Serve(ctx, lc, srvCLI.Handler())
	go api.Serve(ctx, lw, srvWeb.WebHandler(api.WebOptions{UID: 990, PeerUID: func(*http.Request) (int, bool) { return 990, true }}))
	// The engine's timers, as the daemon runs them: a commit's confirm time reverts here.
	go func() {
		tk := time.NewTicker(200 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				e.Tick(ctx)
			}
		}
	}()
	return b
}

// script runs CLI text on the box as a script does (ssh box < file), and returns what it printed.
func (b *topoBox) script(t *testing.T, text string) (string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	c, err := cli.New(cli.Options{Socket: b.cliSock, Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(""), Via: "ssh", Source: "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	code := c.Script(strings.NewReader(text))
	return out.String() + errb.String(), code
}

func (b *topoBox) export(t *testing.T) string {
	t.Helper()
	out, code := b.script(t, "/export\n")
	if code != 0 || !strings.Contains(out, "/firewall") && !strings.Contains(out, "/system") {
		t.Fatalf("export: exit %d\n%s", code, out)
	}
	return out
}

var topoSecretRef = regexp.MustCompile(`secret:[0-9A-Z]{26}`)

// topoBody is an export without its comment lines, which hold the revision and the time, and with each secret's
// reference as the same word, as test/e2e's TestM6Topology compares two boxes (A-141).
func topoBody(export string) string {
	var out []string
	for _, l := range strings.Split(export, "\n") {
		if l = strings.TrimRight(l, "\r "); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, topoSecretRef.ReplaceAllString(l, "secret:(ref)"))
		}
	}
	return strings.Join(out, "\n")
}

// lineDiff is the lines one body has and the other has not, each way, for a failure's message and the control.
func lineDiff(a, b string) (onlyA, onlyB []string) {
	count := map[string]int{}
	for _, l := range strings.Split(a, "\n") {
		count[l]++
	}
	for _, l := range strings.Split(b, "\n") {
		count[l]--
	}
	for _, l := range strings.Split(a, "\n") {
		if count[l] > 0 {
			onlyA = append(onlyA, l)
			count[l]--
		}
	}
	for _, l := range strings.Split(b, "\n") {
		if count[l] < 0 {
			onlyB = append(onlyB, l)
			count[l]++
		}
	}
	return
}

// topoKeys makes the tunnels' keys as wg does (X25519, base64), and alice's SSH key.
func topoKeys(t *testing.T) (reftopo.Keys, string) {
	t.Helper()
	gen := func() (priv, pub string) {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	}
	var k reftopo.Keys
	k.WG0, _ = gen()
	k.WG1, _ = gen()
	_, k.SitePub = gen()
	_, k.PhonePub = gen()
	_, k.LaptopPub = gen()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " alice"
}

// M8's exit: the full reference topology configured from the web interface alone, through its menu, list and
// object windows and the Diff and commit window, in headless Edge, on IPv4 (one box) and IPv6 (another), gives
// the same export as the same lines typed into the CLI on a third box: an empty difference. The control is a
// fourth box given the lines with one value changed, whose export differs from the CLI box's by exactly that
// line. ui/e2e/topology.mjs drives the page and reads nothing back through the API but the pending count; this
// test reads the exports, through the CLI, after it.
//
// It needs Node and Edge, so it runs only with FLINTWALL_UI_TOPO=1.
func TestUITopology(t *testing.T) {
	if os.Getenv("FLINTWALL_UI_TOPO") != "1" {
		t.Skip("the topology run from the web interface runs with FLINTWALL_UI_TOPO=1, and needs Node and Edge: see ui/README.md")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("FLINTWALL_UI_TOPO=1 but there is no node on PATH")
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	const user, pw = "topo", "Pw-webui-0123456789ab"
	keys, aliceKey := topoKeys(t)
	alicePW, bobPW := "Lab-0123456789abcdef", "Lab-fedcba9876543210"
	lines := reftopo.Lines(keys, alicePW, bobPW, aliceKey)

	// The CLI's box: the lines as a script, as test/e2e's M6 topology types them.
	cliBox := startTopoBox(t, ctx, user, pw)
	if out, code := cliBox.script(t, strings.Join(lines, "\n")+"\n"); code != 0 {
		t.Fatalf("the topology through the CLI: exit %d\n%s", code, out)
	}
	want := topoBody(cliBox.export(t))
	t.Logf("the CLI box's export:\n%s", want)
	if n := len(strings.Split(want, "\n")); n < 150 {
		t.Fatalf("the CLI box's export has %d lines: the topology did not go in\n%s", n, want)
	}

	// The control: one value changed makes exactly that difference, so the comparison can fail.
	ctlLines := append([]string(nil), lines...)
	for i, l := range ctlLines {
		if strings.HasPrefix(l, "/interface/ethernet set e-wan ") {
			ctlLines[i] = strings.Replace(l, "with a comma", "with a change", 1)
		}
	}
	ctlBox := startTopoBox(t, ctx, user, pw)
	if out, code := ctlBox.script(t, strings.Join(ctlLines, "\n")+"\n"); code != 0 {
		t.Fatalf("the control's lines: exit %d\n%s", code, out)
	}
	a, b := lineDiff(want, topoBody(ctlBox.export(t)))
	if len(a) != 1 || len(b) != 1 || !strings.Contains(a[0], "with a comma") || !strings.Contains(b[0], "with a change") {
		t.Fatalf("control: one changed value should differ by one line each way, got\n- %v\n+ %v", a, b)
	}

	out := os.Getenv("FLINTWALL_UI_TOUR_OUT")
	if out == "" {
		out = t.TempDir()
	}
	repo, _ := filepath.Abs(filepath.Join("..", ".."))
	for _, fam := range []string{"IPv4", "IPv6"} {
		t.Run(fam, func(t *testing.T) {
			box := startTopoBox(t, ctx, user, pw)
			addr := map[string]string{"IPv4": "127.0.0.1:0", "IPv6": "[::1]:0"}[fam]
			urls := startWebFor(t, ctx, web.UnixCore(box.webSock), map[string]string{fam: addr}, "fw-topo")
			if urls[fam] == "" {
				t.Skipf("no %s loopback here", fam)
			}
			cfg := map[string]any{"url": urls[fam], "family": fam, "user": user, "password": pw, "lines": lines, "out": filepath.Join(out, "topo-"+fam), "everyWindow": true}
			cfgFile := filepath.Join(t.TempDir(), "topo.json")
			data, _ := json.Marshal(cfg)
			os.WriteFile(cfgFile, data, 0o600)
			run, stop := context.WithTimeout(ctx, 20*time.Minute)
			defer stop()
			cmd := exec.CommandContext(run, node, filepath.Join(repo, "ui", "e2e", "topology.mjs"), cfgFile)
			cmd.Dir = filepath.Join(repo, "ui")
			got, err := cmd.CombinedOutput()
			t.Logf("topology output:\n%s", got)
			if err != nil {
				t.Fatalf("the topology run in the browser failed: %v", err)
			}
			if !strings.Contains(string(got), "TOPOLOGY CONFIGURED") {
				t.Fatal("the browser run ended without saying the topology was configured")
			}
			gotBody := topoBody(box.export(t))
			onlyCLI, onlyUI := lineDiff(want, gotBody)
			if len(onlyCLI)+len(onlyUI) > 0 {
				t.Errorf("%s: the web interface's export differs from the CLI's:\n--- only the CLI's\n%s\n--- only the interface's\n%s", fam, strings.Join(onlyCLI, "\n"), strings.Join(onlyUI, "\n"))
			} else {
				t.Logf("%s: the export from the web interface is the CLI's, %d lines, an empty difference", fam, len(strings.Split(gotBody, "\n")))
			}
			// Nothing is left staged, and the commit is confirmed: no commit of the box is waiting to revert.
			if d, _ := box.script(t, "/diff\n"); strings.TrimSpace(d) != "" {
				t.Errorf("%s: the root's diff after the run is not empty:\n%s", fam, d)
			}
		})
	}
}
