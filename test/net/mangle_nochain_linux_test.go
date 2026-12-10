//go:build linux

package nettest

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fw"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/store"
)

// A staged mangle row with no chain was a panic in the nft compiler, reached by the lockout check of a
// commit (and of a /commit check) made from a session on the box's own address. It is refused as
// E-REQUIRED now, whatever family the session came in on, and the kernel's table stays as it was.
// Controls: the same row with its chain is not refused, and the row with the chain is asked of the
// lockout check as the refused one was not.
var counts = regexp.MustCompile(`packets \d+ bytes \d+`)

func TestCommitRefusesAMangleRowWithNoChain(t *testing.T) {
	requireLab(t)
	if os.Getenv("FLINTWALL_NOCHAIN_INNER") == "" {
		box := newNS(t, "ncbox")
		cli := newNS(t, "nccli")
		veth(t, box, "b0", cli, "c0")
		box.IP("addr", "add", "192.0.2.1/24", "dev", "b0")
		box.IP("-6", "addr", "add", "2001:db8:1::1/64", "dev", "b0", "nodad")
		self, _ := os.Executable()
		cmd := exec.Command("ip", "netns", "exec", box.Name, self, "-test.run=^TestCommitRefusesAMangleRowWithNoChain$", "-test.v")
		cmd.Env = append(os.Environ(), "FLINTWALL_NOCHAIN_INNER=1")
		out, err := cmd.CombinedOutput()
		t.Logf("%s", out)
		if err != nil || !strings.Contains(string(out), "--- PASS") {
			t.Fatal("the inner run failed", err)
		}
		return
	}
	dir := t.TempDir()
	key := store.KeyFile{Path: filepath.Join(dir, "keys", "master.key")}
	secrets, err := store.OpenSecrets(filepath.Join(dir, "secrets"), key, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	f, err := fw.New(fw.Options{Root: dir, Nft: "nft", Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	graph, err := recon.NewGraph(f)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: dir, Registry: reg, KeySource: key, Secrets: secrets, Graph: graph,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx := context.Background()
	if _, err := e.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	defer exec.Command("nft", "delete", "table", "inet", "flintwall").Run()
	admin := commit.Actor{User: "root", Via: "api", Perms: commit.AllPerms()}
	c, err := e.NewCandidate(admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Add(admin, c.ID, "/firewall/zone", map[string]any{"name": "MGMT", "interfaces": []any{"b0"}, "management": []any{"ssh"}}, commit.Placement{}); err != nil {
		t.Fatal(err)
	}
	rep, err := e.Commit(ctx, commit.Request{Actor: admin, Candidate: c.ID, Message: "t", Confirm: commit.MaxConfirm})
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("%v %+v", err, rep)
	}
	if err := e.Confirm(ctx, admin); err != nil {
		t.Fatal(err)
	}
	table := func() string {
		out, _ := exec.Command("nft", "list", "table", "inet", "flintwall").CombinedOutput()
		// The counters count the box's own traffic as it runs: the rules are what is compared.
		return counts.ReplaceAllString(string(out), "packets N bytes N")
	}
	before := table()
	if !strings.Contains(before, "table inet flintwall") {
		t.Fatalf("no table to compare:\n%s", before)
	}
	for _, s := range []struct{ fam, source, local string }{
		{"IPv4", "192.0.2.10", "192.0.2.1:22"},
		{"IPv6", "2001:db8:1::10", "[2001:db8:1::1]:22"},
	} {
		a := admin
		a.Source, a.Local, a.Auth = s.source, s.local, "password"
		for _, tc := range []struct {
			name   string
			action string
			fields map[string]any
		}{
			{"no chain, change-ttl", "change-ttl", map[string]any{"name": "zz", "action": "change-ttl", "family": "ipv4", "new-ttl": "set:64"}},
			{"no chain, change-hop-limit", "change-hop-limit", map[string]any{"name": "zz", "action": "change-hop-limit", "family": "ipv6", "new-hop-limit": "set:64"}},
			{"no chain, change-mss", "change-mss", map[string]any{"name": "zz", "action": "change-mss", "new-mss": 1200}},
		} {
			cand, err := e.NewCandidate(a)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := e.Add(a, cand.ID, "/firewall/mangle", tc.fields, commit.Placement{}); err != nil {
				t.Fatalf("%s %s: %v", s.fam, tc.name, err)
			}
			rep, err := e.Commit(ctx, commit.Request{Actor: a, Candidate: cand.ID, DryRun: true})
			if err != nil {
				t.Fatalf("%s %s: %v", s.fam, tc.name, err)
			}
			refused := false
			for _, p := range rep.Problems {
				if p.Code == "E-REQUIRED" && p.Field == "chain" {
					refused = true
				}
			}
			if !refused || rep.Status != commit.StatusRejected {
				t.Errorf("%s %s: status %s, E-REQUIRED on chain %v: %+v", s.fam, tc.name, rep.Status, refused, rep.Problems)
			}
			// The control: the same row given its chain is not refused for it.
			fields := map[string]any{}
			for k, v := range tc.fields {
				fields[k] = v
			}
			fields["chain"] = "forward"
			ok, err := e.NewCandidate(a)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := e.Add(a, ok.ID, "/firewall/mangle", fields, commit.Placement{}); err != nil {
				t.Fatalf("%s %s with a chain: %v", s.fam, tc.name, err)
			}
			rep, err = e.Commit(ctx, commit.Request{Actor: a, Candidate: ok.ID, DryRun: true})
			if err != nil {
				t.Fatalf("%s %s with a chain: %v", s.fam, tc.name, err)
			}
			for _, p := range rep.Problems {
				if p.Code == "E-REQUIRED" {
					t.Errorf("%s %s with a chain: still refused: %+v", s.fam, tc.name, p)
				}
			}
			if rep.Status == commit.StatusRejected {
				t.Errorf("%s %s with a chain: rejected: %+v", s.fam, tc.name, rep.Problems)
			}
			e.Discard(a, cand.ID)
			e.Discard(a, ok.ID)
		}
		if after := table(); after != before {
			t.Errorf("%s: the kernel's table changed by a check:\n%s", s.fam, after)
		}
	}
}
