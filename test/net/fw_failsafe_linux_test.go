//go:build linux

package nettest

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fw"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/store"
)

// The failsafe, loaded when a revert fails, keeps ssh open as the management row had it: on
// sshd's own port, to its listen addresses and from its allowed-from, on both families. Before,
// it opened only port 22, so a box with sshd elsewhere could only be reached from the console.
// Read from real connections to a server on both ports and on two of the box's addresses, from
// a source allowed-from names and one it doesn't.
func TestFailsafeKeepsSSHOnItsOwnPort(t *testing.T) {
	requireLab(t)
	if os.Getenv("FLINTWALL_FAILSAFE_INNER") == "" {
		box, cli := newNS(t, "fsbox"), newNS(t, "fscli")
		veth(t, box, "b0", cli, "c0")
		for _, a := range []string{"192.0.2.1/24", "192.0.2.2/24"} {
			box.IP("addr", "add", a, "dev", "b0")
		}
		for _, a := range []string{"2001:db8:1::1/64", "2001:db8:1::2/64"} {
			box.IP("-6", "addr", "add", a, "dev", "b0", "nodad")
		}
		for _, a := range []string{"192.0.2.10/24", "192.0.2.20/24"} {
			cli.IP("addr", "add", a, "dev", "c0")
		}
		for _, a := range []string{"2001:db8:1::10/64", "2001:db8:1::20/64"} {
			cli.IP("-6", "addr", "add", a, "dev", "c0", "nodad")
		}
		serveMany(t, box, "box", []string{"192.0.2.1", "192.0.2.2", "2001:db8:1::1", "2001:db8:1::2"}, []int{22, 2222}, nil)
		self, _ := os.Executable()
		cmd := exec.Command("ip", "netns", "exec", box.Name, self, "-test.run=^TestFailsafeKeepsSSHOnItsOwnPort$", "-test.v")
		cmd.Env = append(os.Environ(), "FLINTWALL_FAILSAFE_INNER="+cli.Name)
		out, err := cmd.CombinedOutput()
		t.Logf("%s", out)
		if err != nil || !strings.Contains(string(out), "--- PASS") {
			t.Fatal("the inner run failed", err)
		}
		return
	}
	cli := &NS{t: t, Name: os.Getenv("FLINTWALL_FAILSAFE_INNER")}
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
	if _, _, err := e.Set(admin, c.ID, "/system/service/ssh", "", map[string]any{"port": []any{jsonNum(2222)},
		"listen-address": []any{"192.0.2.1", "2001:db8:1::1"}, "allowed-from": []any{"192.0.2.10", "2001:db8:1::10/128"}}, false); err != nil {
		t.Fatal(err)
	}
	rep, err := e.Commit(ctx, commit.Request{Actor: admin, Candidate: c.ID, Message: "t", Confirm: commit.MaxConfirm})
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("%v %+v", err, rep)
	}
	if err := e.Confirm(ctx, admin); err != nil {
		t.Fatal(err)
	}
	type probeCase struct{ src, dst, want, what string }
	check := func(stage string, cases []probeCase) {
		t.Helper()
		for _, p := range cases {
			if got := ask(t, cli, "tcp", p.dst, p.src, 0); got != p.want {
				t.Errorf("%s: %s, from %s to %s: answered by %q, wanted %q", stage, p.what, p.src, p.dst, got, p.want)
			}
		}
	}
	// The management row as committed, the control: it lets 2222 in, and not 22. It doesn't narrow
	// by listen-address, so the box's second address answers too.
	check("committed", []probeCase{
		{"192.0.2.10", "192.0.2.1:2222", "box", "sshd's port"},
		{"2001:db8:1::10", "[2001:db8:1::1]:2222", "box", "sshd's port"},
		{"192.0.2.10", "192.0.2.2:2222", "box", "another of the box's addresses"},
		{"2001:db8:1::10", "[2001:db8:1::2]:2222", "box", "another of the box's addresses"},
		{"192.0.2.10", "192.0.2.1:22", "", "port 22, which sshd isn't on"},
		{"2001:db8:1::10", "[2001:db8:1::1]:22", "", "port 22, which sshd isn't on"},
	})
	if err := f.Failsafe(ctx); err != nil {
		t.Fatal(err)
	}
	table, _ := exec.Command("nft", "list", "table", "inet", "flintwall").CombinedOutput()
	if !strings.Contains(string(table), "policy drop") || strings.Contains(string(table), "from_MGMT") {
		t.Fatalf("this isn't the failsafe's table:\n%s", table)
	}
	t.Logf("the failsafe's table:\n%s", table)
	check("failsafe", []probeCase{
		{"192.0.2.10", "192.0.2.1:2222", "box", "sshd's port, from allowed-from, to its listen address"},
		{"2001:db8:1::10", "[2001:db8:1::1]:2222", "box", "sshd's port, from allowed-from, to its listen address"},
		{"192.0.2.10", "192.0.2.1:22", "", "port 22, which sshd isn't on"},
		{"2001:db8:1::10", "[2001:db8:1::1]:22", "", "port 22, which sshd isn't on"},
		{"192.0.2.20", "192.0.2.1:2222", "", "a source allowed-from doesn't name"},
		{"2001:db8:1::20", "[2001:db8:1::1]:2222", "", "a source allowed-from doesn't name"},
		{"192.0.2.10", "192.0.2.2:2222", "", "an address sshd doesn't listen on"},
		{"2001:db8:1::10", "[2001:db8:1::2]:2222", "", "an address sshd doesn't listen on"},
	})
}
