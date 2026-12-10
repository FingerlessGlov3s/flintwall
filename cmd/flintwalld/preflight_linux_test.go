//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/testenv"
)

// dnsSnapshot is a config with the resolver on and a line of custom text, which unbound's own check
// reads and nothing before it does.
func dnsSnapshot(custom string) string {
	return `{"schema-version":1,"objects":{"/ip/dns":[{"id":"singleton","fields":{"enabled":true,"servers":["192.0.2.53"],"custom-server":"` + custom + `"}}]}}`
}

// treeSum is every file's name, mode and content below dir, so a test can say nothing changed.
func treeSum(t *testing.T, dir string) string {
	t.Helper()
	h := sha256.New()
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, _ := d.Info()
		h.Write([]byte(p + info.Mode().String() + "\n"))
		if d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			h.Write(b)
		}
		return nil
	})
	return hex.EncodeToString(h.Sum(nil))
}

func needPrograms(t *testing.T, names ...string) {
	t.Helper()
	testenv.NeedRoot(t, "the daemons' checks run as their own users")
	for _, n := range names {
		if _, err := exec.LookPath(pfProgram[n]); err != nil {
			t.Skipf("no %s here: %v", n, err)
		}
	}
}

func runPreflight(t *testing.T, root string, extra ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	// The command sets TMPDIR to its scratch, as the process it is in production ends with it.
	t.Setenv("TMPDIR", os.TempDir())
	scratch := filepath.Join(t.TempDir(), "scratch")
	// Each daemon's child is this test binary, in TestPreflightChild, with the programs as set here.
	old := preflightChild
	defer func() { preflightChild = old }()
	var progs []string
	for k, v := range pfProgram {
		progs = append(progs, k+"="+v)
	}
	preflightChild = func(args []string) (*exec.Cmd, error) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestPreflightChild$")
		cmd.Env = append(os.Environ(), "FW_PREFLIGHT_CHILD="+strings.Join(args, "\x1f"), "FW_PREFLIGHT_PROGRAMS="+strings.Join(progs, "\x1f"))
		return cmd, nil
	}
	code := preflightMain(append([]string{"--root", root, "--scratch", scratch}, extra...), &out)
	return code, out.String()
}

// TestPreflightChild is a daemon's check in its own process, as `flintwalld preflight --one` is,
// when a test's preflight runs it. Run alone it does nothing.
func TestPreflightChild(t *testing.T) {
	args := os.Getenv("FW_PREFLIGHT_CHILD")
	if args == "" {
		return
	}
	for _, kv := range strings.Split(os.Getenv("FW_PREFLIGHT_PROGRAMS"), "\x1f") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			pfProgram[k] = v
		}
	}
	os.Exit(preflightMain(strings.Split(args, "\x1f"), os.Stdout))
}

// A-2069: a check that leaves a process behind, or never answers and ignores its own limit, is ended
// whole with its process: nothing it started is left running.
func TestPreflightLeavesNothingRunning(t *testing.T) {
	needPrograms(t, "sshd")
	root := t.TempDir()
	commitSnapshot(t, root, dnsSnapshot("val-log-level: 1"))
	bin := t.TempDir()
	pidFile := filepath.Join(bin, "pid")
	script := filepath.Join(bin, "leave")
	os.WriteFile(script, []byte("#!/bin/sh\nsleep 300 </dev/null >/dev/null 2>&1 &\necho $! >"+pidFile+"\nexit 0\n"), 0o755)
	old := pfProgram["sshd"]
	defer func() { pfProgram["sshd"] = old }()
	pfProgram["sshd"] = script
	code, out := runPreflight(t, root, "--only", "sshd")
	b, _ := os.ReadFile(pidFile)
	pid := strings.TrimSpace(string(b))
	if pid == "" {
		t.Fatalf("positive control: the check program never ran: %d\n%s", code, out)
	}
	defer exec.Command("kill", "-9", pid).Run()
	gone := false
	for i := 0; i < 40 && !gone; i++ {
		st, err := os.ReadFile("/proc/" + pid + "/stat")
		gone = err != nil || strings.Contains(string(st), ") Z ")
		time.Sleep(50 * time.Millisecond)
	}
	if !gone {
		t.Errorf("a process the check started (%s) outlived the preflight", pid)
	}
	if !strings.HasPrefix(verdict(out, "sshd"), "ok") {
		t.Errorf("the check program said yes: %q", verdict(out, "sshd"))
	}
}

func verdict(out, name string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "daemon "+name+" ") {
			return strings.TrimPrefix(l, "daemon "+name+" ")
		}
	}
	return ""
}

// A-2069: the new image's preflight runs each daemon's own check on the config its commit would
// write. A config the resolver refuses is that daemon's fail, with its own words, and the command
// exits 1; the same config with a line unbound knows passes (the positive control), and the other
// daemons are each still given a line.
func TestPreflightRunsTheDaemonsOwnCheck(t *testing.T) {
	needPrograms(t, "unbound-checkconf", "sshd", "nft")
	root := t.TempDir()
	commitSnapshot(t, root, dnsSnapshot("val-log-level: 1"))
	before := treeSum(t, root)
	code, out := runPreflight(t, root)
	if code != 0 || !strings.HasPrefix(verdict(out, "unbound"), "ok accepts") {
		t.Fatalf("positive control: %d\n%s", code, out)
	}
	for _, d := range preflightDaemons {
		if verdict(out, d.name) == "" {
			t.Errorf("no line for %s:\n%s", d.name, out)
		}
	}
	commitSnapshot(t, root, dnsSnapshot("val-log-levelx: 1"))
	before = treeSum(t, root)
	code, out = runPreflight(t, root)
	v := verdict(out, "unbound")
	if code != 1 || !strings.HasPrefix(v, "fail ") || !strings.Contains(v, "val-log-levelx") {
		t.Errorf("a config unbound refuses: %d %q\n%s", code, v, out)
	}
	if !strings.HasPrefix(verdict(out, "sshd"), "ok") {
		t.Errorf("one daemon's fail changed another's verdict:\n%s", out)
	}
	if after := treeSum(t, root); after != before {
		t.Errorf("the preflight wrote below the config's root")
	}
}

// A-2069: the verdict is the program's: the same good config with a check program that refuses
// everything fails, and one that never answers is stopped at the limit, said, with the next daemon
// still checked. Output is one line, cut to its limit.
func TestPreflightVerdictIsTheProgramsAndBounded(t *testing.T) {
	needPrograms(t, "unbound-checkconf", "sshd")
	root := t.TempDir()
	commitSnapshot(t, root, dnsSnapshot("val-log-level: 1"))
	bin := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(bin, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old := map[string]string{}
	for k, v := range pfProgram {
		old[k] = v
	}
	defer func() {
		for k, v := range old {
			pfProgram[k] = v
		}
	}()
	pfProgram["unbound-checkconf"] = write("refuse", "head -c 100000 /dev/zero | tr '\\0' x; echo; echo refused-by-the-program; exit 1")
	pfProgram["sshd"] = write("hang", "sleep 60")
	start := time.Now()
	code, out := runPreflight(t, root, "--check-timeout", "2s")
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("a check that never answered held the preflight for %s", d)
	}
	if v := verdict(out, "unbound"); code != 1 || !strings.HasPrefix(v, "fail ") {
		t.Errorf("a refusing check program: %d %q", code, v)
	} else if len(v) > maxVerdict+16 {
		t.Errorf("a verdict of %d bytes", len(v))
	}
	if v := verdict(out, "sshd"); !strings.HasPrefix(v, "fail ") || !strings.Contains(v, "did not finish within 2s") {
		t.Errorf("a check that never answered: %q", v)
	}
	if v := verdict(out, "nft"); v == "" {
		t.Errorf("the daemon after a stopped check was not checked:\n%s", out)
	}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.HasPrefix(l, "daemon ") {
			t.Errorf("a line that is not a verdict: %q", l)
		}
	}
}
