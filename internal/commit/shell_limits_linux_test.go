//go:build linux

package commit_test

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
)

func shellBox(t *testing.T, sh string) *testbox.Box {
	home := filepath.Join(t.TempDir(), "shell")
	return testbox.New(t, func(o *commit.Options) { o.Shell, o.ShellHomeBase = sh, home })
}

func auditLog(b *testbox.Box) string { return filepath.Join(b.Dir, "audit", "audit.log") }

// auditEntries reads the audit log as it is on disk, as a box coming back from a crash would.
func auditEntries(t *testing.T, b *testbox.Box) []store.AuditEntry {
	t.Helper()
	f, err := os.Open(auditLog(b))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []store.AuditEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var e store.AuditEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("an audit line doesn't parse: %v", err)
		}
		out = append(out, e)
	}
	return out
}

func entriesOf(es []store.AuditEntry, event string) []store.AuditEntry {
	var out []store.AuditEntry
	for _, e := range es {
		if e.Event == event {
			out = append(out, e)
		}
	}
	return out
}

// A command longer than the schema allows is refused before anything is recorded or run.
// Control: one at the limit runs.
func TestShellCommandLengthChecked(t *testing.T) {
	b := shellBox(t, "/bin/sh")
	a := b.Session("alice")
	if _, err := b.Engine.RunShellCommand(bg, a, "true #"+strings.Repeat("x", 4091)); err == nil {
		t.Error("a command of 4097 bytes ran")
	}
	for _, e := range auditEntries(t, b) {
		if strings.HasPrefix(e.Event, "shell.command") {
			t.Errorf("a refused command was recorded as run: %+v", e)
		}
	}
	if _, err := b.Engine.RunShellCommand(bg, a, "true #"+strings.Repeat("x", 4090)); err != nil {
		t.Errorf("control: a 4096-byte command: %v", err)
	}
}

// Output over the limit is cut, not held, and the result and the audit record say so.
// Control: a short output isn't marked.
func TestShellCommandOutputTruncatedSaysSo(t *testing.T) {
	b := shellBox(t, "/bin/sh")
	a := b.Session("alice")
	res, err := b.Engine.RunShellCommand(bg, a, "head -c 5000000 /dev/zero")
	if err != nil {
		t.Fatal(err)
	}
	if len(res["output"].(string)) != 4<<20 || res["output-truncated"] != true || res["dropped-bytes"] != int64(5000000-4<<20) {
		t.Errorf("truncation isn't reported: %d bytes, %v %v", len(res["output"].(string)), res["output-truncated"], res["dropped-bytes"])
	}
	said := false
	for _, e := range auditEntries(t, b) {
		said = said || strings.HasPrefix(e.Event, "shell.command") && strings.Contains(e.Detail, "output truncated")
	}
	if !said {
		t.Error("the audit record doesn't say the output was cut")
	}
	res, _ = b.Engine.RunShellCommand(bg, a, "echo short")
	if res["output-truncated"] != false || res["output"] != "short\n" {
		t.Errorf("control: a short output: %v", res)
	}
}
