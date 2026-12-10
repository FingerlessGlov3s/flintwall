//go:build linux

package commit_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/testbox"
)

// The rule (A-1000): a root shell, or a shell command, is on the audit record, synced, before it
// runs (A-1000). The result follows as a second entry. With the log unwritable they run all the same, with an
// alarm (A-1003, shell_unaudited_linux_test.go); only an error that is not about writing still refuses.

var runID = regexp.MustCompile(`run ([0-9A-Z]{26})`)

// With the audit log working, /system/shell command= is audited first and runs. It used to be refused
// with the log unwritable; A-1003 allows it with an alarm instead.
func TestShellCommandAuditedWhenTheLogWorks(t *testing.T) {
	b := shellBox(t, "/bin/sh")
	a := b.Session("alice")
	dir := t.TempDir()
	ran := filepath.Join(dir, "ran")

	if _, err := b.Engine.RunShellCommand(bg, a, "touch "+ran); err != nil {
		t.Fatalf("control: the command was refused with the audit log working: %v", err)
	}
	if _, err := os.Stat(ran); err != nil {
		t.Fatalf("control: the command didn't run: %v", err)
	}

	// With the log unwritable the command is allowed and loud, not refused (A-1003): see shell_unaudited_linux_test.go.
}

// The command reads the audit log from disk and reports what it finds there: its own `started`
// entry, and no result yet. That is the record preceding the side effect, and it's what a crash
// at that moment leaves: a start with no end. After the call, the end entry follows with the same
// run id and the exit status.
func TestShellCommandAuditedBeforeItRuns(t *testing.T) {
	b := shellBox(t, "/bin/sh")
	a := b.Session("alice")
	log := auditLog(b)
	command := `grep -c '"event":"shell.command","result":"started"' ` + log + `; grep -c '"event":"shell.command-end"' ` + log + `; exit 7`
	res, err := b.Engine.RunShellCommand(bg, a, command)
	if err != nil {
		t.Fatal(err)
	}
	seen := strings.Fields(res["output"].(string))
	if len(seen) != 2 || seen[0] != "1" {
		t.Fatalf("the command didn't find its started entry on disk before it ran: %q", res["output"])
	}
	if seen[1] != "0" {
		t.Errorf("a result entry was there before the command ran: %q", res["output"])
	}
	if res["exit-status"] != 7 {
		t.Errorf("exit status %v", res["exit-status"])
	}

	es := auditEntries(t, b)
	starts, ends := entriesOf(es, "shell.command"), entriesOf(es, "shell.command-end")
	if len(starts) != 1 || len(ends) != 1 {
		t.Fatalf("want one start and one end, got %d and %d", len(starts), len(ends))
	}
	s, e := starts[0], ends[0]
	if s.Result != "started" || s.User != "alice" || s.Session != a.Session || !strings.Contains(s.Detail, `"grep -c`) {
		t.Errorf("the start entry doesn't say who ran what: %+v", s)
	}
	if e.Seq <= s.Seq || e.Result != "success" || !strings.Contains(e.Detail, "exited 7") {
		t.Errorf("the end entry: %+v", e)
	}
	if sm, em := runID.FindStringSubmatch(s.Detail), runID.FindStringSubmatch(e.Detail); sm == nil || em == nil || sm[1] != em[1] {
		t.Errorf("start and end don't share a run id: %q, %q", s.Detail, e.Detail)
	}
}

// A command that fails to start still has its start and an end saying it failed. The shell is a
// path that doesn't exist.
func TestShellCommandFailureRecorded(t *testing.T) {
	b := shellBox(t, filepath.Join(t.TempDir(), "no-shell"))
	a := b.Session("alice")
	if _, err := b.Engine.RunShellCommand(bg, a, "true"); err == nil {
		t.Fatal("a command ran with no shell")
	}
	es := auditEntries(t, b)
	s, e := entriesOf(es, "shell.command"), entriesOf(es, "shell.command-end")
	if len(s) != 1 || len(e) != 1 || s[0].Result != "started" || e[0].Result != "failed" {
		t.Errorf("start %+v, end %+v", s, e)
	}
}

// Control characters in the command are stored escaped, never as raw bytes that would act on the
// terminal of whoever reads the log. Control: the printable text is there as it was typed.
func TestShellCommandAuditEscapesControlCharacters(t *testing.T) {
	b := shellBox(t, "/bin/sh")
	a := b.Session("alice")
	if _, err := b.Engine.RunShellCommand(bg, a, "true # \x1b]0;owned\x07\x1b[2J"); err != nil {
		t.Fatal(err)
	}
	s := entriesOf(auditEntries(t, b), "shell.command")
	if len(s) != 1 {
		t.Fatalf("%d start entries", len(s))
	}
	if strings.ContainsAny(s[0].Detail, "\x1b\x07") {
		t.Errorf("raw control characters in the audit entry: %q", s[0].Detail)
	}
	if !strings.Contains(s[0].Detail, `true # \x1b]0;owned\a\x1b[2J`) {
		t.Errorf("control: the command text isn't in the entry: %q", s[0].Detail)
	}
}

// standIn writes, at p, a shell for OpenShell that records in mark whether shell.start was on
// disk when it started, then waits to be killed.
func standIn(t *testing.T, p, audit, mark string) {
	script := "#!/bin/sh\nif grep -q '\"event\":\"shell.start\",\"result\":\"started\"' " + audit +
		"; then echo audited > " + mark + "; else echo unaudited > " + mark + "; fi\nexec sleep 60\n"
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("waited 5 s for %s", what)
}

// With the audit log unwritable, /system/shell is refused and no shell starts. Control, with the
// log working: the shell starts, finds shell.start already on disk, and shell.end follows its end.
func TestOpenShellAuditedFirst(t *testing.T) {
	dir := t.TempDir()
	mark := filepath.Join(dir, "mark")
	home, sh0 := filepath.Join(dir, "homes"), filepath.Join(dir, "sh")
	b := testbox.New(t, func(o *commit.Options) { o.ShellHomeBase, o.Shell = home, sh0 })
	standIn(t, sh0, auditLog(b), mark)
	a := b.Session("alice")

	sh, err := b.Engine.OpenShell(a, 24, 80, "vt100")
	if err != nil {
		t.Fatalf("control: the shell was refused with the audit log working: %v", err)
	}
	waitFor(t, "the stand-in shell to start", func() bool { _, err := os.Stat(mark); return err == nil })
	if got, _ := os.ReadFile(mark); strings.TrimSpace(string(got)) != "audited" {
		t.Errorf("the shell started before shell.start was on disk: %q", got)
	}
	sh.Proc.Kill()
	waitFor(t, "shell.end", func() bool { return len(entriesOf(auditEntries(t, b), "shell.end")) == 1 })
	es := auditEntries(t, b)
	st, end := entriesOf(es, "shell.start"), entriesOf(es, "shell.end")
	if len(st) != 1 || st[0].Result != "started" || st[0].Session != sh.ID || end[0].Session != sh.ID || end[0].Seq <= st[0].Seq {
		t.Errorf("start %+v, end %+v", st, end)
	}

	// With the log unwritable the shell is allowed and loud, not refused (A-1003): see shell_unaudited_linux_test.go.
}

// A shell that can't start has its start entry and an end saying why: every start has an end.
func TestOpenShellFailureRecorded(t *testing.T) {
	b := shellBox(t, filepath.Join(t.TempDir(), "no-shell"))
	a := b.Session("alice")
	if _, err := b.Engine.OpenShell(a, 24, 80, "vt100"); err == nil {
		t.Fatal("a shell opened with no shell binary")
	}
	es := auditEntries(t, b)
	st, end := entriesOf(es, "shell.start"), entriesOf(es, "shell.end")
	if len(st) != 1 || len(end) != 1 || st[0].Result != "started" || end[0].Result != "failed" || end[0].Session != st[0].Session {
		t.Errorf("start %+v, end %+v", st, end)
	}
}
