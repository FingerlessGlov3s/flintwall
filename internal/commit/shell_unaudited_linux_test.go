//go:build linux

package commit_test

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/testbox"
)

// SHELL-AUDIT-1, option (b), A-1003: with the audit log unwritable a root shell, or a shell command,
// is allowed, so the operator can get in to free the space, and says so loudly: an alarm naming who,
// when and from where, a line in the system log, and a record held back until the log works again.

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func unauditedBox(t *testing.T, sh string) (*testbox.Box, *lockedBuf) {
	logs := &lockedBuf{}
	home := filepath.Join(t.TempDir(), "shell")
	b := testbox.New(t, func(o *commit.Options) {
		o.Shell, o.ShellHomeBase = sh, home
		o.Log = slog.New(slog.NewTextHandler(logs, nil))
	})
	return b, logs
}

func alarmOf(e *commit.Engine, kind string) (commit.Alarm, bool) {
	for _, a := range e.Alarms() {
		if a.Kind == kind {
			return a, true
		}
	}
	return commit.Alarm{}, false
}

func deferredFile(b *testbox.Box) string {
	return filepath.Join(b.Dir, "config", "state", "shell-unaudited.json")
}

func TestShellCommandRunsUnauditedAndSaysSo(t *testing.T) {
	b, logs := unauditedBox(t, "/bin/sh")
	a := b.Session("alice")
	a.Source = "192.0.2.7"
	dir := t.TempDir()

	// Control: with the log working it is audited first, and nothing is raised or held.
	if _, err := b.Engine.RunShellCommand(bg, a, "touch "+filepath.Join(dir, "first")); err != nil {
		t.Fatalf("control: %v", err)
	}
	if len(entriesOf(auditEntries(t, b), "shell.command")) != 1 {
		t.Fatal("control: the command was not audited first")
	}
	if _, ok := alarmOf(b.Engine, "shell-unaudited"); ok {
		t.Fatal("control: an alarm with the log working")
	}
	if _, err := os.Stat(deferredFile(b)); err == nil {
		t.Fatal("control: a deferred record with the log working")
	}

	restore := commit.FailAuditForTest(b.Engine, errors.New("no space left on device"))
	ran := filepath.Join(dir, "ran")
	res, err := b.Engine.RunShellCommand(bg, a, "echo hi; touch "+ran)
	if err != nil {
		t.Fatalf("a shell command was refused with the audit log unwritable: %v", err)
	}
	if _, serr := os.Stat(ran); serr != nil || !strings.Contains(res["output"].(string), "hi") {
		t.Fatalf("the command did not run: %v %v", serr, res)
	}
	al, ok := alarmOf(b.Engine, "shell-unaudited")
	if !ok {
		t.Fatal("no shell-unaudited alarm")
	}
	for _, want := range []string{"alice", "192.0.2.7", a.Session, "no space left on device", b.Clock.Now().Format(time.RFC3339), "touch " + ran} {
		if !strings.Contains(al.Detail, want) {
			t.Errorf("the alarm does not say %q: %s", want, al.Detail)
		}
	}
	if l := logs.String(); !strings.Contains(l, "shell-unaudited") || !strings.Contains(l, "level=ERROR") || !strings.Contains(l, "alice") {
		t.Errorf("no system log line for the unaudited shell: %s", l)
	}
	if _, err := os.Stat(deferredFile(b)); err != nil {
		t.Errorf("the deferred record is not on a file: %v", err)
	}
	// Still raised while the log is still broken, and a second shell is another record.
	if _, err := b.Engine.RunShellCommand(bg, a, "true"); err != nil {
		t.Fatal(err)
	}
	if _, ok := alarmOf(b.Engine, "shell-unaudited"); !ok {
		t.Error("the alarm went while the log was still unwritable")
	}

	restore()
	// The next thing that is audited carries the deferred records in first.
	if _, err := b.Engine.RunShellCommand(bg, a, "true"); err != nil {
		t.Fatal(err)
	}
	es := entriesOf(auditEntries(t, b), "shell.unaudited")
	if len(es) != 2 {
		t.Fatalf("want 2 deferred records in the audit log, got %d", len(es))
	}
	d := es[0].Detail
	for _, want := range []string{"alice", "192.0.2.7", "no space left on device", "touch " + ran, b.Clock.Now().Format(time.RFC3339)} {
		if !strings.Contains(d, want) {
			t.Errorf("the deferred record does not say %q: %s", want, d)
		}
	}
	if es[0].User != "alice" || es[0].Session != a.Session || es[0].Source != "192.0.2.7" {
		t.Errorf("the deferred record is not about alice: %+v", es[0])
	}
	if _, ok := alarmOf(b.Engine, "shell-unaudited"); ok {
		t.Error("the alarm stayed after the log worked again and the record was written")
	}
	if _, err := os.Stat(deferredFile(b)); err == nil {
		t.Error("the deferred file stayed after its records were written")
	}
}

// A reboot between the shell and the log working again loses nothing: the record is read back from
// its file, written when the core starts, and the alarm is gone. Here the log is a closed file.
func TestUnauditedShellRecordSurvivesARestart(t *testing.T) {
	b, _ := unauditedBox(t, "/bin/sh")
	a := b.Session("alice")
	if err := b.Engine.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Engine.RunShellCommand(bg, a, "true"); err != nil {
		t.Fatalf("refused with the log unwritable: %v", err)
	}
	if _, err := os.Stat(deferredFile(b)); err != nil {
		t.Fatalf("no deferred file: %v", err)
	}
	b.Start()
	if n := len(entriesOf(auditEntries(t, b), "shell.unaudited")); n != 1 {
		t.Errorf("after the restart the audit log holds %d deferred records, want 1", n)
	}
	if _, ok := alarmOf(b.Engine, "shell-unaudited"); ok {
		t.Error("the alarm survived a restart whose log works")
	}
}

// The interactive shell follows the same rule.
func TestInteractiveShellRunsUnauditedAndSaysSo(t *testing.T) {
	b, logs := unauditedBox(t, "/bin/sh")
	a := b.Session("alice")
	restore := commit.FailAuditForTest(b.Engine, errors.New("input/output error"))
	sh, err := b.Engine.OpenShell(a, 24, 80, "vt100")
	if err != nil {
		t.Fatalf("a shell was refused with the audit log unwritable: %v", err)
	}
	al, ok := alarmOf(b.Engine, "shell-unaudited")
	if !ok || !strings.Contains(al.Detail, "alice") || !strings.Contains(al.Detail, "input/output error") {
		t.Errorf("alarm: %+v %v", al, ok)
	}
	if !strings.Contains(logs.String(), "shell-unaudited") {
		t.Error("no system log line")
	}
	sh.Proc.PTY.Write([]byte("exit\n"))
	select {
	case <-sh.Proc.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the shell did not end")
	}
	io.Copy(io.Discard, sh.Proc.PTY)
	sh.Drained()
	restore()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && len(entriesOf(auditEntries(t, b), "shell.unaudited")) == 0 {
		time.Sleep(50 * time.Millisecond)
	}
	if n := len(entriesOf(auditEntries(t, b), "shell.unaudited")); n != 1 {
		t.Errorf("deferred records: %d", n)
	}
	if _, ok := alarmOf(b.Engine, "shell-unaudited"); ok {
		t.Error("alarm stayed")
	}
}

// Only "cannot write" is excused. An entry that cannot be encoded is a fault of the core's own, and
// the shell is refused as before, with no alarm for an unaudited shell. Control: the same box with
// a working log runs it.
func TestShellRefusedWhenTheAuditFailureIsNotAboutWriting(t *testing.T) {
	b, _ := unauditedBox(t, "/bin/sh")
	a := b.Session("alice")
	ran := filepath.Join(t.TempDir(), "ran")
	if _, err := b.Engine.RunShellCommand(bg, a, "true"); err != nil {
		t.Fatalf("control: %v", err)
	}
	for i := 0; i < 40; i++ { // past year 9999, which JSON cannot hold
		b.Clock.Advance(290 * 365 * 24 * time.Hour)
	}
	if _, err := b.Engine.RunShellCommand(bg, a, "touch "+ran); err == nil {
		t.Error("a shell ran though its record could not even be encoded")
	}
	if _, serr := os.Stat(ran); serr == nil {
		t.Error("the command ran")
	}
	if _, ok := alarmOf(b.Engine, "shell-unaudited"); ok {
		t.Error("an unaudited-shell alarm for a shell that did not run")
	}
}
