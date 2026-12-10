package cli

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/daemon"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/testbox"
)

// lockedBuffer is output written by a running command and read by the test at once.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// toolSession is a CLI session against an engine with the stand-in tool, with an interrupt the test
// sends as flint sends SIGINT, or a terminal sends Ctrl-C.
type toolSession struct {
	*CLI
	tool *testbox.Tool
	out  *lockedBuffer
	intr chan struct{}
}

func newToolSession(t *testing.T) *toolSession {
	t.Helper()
	tl := testbox.NewTool()
	b := testbox.NewWith(t, testbox.With{Objects: testbox.ToolObjects(), Subsystems: []recon.Subsystem{tl}})
	srv, err := api.New(b.Engine, func(*http.Request) (commit.Actor, error) { return testbox.Admin("alice"), nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "ct")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := daemon.ListenUnix(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- api.Serve(ctx, l, srv.Handler()) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	out := &lockedBuffer{}
	intr := make(chan struct{})
	c, err := New(Options{Socket: sock, Stdout: out, Stderr: out, Stdin: strings.NewReader(""), Via: "ssh", Source: "192.0.2.10", Interrupt: intr})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return &toolSession{CLI: c, tool: tl, out: out, intr: intr}
}

// start runs a command, and gives its error when it ends.
func (s *toolSession) start(line string) <-chan error {
	errc := make(chan error, 1)
	go func() { errc <- s.Run(line) }()
	return errc
}

func (s *toolSession) waitFor(t *testing.T, text string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(s.out.String(), text) {
		if time.Now().After(deadline) {
			t.Fatalf("waited for %q, and the CLI printed:\n%s", text, s.out.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (s *toolSession) interrupt(t *testing.T) {
	t.Helper()
	select {
	case s.intr <- struct{}{}:
	case <-time.After(2 * time.Second):
		t.Fatal("the CLI wasn't taking an interrupt")
	}
}

func finished(t *testing.T, errc <-chan error) error {
	t.Helper()
	select {
	case err := <-errc:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("the command didn't end")
		return nil
	}
}

// A tool's lines print as they come, and Ctrl-C through the CLI's relay stops the run, which then
// prints its summary, and the command ends, as ping in a shell does (A-520). The control: a run that
// isn't interrupted goes on.
func TestToolRunPrintsLiveAndStopsOnCtrlC(t *testing.T) {
	s := newToolSession(t)
	errc := s.start("/tool/ping run address=192.0.2.1 count=0")
	s.waitFor(t, "line 3\n")
	select {
	case err := <-errc:
		t.Fatalf("the run ended by itself: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	if strings.Contains(s.out.String(), "summary") {
		t.Fatalf("a summary before Ctrl-C:\n%s", s.out.String())
	}
	s.interrupt(t)
	if err := finished(t, errc); err != nil {
		t.Fatalf("an interrupted run is a normal end: %v", err)
	}
	out := s.out.String()
	if !strings.Contains(out, "^C\n") || !strings.Contains(out, "summary: ") || !strings.Contains(out, "warning: a stand-in, not ping") {
		t.Errorf("Ctrl-C, then the summary and the result's warning, were expected:\n%s", out)
	}
	if cause := <-s.tool.Ended; !errors.Is(cause, recon.ErrStopped) {
		t.Errorf("the run should have been stopped, not dropped: %v", cause)
	}
	// A counted run ends by itself, and prints no summary of the stand-in's stop.
	s.out.mu.Lock()
	s.out.b.Reset()
	s.out.mu.Unlock()
	if err := s.Run("/tool/ping run address=192.0.2.1 count=2"); err != nil {
		t.Fatal(err)
	}
	if out := s.out.String(); !strings.Contains(out, "line 2\n") || strings.Contains(out, "summary") {
		t.Errorf("a counted run:\n%s", out)
	}
	if cause := <-s.tool.Ended; cause != nil {
		t.Errorf("%v", cause)
	}
}

// A program that doesn't stop on the first Ctrl-C is given up on at the second, which closes the
// relay and so ends the run as its caller going.
func TestSecondCtrlCGivesUp(t *testing.T) {
	s := newToolSession(t)
	errc := s.start("/tool/ping run address=198.51.100.1 count=0")
	s.waitFor(t, "line 2\n")
	s.interrupt(t)
	time.Sleep(100 * time.Millisecond)
	select {
	case err := <-errc:
		t.Fatalf("the stubborn run ended at the first interrupt: %v", err)
	default:
	}
	s.interrupt(t)
	err := finished(t, errc)
	if err == nil || !strings.Contains(err.Error(), "given up") {
		t.Errorf("the second interrupt should give up: %v", err)
	}
}

// An error from the run says what failed, before any output or after it.
func TestToolRunErrors(t *testing.T) {
	s := newToolSession(t)
	if err := s.Run("/tool/ping run address=192.0.2.99 count=1"); err == nil || !strings.Contains(err.Error(), "no route to 192.0.2.99") {
		t.Errorf("before output: %v", err)
	}
	err := s.Run("/tool/ping run address=192.0.2.98 count=3")
	if err == nil || !strings.Contains(err.Error(), "failed after a line") || !strings.Contains(s.out.String(), "line 1\n") {
		t.Errorf("after output: %v\n%s", err, s.out.String())
	}
}
