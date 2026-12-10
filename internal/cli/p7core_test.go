package cli_test

import (
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/cli"
)

// A core that is stopped or stuck still accepts a connect, so the CLI took it as up and waited for
// ever for the schema, and the rescue set was never offered. Deny: a socket that is listened on and never
// answered from gives ErrCoreDown within the deadline (and not before it, which a socket that can't be
// connected to would). The control is every other test in the package, which run against a core that answers.
func TestP7CoreAcceptsAndNeverAnswers(t *testing.T) {
	old := cli.CoreReplyTimeout
	cli.CoreReplyTimeout = 700 * time.Millisecond
	defer func() { cli.CoreReplyTimeout = old }()

	dir := t.TempDir()
	stuck := filepath.Join(dir, "stuck.sock")
	l, err := net.Listen("unix", stuck)
	if err != nil {
		t.Skip("no unix sockets here:", err)
	}
	defer l.Close() // listened on, never accepted from: the kernel completes each connect

	start := time.Now()
	done := make(chan error, 1)
	go func() { _, err := cli.New(cli.Options{Socket: stuck}); done <- err }()
	select {
	case err = <-done:
	case <-time.After(8 * time.Second):
		t.Fatal("cli.New is still waiting after 8 s on a core that never answers")
	}
	took := time.Since(start)
	if !errors.Is(err, cli.ErrCoreDown) {
		t.Fatalf("a core that never answers: %v, want ErrCoreDown", err)
	}
	if took < 500*time.Millisecond || took > 5*time.Second {
		t.Errorf("gave up after %v, want about the deadline", took)
	}
}
