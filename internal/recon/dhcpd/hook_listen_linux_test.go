//go:build linux

package dhcpd

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// The socket is created with a mode that already excludes everyone else, even when the
// process's umask is wide open. Control: the final mode is 0660 either way.
func TestHookSocketIsCreatedRestricted(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	var seen int
	oldListen := netListen
	netListen = func(path string) (net.Listener, error) {
		// What the umask is while the socket file is being created.
		seen = syscall.Umask(0)
		syscall.Umask(seen)
		return oldListen(path)
	}
	defer func() { netListen = oldListen }()
	path := filepath.Join(t.TempDir(), "hook.sock")
	s, err := listenHook(path, 0, nil, func(HookMessage) {}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer s.ln.Close()
	if seen&0o007 != 0o007 || seen&0o110 != 0o110 {
		t.Errorf("umask while the socket was created: %04o, want it to leave at most 0660", seen)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if m := fi.Mode().Perm(); m != 0o660 {
		t.Errorf("socket mode %04o, want 0660", m)
	}
	if got := syscall.Umask(0); got != 0 {
		t.Errorf("umask not restored: %04o", got)
	}
}

// A failed chown is an error, not a socket Kea can't open. Control: with it working, the
// same call succeeds.
func TestHookSocketChownFailureIsAnError(t *testing.T) {
	oldChown := chown
	defer func() { chown = oldChown }()
	path := filepath.Join(t.TempDir(), "hook.sock")
	chown = func(string, int, int) error { return nil }
	s, err := listenHook(path, 4242, nil, func(HookMessage) {}, quiet)
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	s.ln.Close()

	chown = func(string, int, int) error { return errors.New("operation not permitted") }
	if s, err := listenHook(path, 4242, nil, func(HookMessage) {}, quiet); err == nil {
		s.ln.Close()
		t.Fatal("a failed chown was ignored")
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("the unusable socket was left in place")
	}
}
