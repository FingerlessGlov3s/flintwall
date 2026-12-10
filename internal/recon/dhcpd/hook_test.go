package dhcpd

import (
	"io"
	"log/slog"
	"net"
	"testing"
)

// A peer whose credentials can't be read is refused: the check fails closed. The control
// for the real socket is in hook_linux_test.go, where the same server admits an allowed user.
func TestHookRefusesAPeerWithNoReadableCredentials(t *testing.T) {
	s := &hookServer{allowed: map[int]bool{0: true}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a, b := net.Pipe() // not a unix socket, so there is no SO_PEERCRED to read
	defer a.Close()
	defer b.Close()
	if s.admit(a) {
		t.Fatal("a peer with no readable credentials was admitted")
	}
}
