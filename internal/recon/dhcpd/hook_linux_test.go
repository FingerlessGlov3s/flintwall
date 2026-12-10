//go:build linux

package dhcpd

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Over a real unix socket the server admits a user it allows and refuses one it doesn't, and the
// refused peer gets no "ok" and no call to handle (positive control, IPv4-free: unix).
func TestHookAdmitsOnlyAllowedUsersOverARealSocket(t *testing.T) {
	me := os.Getuid()
	run := func(allow bool) (answered bool, handled int) {
		path := filepath.Join(t.TempDir(), "hook.sock")
		got := make(chan HookMessage, 1)
		s, err := listenHook(path, 0, nil, func(m HookMessage) { got <- m }, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		s.allowed = map[int]bool{}
		if allow {
			s.allowed[me] = true
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go s.serve(ctx)
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		json.NewEncoder(c).Encode(HookMessage{})
		line, _ := bufio.NewReader(c).ReadString('\n')
		return line == "ok\n", len(got)
	}
	if ok, n := run(true); !ok || n != 1 {
		t.Fatalf("control: an allowed user was not served (ok=%v handled=%d)", ok, n)
	}
	if ok, n := run(false); ok || n != 0 {
		t.Fatalf("a user that isn't allowed was served (ok=%v handled=%d)", ok, n)
	}
}

// A message past MaxHookMessage is not taken, and the one a moment after it is: the
// control proves the same socket and user serve a normal message.
func TestHookRefusesAnOversizeMessage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hook.sock")
	got := make(chan HookMessage, 2)
	s, err := listenHook(path, 0, nil, func(m HookMessage) { got <- m }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.allowed = map[int]bool{os.Getuid(): true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.serve(ctx)
	send := func(m HookMessage) bool {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		go json.NewEncoder(c).Encode(m)
		line, _ := bufio.NewReader(c).ReadString('\n')
		return line == "ok\n"
	}
	big := HookMessage{Env: map[string]string{"X": string(make([]byte, 2*MaxHookMessage))}}
	if send(big) || len(got) != 0 {
		t.Fatalf("an oversize message was taken (%d handled)", len(got))
	}
	if !send(HookMessage{Env: map[string]string{"A": "b"}}) || len(got) != 1 {
		t.Fatalf("control: a normal message was not taken")
	}
}
