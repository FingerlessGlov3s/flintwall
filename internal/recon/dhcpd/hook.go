package dhcpd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// HookMessage is one run of the lease hook: Kea's hook point and environment, as run_script gives
// them. Its shape is the one the WAN daemons' hook sends, so one socket could take both.
type HookMessage struct {
	Kind  string            `json:"kind"` // kea4 or kea6
	Owner string            `json:"owner,omitempty"`
	Args  []string          `json:"args"`
	Env   map[string]string `json:"env"`
	At    time.Time         `json:"at"`
}

// Point is the Kea hook point, such as leases4_committed.
func (m HookMessage) Point() string {
	if len(m.Args) > 1 {
		return m.Args[1]
	}
	return ""
}

// Environment names the wrapper script sets for the hook.
const (
	EnvSocket = "FLINTWALL_HOOK_SOCKET"
	EnvKind   = "FLINTWALL_HOOK_KIND"
)

// HookFromProcess makes a message from this process's arguments and environment.
func HookFromProcess() HookMessage {
	m := HookMessage{Kind: os.Getenv(EnvKind), Args: os.Args, Env: map[string]string{}, At: time.Now().UTC()}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if k == EnvSocket || k == EnvKind {
			continue
		}
		m.Env[k] = v
	}
	return m
}

// SendHook delivers a message and waits for the core to take it. Kea runs the hook without
// waiting for it, so this can wait a few seconds without holding a lease up.
func SendHook(socket string, m HookMessage) error {
	c, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(c).Encode(m); err != nil {
		return err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return err
	}
	if strings.TrimSpace(line) != "ok" {
		return fmt.Errorf("the core answered %q", strings.TrimSpace(line))
	}
	return nil
}

// hookServer takes the hook's messages. Only root and Kea's user may connect.
type hookServer struct {
	ln      net.Listener
	allowed map[int]bool
	handle  func(HookMessage)
	log     *slog.Logger
}

func listenHook(path string, gid int, allowed []int, handle func(HookMessage), log *slog.Logger) (*hookServer, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	os.Remove(path)
	ln, err := unixListen(path)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*hookServer, error) {
		ln.Close()
		os.Remove(path)
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		return fail(err)
	}
	if gid > 0 {
		// Without the group Kea can't open the socket and lease events stop: that is an error, not
		// a socket left root:root.
		if err := chown(path, 0, gid); err != nil {
			return fail(fmt.Errorf("giving the hook socket to group %d: %w", gid, err))
		}
	}
	s := &hookServer{ln: ln, allowed: map[int]bool{0: true}, handle: handle, log: log}
	for _, u := range allowed {
		s.allowed[u] = true
	}
	return s, nil
}

// Limits on what the hook socket takes from Kea's account: a message is a handful of leases
// and an environment well under 1 MiB, and a few events are in flight at once.
const (
	MaxHookMessage = 1 << 20
	MaxHookConns   = 64
	MaxHookLeases  = 1000
)

func (s *hookServer) serve(ctx context.Context) {
	slots := make(chan struct{}, MaxHookConns)
	go func() {
		<-ctx.Done()
		s.ln.Close()
	}()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				s.one(c)
			}()
		default:
			// Kea runs a hook at a time for each lease event; more at once than this is not Kea.
			s.log.Warn("lease hook connections over the limit, one refused")
			c.Close()
		}
	}
}

// admit says whether the peer may speak. It fails closed: a peer whose credentials the kernel
// cannot give (or a build with no way to ask) is refused, as is a user that isn't allowed.
func (s *hookServer) admit(c net.Conn) bool {
	uid, ok := peerUID(c)
	if !ok {
		s.log.Warn("lease hook from a peer whose user can't be read, ignored")
		return false
	}
	if !s.allowed[uid] {
		s.log.Warn("lease hook from a user that isn't Kea's, ignored", "uid", uid)
		return false
	}
	return true
}

func (s *hookServer) one(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if !s.admit(c) {
		return
	}
	var m HookMessage
	if err := json.NewDecoder(io.LimitReader(c, MaxHookMessage)).Decode(&m); err != nil {
		s.log.Warn("lease hook message", "error", err)
		return
	}
	s.handle(m)
	fmt.Fprintln(c, "ok")
}

// chown is a variable for the tests.
var chown = os.Chown

// unixListen listens on a unix socket whose file is created with at most mode 0660, whatever the
// process's umask is, so it is never reachable with a wider mode before the Chmod. The umask
// is process-wide; 0117 only narrows what a file made by another goroutine in that instant gets.
func unixListen(path string) (net.Listener, error) {
	old := setUmask(0o117)
	defer setUmask(old)
	return netListen(path)
}

// netListen is a variable for the tests.
var netListen = func(path string) (net.Listener, error) { return net.Listen("unix", path) }
