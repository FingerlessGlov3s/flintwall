package api

import (
	"bufio"
	"encoding/binary"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
)

// Shell relay frames, from the CLI to the core. From the core to the CLI it's the terminal's
// output as it comes, and the connection closes when the shell ends.
const (
	FrameData   = 'd' // keys typed
	FrameWindow = 'w' // the terminal's new size: rows, then columns, two bytes each
)

// WriteFrame writes one frame: its type, a two-byte length, and the payload.
func WriteFrame(w io.Writer, kind byte, payload []byte) error {
	for len(payload) > 0xffff {
		if err := WriteFrame(w, kind, payload[:0xffff]); err != nil {
			return err
		}
		payload = payload[0xffff:]
	}
	hdr := []byte{kind, 0, 0}
	binary.BigEndian.PutUint16(hdr[1:], uint16(len(payload)))
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// onShellOpen is POST /rest/system/shell/open: a root shell for this CLI session (A-126). The
// connection is taken over and relays the terminal both ways, until the shell ends, the CLI
// goes, or the session is killed.
func (s *Server) onShellOpen(w http.ResponseWriter, r *http.Request, a commit.Actor) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, r)
		return
	}
	// The shell is a relay: a request that did not ask for the upgrade starts nothing, and is told what to send
	// before a root shell is started or audited.
	if err := s.e.MayOpenShell(a); err != nil {
		s.writeErr(w, err)
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "flintwall-shell") || !headerHasToken(r.Header, "Connection", "upgrade") {
		writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-SHELL", Rule: "relay", Path: r.URL.Path,
			Message: "a shell is a relay: ask for Upgrade: flintwall-shell with Connection: Upgrade"})
		return
	}
	q := r.URL.Query()
	rows, _ := strconv.Atoi(q.Get("rows"))
	cols, _ := strconv.Atoi(q.Get("cols"))
	sh, err := s.e.OpenShell(a, rows, cols, q.Get("term"))
	if err != nil {
		s.writeErr(w, err)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		sh.Proc.Kill()
		writeProblem(w, http.StatusInternalServerError, schema.Problem{Severity: schema.SevError, Code: "E-SHELL", Rule: "relay", Message: "this connection can't carry a terminal"})
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		sh.Proc.Kill()
		return
	}
	defer conn.Close()
	io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: flintwall-shell\r\nConnection: Upgrade\r\nX-Flintwall-Shell: "+sh.ID+"\r\n\r\n")
	// Output to the CLI. It is read to its end, as the shell's last words are in it when it exits
	// The terminal stays open until this says it has.
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		io.Copy(conn, sh.Proc.PTY)
		sh.Drained()
		conn.Close()
	}()
	// Input from the CLI, until it goes.
	go func() {
		readFrames(buf.Reader, func(keys []byte) error {
			_, err := sh.Proc.PTY.Write(keys)
			return err
		}, func(rows, cols int) { sh.Proc.Resize(rows, cols) })
		sh.Proc.Kill()
	}()
	sh.Proc.Wait()
	// The connection is closed once the output has gone, or soon if something holds the terminal open.
	select {
	case <-copied:
	case <-time.After(2 * time.Second):
	}
}

// anyUnder reports whether some object type lives under a path, such as /firewall, which
// has no object of its own.
func (s *Server) anyUnder(path string) bool {
	for _, p := range s.reg.Paths() {
		if len(p) > len(path) && p[:len(path)] == path && p[len(path)] == '/' {
			return true
		}
	}
	return false
}

// readFrames reads the relay's frames from the CLI until it goes: keys to keys, and a new window
// size to resize when there's somewhere to send it.
func readFrames(r *bufio.Reader, keys func([]byte) error, resize func(rows, cols int)) {
	hdr := make([]byte, 3)
	for {
		if _, err := io.ReadFull(r, hdr); err != nil {
			return
		}
		payload := make([]byte, binary.BigEndian.Uint16(hdr[1:]))
		if _, err := io.ReadFull(r, payload); err != nil {
			return
		}
		switch hdr[0] {
		case FrameData:
			if err := keys(payload); err != nil {
				return
			}
		case FrameWindow:
			if len(payload) == 4 && resize != nil {
				resize(int(binary.BigEndian.Uint16(payload)), int(binary.BigEndian.Uint16(payload[2:])))
			}
		}
	}
}
