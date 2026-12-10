package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// StreamUpgrade is what the CLI asks to upgrade a streamed action to: the shell's relay, carrying
// the run's lines down and the keys up (A-520).
const StreamUpgrade = "flintwall-stream"

// interruptKey is Ctrl-C, which stops a streamed run as it would a program in a shell.
const interruptKey = 0x03

var (
	errCallerGone  = errors.New("the caller went")
	errSessionDone = errors.New("the session ended")
)

// onActionStream is POST .../action/<name>?stream=1: the action's output as it's made, one JSON
// object a line, {"text": ...} for each line a tool prints, then {"result": ...} when it ends, or
// {"error": <problem>} if it fails once output has started (A-520). A failure before any output is
// an ordinary error response. The run ends when the caller goes, or the session it belongs to ends.
//
// With Upgrade: flintwall-stream, as the CLI sends, the connection becomes the relay /system/shell
// uses: the lines come down after a 101, and the keys go up in frames, where Ctrl-C stops the run,
// which then sends what it has, as a program in a shell prints its summary on an interrupt. Without
// it, the response is application/x-ndjson, flushed line by line.
func (s *Server) onActionStream(w http.ResponseWriter, r *http.Request, a commit.Actor, o *schema.Object, selector, name string, args map[string]any) {
	ctx, cancel := context.WithCancelCause(r.Context())
	defer cancel(nil)
	// A run its caller named can be interrupted by name, as Ctrl-C over the relay does (A-4911).
	if name := r.Header.Get(HeaderRun); name != "" {
		forget, p := s.nameRun(a, name, cancel)
		if p != nil {
			writeProblem(w, http.StatusBadRequest, *p)
			return
		}
		defer forget()
	}
	var out lineSink
	if r.Header.Get("Upgrade") == StreamUpgrade {
		hj, ok := w.(http.Hijacker)
		if !ok {
			writeProblem(w, http.StatusInternalServerError, schema.Problem{Severity: schema.SevError, Code: "E-STREAM", Rule: "relay", Message: "this connection can't carry a relay"})
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		// The server's read deadlines were for the request, and a run lasts as long as it lasts.
		conn.SetDeadline(time.Time{})
		rs := &relaySink{conn: conn}
		out = rs
		go func() {
			readFrames(buf.Reader, func(keys []byte) error {
				if bytes.IndexByte(keys, interruptKey) >= 0 {
					cancel(recon.ErrStopped)
				}
				return nil
			}, nil)
			cancel(errCallerGone)
		}()
	} else {
		out = &ndjsonSink{w: w}
	}
	if a.Session != "" {
		if done := s.e.SessionDone(a.Session); done != nil {
			go func() {
				select {
				case <-done:
					cancel(errSessionDone)
				case <-ctx.Done():
				}
			}()
		}
	}
	st := &streamer{out: out}
	res, err := s.e.RunAction(recon.WithStream(ctx, st.emit), a, o.Path, selector, name, args)
	st.finish(func(started bool) {
		if err == nil {
			st.line(map[string]any{"result": res})
			return
		}
		status, ps := s.errProblems(err)
		if !started {
			out.fail(status, ps)
			return
		}
		doc, _ := problemJSON(status, ps...)
		st.raw(oneLine(append(append([]byte(`{"error":`), doc...), '}')))
	})
}

// streamer writes a run's lines, from whichever goroutine makes them, until the run's end is written.
type streamer struct {
	out     lineSink
	mu      sync.Mutex
	started bool
	ended   bool
}

func (st *streamer) emit(line map[string]any) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.ended {
		st.line(line)
	}
}

// line writes one object. The caller holds mu, or is finish.
func (st *streamer) line(v map[string]any) {
	data, err := schema.Encode(v)
	if err != nil {
		return
	}
	st.raw(oneLine(data))
}

// oneLine is a JSON document on one line, ending in a newline, as NDJSON needs.
func oneLine(data []byte) []byte {
	var b bytes.Buffer
	if json.Compact(&b, data) != nil {
		return nil
	}
	return append(b.Bytes(), '\n')
}

func (st *streamer) raw(b []byte) {
	if !st.started {
		st.started = true
		st.out.start()
	}
	st.out.write(b)
}

// finish writes the end once, with nothing after it.
func (st *streamer) finish(end func(started bool)) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ended = true
	end(st.started)
}

// lineSink is where a stream's lines go: an HTTP response, or the CLI's relay.
type lineSink interface {
	start()
	write([]byte)
	fail(status int, ps []schema.Problem)
}

type ndjsonSink struct{ w http.ResponseWriter }

func (n *ndjsonSink) start() {
	n.w.Header().Set("Content-Type", "application/x-ndjson")
	n.w.Header().Set("Cache-Control", "no-store")
	n.w.WriteHeader(http.StatusOK)
	n.flush()
}

func (n *ndjsonSink) write(b []byte) {
	n.w.Write(b)
	n.flush()
}

func (n *ndjsonSink) flush() {
	if f, ok := n.w.(http.Flusher); ok {
		f.Flush()
	}
}

func (n *ndjsonSink) fail(status int, ps []schema.Problem) { writeProblem(n.w, status, ps...) }

type relaySink struct{ conn net.Conn }

func (rs *relaySink) start() {
	io.WriteString(rs.conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: "+StreamUpgrade+"\r\nConnection: Upgrade\r\nContent-Type: application/x-ndjson\r\n\r\n")
}

func (rs *relaySink) write(b []byte) { rs.conn.Write(b) }

// fail is an ordinary error response on the taken-over connection, which then closes.
func (rs *relaySink) fail(status int, ps []schema.Problem) {
	doc, err := problemJSON(status, ps...)
	if err != nil {
		doc = []byte(`{"title":"internal error"}`)
	}
	fmt.Fprintf(rs.conn, "HTTP/1.1 %d %s\r\nContent-Type: application/problem+json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", status, http.StatusText(status), len(doc))
	rs.conn.Write(doc)
}
