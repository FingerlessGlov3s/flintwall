// Package ctl speaks BIRD's control socket protocol, and parses its replies. BIRD has no JSON, so
// replies are parsed by reply code and field label. The parsers are pinned to BIRD 3.4.0: a field
// that's missing or unreadable is reported as unknown, never as 0, and the fixtures say where they
// came from (A-623).
package ctl

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// Line is one reply line: its code, and its text. A continuation line, which starts with a
// space, carries the code of the line before it.
type Line struct {
	Code int
	Text string
}

// Reply is a whole reply.
type Reply []Line

// Err is BIRD's own error: codes 8000 and up are run-time errors, 9000 and up parse errors.
type Err struct {
	Code int
	Text string
}

func (e *Err) Error() string { return fmt.Sprintf("BIRD %04d: %s", e.Code, e.Text) }

// The most a reply may hold. A reply grows with the number of protocols and sessions, but a
// BIRD that never stops sending, or sends no newline, must not grow the core without end.
const (
	maxLine  = 1 << 20
	maxReply = 16 << 20
)

// ErrTooLong is a reply with a line, or a whole, over the limits.
var ErrTooLong = errors.New("BIRD's reply is longer than the limit")

// readLine reads one line, up to maxLine bytes with its newline. At the end of the input it returns
// what is there with io.EOF.
func readLine(r *bufio.Reader) (string, error) {
	var buf []byte
	for {
		part, err := r.ReadSlice('\n')
		buf = append(buf, part...)
		if len(buf) > maxLine {
			return "", ErrTooLong
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return string(buf), err
	}
}

// Read reads one reply: lines up to and including the first whose code is followed by a space.
func Read(r *bufio.Reader) (Reply, error) {
	var out Reply
	last := 0
	total := 0
	for {
		s, err := readLine(r)
		if errors.Is(err, ErrTooLong) {
			return out, err
		}
		if total += len(s); total > maxReply {
			return out, ErrTooLong
		}
		if err != nil {
			if errors.Is(err, io.EOF) && s == "" {
				return out, io.ErrUnexpectedEOF
			}
			if !errors.Is(err, io.EOF) {
				return out, err
			}
		}
		s = strings.TrimRight(s, "\r\n")
		if strings.HasPrefix(s, " ") || strings.HasPrefix(s, "\t") || len(s) < 5 {
			out = append(out, Line{Code: last, Text: strings.TrimPrefix(s, " ")})
			continue
		}
		code, cerr := strconv.Atoi(s[:4])
		if cerr != nil {
			out = append(out, Line{Code: last, Text: s})
			continue
		}
		last = code
		out = append(out, Line{Code: code, Text: s[5:]})
		if s[4] == ' ' {
			if code >= 8000 {
				return out, &Err{Code: code, Text: s[5:]}
			}
			return out, nil
		}
	}
}

// Conn is a connection to a BIRD control socket.
type Conn interface {
	// Do sends one command and returns its reply.
	Do(ctx context.Context, cmd string) (Reply, error)
}

// Socket is BIRD's control socket at a path. Each command opens its own connection, so a slow
// reply can't hold up the next, and a BIRD restart needs no reconnect.
type Socket struct {
	Path    string
	Timeout time.Duration
}

// Do implements Conn.
func (s Socket) Do(ctx context.Context, cmd string) (Reply, error) {
	if strings.ContainsAny(cmd, "\n\r") {
		return nil, errors.New("a BIRD command is one line")
	}
	timeout := s.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "unix", s.Path)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dl := time.Now().Add(timeout)
	if t, ok := ctx.Deadline(); ok && t.Before(dl) {
		dl = t
	}
	c.SetDeadline(dl)
	r := bufio.NewReaderSize(c, 1<<16)
	// The greeting: 0001 BIRD <version> ready.
	if _, err := Read(r); err != nil {
		return nil, fmt.Errorf("BIRD's greeting: %w", err)
	}
	if _, err := io.WriteString(c, cmd+"\n"); err != nil {
		return nil, err
	}
	return Read(r)
}

// Stream sends one command and hands each reply line to fn as it arrives, with no limit on the
// reply's size: a peer's whole import table is more than Do holds. fn returning an error stops it.
// The deadline is the context's, or five minutes.
func (s Socket) Stream(ctx context.Context, cmd string, fn func(Line) error) error {
	if strings.ContainsAny(cmd, "\n\r") {
		return errors.New("a BIRD command is one line")
	}
	timeout := s.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "unix", s.Path)
	if err != nil {
		return err
	}
	defer c.Close()
	dl := time.Now().Add(5 * time.Minute)
	if t, ok := ctx.Deadline(); ok && t.Before(dl) {
		dl = t
	}
	c.SetDeadline(dl)
	r := bufio.NewReaderSize(c, 1<<16)
	if _, err := Read(r); err != nil {
		return fmt.Errorf("BIRD's greeting: %w", err)
	}
	if _, err := io.WriteString(c, cmd+"\n"); err != nil {
		return err
	}
	last := 0
	for {
		line, err := readLine(r)
		if errors.Is(err, ErrTooLong) {
			return err
		}
		if err != nil && !(errors.Is(err, io.EOF) && line != "") {
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || len(line) < 5 {
			if e := fn(Line{Code: last, Text: strings.TrimPrefix(line, " ")}); e != nil {
				return e
			}
			continue
		}
		code, cerr := strconv.Atoi(line[:4])
		if cerr != nil {
			if e := fn(Line{Code: last, Text: line}); e != nil {
				return e
			}
			continue
		}
		last = code
		if e := fn(Line{Code: code, Text: line[5:]}); e != nil {
			return e
		}
		if line[4] == ' ' {
			if code >= 8000 {
				return &Err{Code: code, Text: line[5:]}
			}
			return nil
		}
	}
}

// Streamer is a Conn that can also stream a long reply.
type Streamer interface {
	Conn
	Stream(ctx context.Context, cmd string, fn func(Line) error) error
}

// Lines is the reply's text, one string per line, continuation lines included.
func (r Reply) Lines() []string {
	out := make([]string, len(r))
	for i, l := range r {
		out[i] = l.Text
	}
	return out
}

// Code is the last line's code: what the command did.
func (r Reply) Code() int {
	if len(r) == 0 {
		return 0
	}
	return r[len(r)-1].Code
}
