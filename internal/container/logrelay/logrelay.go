// Package logrelay is the shim's side of a container's output: lines from its stdout and stderr,
// split at log-max-line, with control characters escaped, held to log-rate-limit lines a second
// with what's dropped counted and said once a minute, sent with a tag the shim sets and the container
// can't change, and kept in a ring for recent-logs. It's pure: the shim feeds it bytes and a clock,
// and gives it a sink.
package logrelay

import (
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Severities, as syslog has them.
const (
	SevErr    = 3
	SevNotice = 5
	SevInfo   = 6
)

// Line is one relayed line.
type Line struct {
	Time     time.Time `json:"time"`
	Stream   string    `json:"stream"` // stdout or stderr
	Severity int       `json:"-"`
	Text     string    `json:"text"`
}

// Sink takes each line that's sent on, with the tag and facility the shim was given.
type Sink func(l Line)

// Config is a container's log settings.
type Config struct {
	RateLimit int // lines a second, 0 is off
	MaxLine   int // bytes
	Buffer    int // lines kept
	Target    string
}

// Relay is one container's.
type Relay struct {
	mu      sync.Mutex
	c       Config
	sink    Sink
	partial map[string][]byte

	window     time.Time // the second being counted
	inWindow   int
	dropped    int64 // since the last notice
	droppedAll int64
	lastNotice time.Time
	ring       []Line // Text is the raw line: it is escaped when it is read or sent, not kept escaped
	ringNext   int
	ringFull   bool
	gen        uint64 // counts changes to the ring
}

// New makes a relay.
func New(c Config, sink Sink) *Relay {
	if c.MaxLine <= 0 {
		c.MaxLine = 8192
	}
	r := &Relay{c: c, sink: sink, partial: map[string][]byte{}}
	if c.Buffer > 0 {
		r.ring = make([]Line, c.Buffer)
	}
	return r
}

// Write takes bytes from a stream. Complete lines go out; a partial one waits for its end, or is
// sent in pieces of MaxLine.
func (r *Relay) Write(stream string, p []byte, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	buf := append(r.partial[stream], p...)
	for {
		i := indexByte(buf, '\n')
		if i < 0 {
			break
		}
		r.emit(stream, buf[:i], now)
		buf = buf[i+1:]
	}
	for len(buf) >= r.c.MaxLine {
		r.emit(stream, buf[:r.c.MaxLine], now)
		buf = buf[r.c.MaxLine:]
	}
	r.partial[stream] = append([]byte(nil), buf...)
}

// Flush sends what's left of each stream, as the container ends.
func (r *Relay) Flush(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range []string{"stdout", "stderr"} {
		if len(r.partial[s]) > 0 {
			r.emit(s, r.partial[s], now)
			r.partial[s] = nil
		}
	}
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

// emit sends one line, in pieces of at most MaxLine bytes: log-max-line holds for a complete line as
// much as for one still waiting for its end. A piece never ends inside a UTF-8 character.
func (r *Relay) emit(stream string, raw []byte, now time.Time) {
	for len(raw) > r.c.MaxLine {
		n := r.c.MaxLine
		for k := 0; k < utf8.UTFMax-1 && n > 1 && !utf8.RuneStart(raw[n]); k++ {
			n--
		}
		r.emitOne(stream, raw[:n], now)
		raw = raw[n:]
	}
	r.emitOne(stream, raw, now)
}

func (r *Relay) emitOne(stream string, raw []byte, now time.Time) {
	// The ring keeps the line as it came: a control byte escaped is four, and a line that the rate limit then
	// drops would have been escaped for nothing. Escape when it is read, or sent.
	text := strings.TrimSuffix(string(raw), "\r")
	sev := SevInfo
	if stream == "stderr" {
		sev = SevErr
	}
	l := Line{Time: now, Stream: stream, Severity: sev, Text: text}
	if r.ring != nil {
		r.gen++
		r.ring[r.ringNext] = l
		r.ringNext = (r.ringNext + 1) % len(r.ring)
		if r.ringNext == 0 {
			r.ringFull = true
		}
	}
	if r.c.Target == "none" {
		return
	}
	if r.c.RateLimit > 0 {
		sec := now.Truncate(time.Second)
		if !sec.Equal(r.window) {
			r.window, r.inWindow = sec, 0
		}
		r.inWindow++
		if r.inWindow > r.c.RateLimit {
			r.dropped++
			r.droppedAll++
			return
		}
	}
	l.Text = Escape(text)
	r.sink(l)
}

// Tick says, once a minute, how many lines were dropped since it last said.
func (r *Relay) Tick(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dropped == 0 || now.Sub(r.lastNotice) < time.Minute {
		return
	}
	r.sink(Line{Time: now, Stream: "relay", Severity: SevNotice,
		Text: fmt.Sprintf("dropped %d lines over log-rate-limit (%d a second)", r.dropped, r.c.RateLimit)})
	r.dropped, r.lastNotice = 0, now
}

// Dropped is log-dropped: every line dropped since the relay started.
func (r *Relay) Dropped() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.droppedAll
}

// Generation counts the lines put in the ring, so a caller can tell whether Recent has changed.
func (r *Relay) Generation() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.gen
}

// Recent is recent-logs, oldest first, each line escaped.
func (r *Relay) Recent() []Line {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.recent()
	for i := range out {
		out[i].Text = Escape(out[i].Text)
	}
	return out
}

// recent is Recent with r.mu held.
func (r *Relay) recent() []Line {
	if r.ring == nil {
		return nil
	}
	if !r.ringFull {
		return append([]Line(nil), r.ring[:r.ringNext]...)
	}
	return append(append([]Line(nil), r.ring[r.ringNext:]...), r.ring[:r.ringNext]...)
}

// Escape makes a line safe for a terminal and a log line: control characters and invalid UTF-8
// become \xNN, and a backslash is doubled, so the escaping can be told from the text.
func Escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		c := s[i]
		if c == '\\' {
			b.WriteString(`\\`)
			i++
			continue
		}
		if c < 0x20 && c != '\t' || c == 0x7f {
			fmt.Fprintf(&b, `\x%02x`, c)
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n == 1 {
			fmt.Fprintf(&b, `\x%02x`, c)
			i++
			continue
		}
		if r >= 0x80 && r < 0xa0 {
			fmt.Fprintf(&b, `\u%04x`, r)
			i += n
			continue
		}
		b.WriteString(s[i : i+n])
		i += n
	}
	return b.String()
}

// Reconfigure applies new log settings to a running relay (CT-LOG-LIVE-1). A smaller buffer keeps
// the newest lines, a larger one keeps all it had, and the rate window starts again so a lowered
// limit holds from the next line.
func (r *Relay) Reconfigure(c Config) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c.MaxLine <= 0 {
		c.MaxLine = 8192
	}
	old := r.recent()
	r.c = c
	r.window, r.inWindow = time.Time{}, 0
	r.ring, r.ringNext, r.ringFull = nil, 0, false
	if c.Buffer > 0 {
		r.ring = make([]Line, c.Buffer)
		if len(old) > c.Buffer {
			old = old[len(old)-c.Buffer:]
		}
		copy(r.ring, old)
		r.ringNext = len(old) % c.Buffer
		r.ringFull = len(old) == c.Buffer
	}
	r.gen++
}

// Settings are the relay's current settings.
func (r *Relay) Settings() Config {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.c
}
