package logrelay

import (
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)

type got struct{ lines []Line }

func (g *got) sink(l Line) { g.lines = append(g.lines, l) }
func (g *got) texts() string {
	var s []string
	for _, l := range g.lines {
		s = append(s, l.Text)
	}
	return strings.Join(s, "|")
}

func TestLinesAndPartials(t *testing.T) {
	g := &got{}
	r := New(Config{MaxLine: 8, Buffer: 10}, g.sink)
	r.Write("stdout", []byte("one\ntw"), t0)
	r.Write("stderr", []byte("err\n"), t0)
	r.Write("stdout", []byte("o\r\n"), t0)
	r.Write("stdout", []byte("0123456789abcdefXY"), t0)
	r.Flush(t0)
	if g.texts() != "one|err|two|01234567|89abcdef|XY" {
		t.Errorf("%s", g.texts())
	}
	if g.lines[1].Severity != SevErr || g.lines[0].Severity != SevInfo {
		t.Error("severity by stream")
	}
}

func TestEscape(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                  "plain",
		"tab\tkept":              "tab\tkept",
		"bell\x07":               `bell\x07`,
		"\x1b[31mred":            `\x1b[31mred`,
		`a\b`:                    `a\\b`,
		"bad\xffutf8":            `bad\xffutf8`,
		"c1\u0085":               `c1\u0085`,
		"unicode é ✓":            "unicode é ✓",
		"fake: \\x07 is escaped": `fake: \\x07 is escaped`,
	} {
		if got := Escape(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// A flood is held to the limit, counted, and said once a minute. Below the limit nothing drops,
// which is the control.
func TestRateLimit(t *testing.T) {
	g := &got{}
	r := New(Config{RateLimit: 100, Buffer: 5}, g.sink)
	for i := 0; i < 1000; i++ {
		r.Write("stdout", []byte("x\n"), t0.Add(time.Duration(i)*time.Millisecond/2))
	}
	if len(g.lines) != 100 || r.Dropped() != 900 {
		t.Fatalf("sent %d, dropped %d", len(g.lines), r.Dropped())
	}
	r.Tick(t0.Add(30 * time.Second))
	n := len(g.lines)
	if !strings.Contains(g.lines[n-1].Text, "dropped 900 lines") {
		t.Fatalf("no notice: %q", g.lines[n-1].Text)
	}
	r.Tick(t0.Add(40 * time.Second))
	if len(g.lines) != n {
		t.Error("a second notice with nothing new dropped")
	}
	// The next second has its own 100.
	g2 := &got{}
	r2 := New(Config{RateLimit: 100}, g2.sink)
	for s := 0; s < 3; s++ {
		for i := 0; i < 50; i++ {
			r2.Write("stdout", []byte("y\n"), t0.Add(time.Duration(s)*time.Second))
		}
	}
	if len(g2.lines) != 150 || r2.Dropped() != 0 {
		t.Errorf("under the limit: %d sent, %d dropped", len(g2.lines), r2.Dropped())
	}
	// The ring keeps what's dropped too, so recent-logs shows the flood.
	if rec := r.Recent(); len(rec) != 5 {
		t.Errorf("recent %d", len(rec))
	}
}

func TestRingOrder(t *testing.T) {
	r := New(Config{Buffer: 3}, func(Line) {})
	for _, s := range []string{"a", "b", "c", "d", "e"} {
		r.Write("stdout", []byte(s+"\n"), t0)
	}
	var s []string
	for _, l := range r.Recent() {
		s = append(s, l.Text)
	}
	if strings.Join(s, "") != "cde" {
		t.Errorf("%v", s)
	}
}

func TestTargetNone(t *testing.T) {
	g := &got{}
	r := New(Config{Target: "none", Buffer: 2}, g.sink)
	r.Write("stdout", []byte("quiet\n"), t0)
	if len(g.lines) != 0 || len(r.Recent()) != 1 {
		t.Error("log-target=none")
	}
}

// log-max-line holds for a complete line too: a 20-byte line with a limit of 8 goes out as
// 8, 8 and 4 bytes, and a multi-byte character is not cut in two. A line within the limit is the
// control and goes out whole.
func TestMaxLineSplitsCompleteLines(t *testing.T) {
	g := &got{}
	r := New(Config{MaxLine: 8, Buffer: 10}, g.sink)
	r.Write("stdout", []byte("01234567890123456789\nshort\n"), t0)
	if g.texts() != "01234567|89012345|6789|short" {
		t.Errorf("%s", g.texts())
	}
	g2 := &got{}
	r2 := New(Config{MaxLine: 8, Buffer: 10}, g2.sink)
	r2.Write("stdout", []byte("abcdefg\u00e9hij\n"), t0)
	for _, l := range g2.lines {
		if len(l.Text) > 8 || strings.Contains(l.Text, `\x`) {
			t.Errorf("piece %q is over the limit or cut inside a character", l.Text)
		}
	}
	if g2.texts() != "abcdefg|éhij" {
		t.Errorf("%s", g2.texts())
	}
	if len(r.Recent()) != 4 {
		t.Errorf("the ring holds %d lines, want 4", len(r.Recent()))
	}
}

func TestGenerationChangesWithTheRing(t *testing.T) {
	r := New(Config{Buffer: 3}, func(Line) {})
	g0 := r.Generation()
	if r.Tick(t0); r.Generation() != g0 {
		t.Error("a tick changed the ring")
	}
	r.Write("stdout", []byte("a\n"), t0)
	if r.Generation() == g0 {
		t.Error("a line did not")
	}
}

// A change of settings reaches a running relay: the rate limit, the line length, the target and the
// buffer each change what the next lines do, and the lines already kept stay (CT-LOG-LIVE-1).
func TestReconfigure(t *testing.T) {
	g := &got{}
	r := New(Config{RateLimit: 2, MaxLine: 100, Buffer: 3, Target: "system"}, g.sink)
	for _, s := range []string{"a\n", "b\n", "c\n"} {
		r.Write("stdout", []byte(s), t0)
	}
	// Control: before the change a third line in a second is dropped.
	if len(g.lines) != 2 || r.Dropped() != 1 {
		t.Fatalf("rate 2: %d sent, %d dropped", len(g.lines), r.Dropped())
	}
	r.Reconfigure(Config{RateLimit: 0, MaxLine: 4, Buffer: 2, Target: "system"})
	var kept []string
	for _, l := range r.Recent() {
		kept = append(kept, l.Text)
	}
	if strings.Join(kept, "|") != "b|c" {
		t.Errorf("a smaller buffer keeps the newest lines: %v", kept)
	}
	r.Write("stdout", []byte("0123456\nd\ne\n"), t0)
	if got := g.texts(); got != "a|b|0123|456|d|e" {
		t.Errorf("after: %s", got)
	}
	var rec []string
	for _, l := range r.Recent() {
		rec = append(rec, l.Text)
	}
	if strings.Join(rec, "|") != "d|e" {
		t.Errorf("a buffer of 2 keeps the newest: %v", rec)
	}
	// A larger buffer keeps what it had.
	r.Reconfigure(Config{MaxLine: 4, Buffer: 5, Target: "system"})
	r.Write("stdout", []byte("f\n"), t0)
	rec = nil
	for _, l := range r.Recent() {
		rec = append(rec, l.Text)
	}
	if strings.Join(rec, "|") != "d|e|f" {
		t.Errorf("a larger buffer: %v", rec)
	}
	n := len(g.lines)
	r.Reconfigure(Config{MaxLine: 4, Buffer: 5, Target: "none"})
	r.Write("stdout", []byte("g\n"), t0)
	if len(g.lines) != n || len(r.Recent()) != 4 {
		t.Errorf("target none: %d lines sent, %d kept", len(g.lines)-n, len(r.Recent()))
	}
	if r.Settings().Target != "none" {
		t.Error("settings")
	}
}

// The ring keeps a line as it came, and escapes it when it is read or sent, so a burst of control
// bytes is not held four times over, and a line the rate limit drops is never escaped for nothing. The
// controls: what is read and what is sent are escaped as before.
func TestRingKeepsRawLinesAndEscapesOnRead(t *testing.T) {
	g := &got{}
	r := New(Config{RateLimit: 1, MaxLine: 8192, Buffer: 4}, g.sink)
	line := strings.Repeat("\x01", 100)
	r.Write("stdout", []byte(line+"\n"+line+"\n"), t0)
	if len(g.lines) != 1 || g.lines[0].Text != strings.Repeat(`\x01`, 100) {
		t.Fatalf("what is sent is escaped: %q", g.texts())
	}
	if len(r.ring[0].Text) != 100 || len(r.ring[1].Text) != 100 {
		t.Errorf("the ring holds %d and %d bytes for a 100 byte line", len(r.ring[0].Text), len(r.ring[1].Text))
	}
	rec := r.Recent()
	if len(rec) != 2 || rec[0].Text != strings.Repeat(`\x01`, 100) || rec[1].Text != rec[0].Text {
		t.Errorf("recent lines are escaped: %v", rec)
	}
	if r.Dropped() != 1 {
		t.Errorf("dropped %d, want the second line", r.Dropped())
	}
}
