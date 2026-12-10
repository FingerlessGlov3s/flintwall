package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"flintwall.org/flintwall/internal/termsafe"
)

// Terminal is the CLI's own line editor and pager (05-cli): readline's emacs keys, history
// with reverse search, bracketed paste taken literally, Tab and ? as callbacks, Ctrl-X for
// safe mode, and notices above the prompt. There's no external editor or pager, as those have
// shell escapes.
type Terminal struct {
	in      *os.File
	out     io.Writer
	keys    chan rune
	restore func()
	serial  bool
	color   bool
	unicode bool

	mu                   sync.Mutex
	editing              bool
	prompt               string
	buf                  []rune
	cursor               int
	pasting              bool
	// A bracketed paste with line ends is held as one edit (A-4429): held is its finished lines, shown on
	// screen above the line being edited; firstPrompt is the prompt of the first. Enter moves them to queue,
	// which ReadLine hands out one at a time, as if typed.
	held        []string
	firstPrompt string
	queue       []string
	stop                chan struct{}
	width                int
	height               int
	overrideW, overrideH int

	History []string
}

// Handlers are what the CLI does for keys the editor doesn't handle itself.
type Handlers struct {
	Complete  func(line string) (string, []string)
	Help      func(line string)
	SafeMode  func() string
	Idle      time.Duration
	Heartbeat func() // on each key, for a serial console's safe-mode timer
	Prompt    func() string
}

// Errors from ReadLine.
var (
	ErrIdle      = errors.New("no input for the inactivity timeout")
	ErrInterrupt = errors.New("interrupted")
)

// OpenTerminal puts a terminal into raw mode. It fails on anything that isn't one.
func OpenTerminal(in *os.File, out io.Writer) (*Terminal, error) {
	restore, err := makeRaw(in)
	if err != nil {
		return nil, err
	}
	t := &Terminal{in: in, out: out, keys: make(chan rune, 256), restore: restore, stop: make(chan struct{}, 1)}
	t.serial = isSerial(in)
	term := os.Getenv("TERM")
	t.color = os.Getenv("NO_COLOR") == "" && term != "" && term != "dumb" && !strings.HasPrefix(term, "vt1")
	lang := os.Getenv("LC_ALL") + os.Getenv("LC_CTYPE") + os.Getenv("LANG")
	t.unicode = strings.Contains(strings.ToUpper(lang), "UTF-8") || strings.Contains(strings.ToUpper(lang), "UTF8")
	go t.read()
	fmt.Fprint(out, "\x1b[?2004h") // bracketed paste
	t.width, t.height = t.querySize()
	return t, nil
}

// Close puts the terminal back.
func (t *Terminal) Close() {
	fmt.Fprint(t.out, "\x1b[?2004l")
	if t.restore != nil {
		t.restore()
	}
}

// Restore leaves raw mode for something that needs the terminal as it was, and Raw goes back.
func (t *Terminal) Restore() {
	if t.restore != nil {
		t.restore()
	}
}

// Raw goes back into raw mode after Restore.
func (t *Terminal) Raw() {
	if r, err := makeRaw(t.in); err == nil {
		t.restore = r
	}
}

func (t *Terminal) read() {
	b := make([]byte, 1)
	var pending []byte
	for {
		n, err := t.in.Read(b)
		if err != nil || n == 0 {
			close(t.keys)
			return
		}
		pending = append(pending, b[0])
		if !utf8.FullRune(pending) {
			continue
		}
		r, _ := utf8.DecodeRune(pending)
		pending = pending[:0]
		t.keys <- r
	}
}

// Keys gives the raw key stream, for a relayed shell.
func (t *Terminal) Keys() <-chan rune { return t.keys }

// Serial reports a serial console, which can't show a dropped cable.
func (t *Terminal) Serial() bool { return t.serial }

// SetSize overrides what the terminal reports, from the user's width and height.
func (t *Terminal) SetSize(w, h int) {
	t.mu.Lock()
	t.overrideW, t.overrideH = w, h
	t.mu.Unlock()
}

// Size is the terminal's width and height: a preference, what the kernel says, or a probe
// on a serial line that reports none, then 80x24.
func (t *Terminal) Size() (int, int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	w, h := t.width, t.height
	if ws, hs := winSize(t.in); ws > 0 {
		w, h = ws, hs
	}
	if t.overrideW > 0 {
		w = t.overrideW
	}
	if t.overrideH > 0 {
		h = t.overrideH
	}
	if w <= 0 {
		w = 80
	}
	if h <= 0 {
		h = 24
	}
	return w, h
}

// querySize asks the terminal where the cursor ends up at the far corner, as a serial line has
// no window size to read.
func (t *Terminal) querySize() (int, int) {
	if w, h := winSize(t.in); w > 0 {
		return w, h
	}
	fmt.Fprint(t.out, "\x1b7\x1b[999;999H\x1b[6n\x1b8")
	var resp []rune
	deadline := time.After(500 * time.Millisecond)
	for {
		select {
		case r, ok := <-t.keys:
			if !ok {
				return 80, 24
			}
			resp = append(resp, r)
			if r == 'R' {
				var row, col int
				s := string(resp)
				if i := strings.LastIndex(s, "\x1b["); i >= 0 {
					fmt.Sscanf(s[i:], "\x1b[%d;%dR", &row, &col)
				}
				if col > 0 && row > 0 {
					return col, row
				}
				return 80, 24
			}
		case <-deadline:
			return 80, 24
		}
	}
}

// Interrupt wakes a ReadLine or a wait, as when the session has been killed.
func (t *Terminal) Interrupt() {
	select {
	case t.stop <- struct{}{}:
	default:
	}
}

// Notice prints a line above the prompt and redraws the line being typed (05-cli).
func (t *Terminal) Notice(msg string) {
	msg = safeText(msg)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.editing {
		fmt.Fprintf(t.out, "\r\x1b[K%s\r\n", msg)
		t.renderLocked()
		return
	}
	fmt.Fprintf(t.out, "%s\r\n", msg)
}

// Progress shows a line of progress in place of the last one, on the line the cursor is on. The text is made safe
// and the sequences that clear the line are the terminal's own, written around it and not through the writer that
// shows control characters.
func (t *Terminal) Progress(msg string) {
	msg = safeText(msg)
	t.mu.Lock()
	defer t.mu.Unlock()
	fmt.Fprintf(t.out, "\r\x1b[K%s", msg)
}

// ClearProgress takes a progress line off the screen.
func (t *Terminal) ClearProgress() {
	t.mu.Lock()
	defer t.mu.Unlock()
	fmt.Fprint(t.out, "\r\x1b[K")
}

// safeText is text from the box made fit for the terminal: a control character shows as a visible
// escape, not as a command to the terminal (S-7, A-796). The terminal's own sequences are written
// around it, never through it.
func safeText(s string) string {
	var b strings.Builder
	termsafe.Writer{W: &b}.Write([]byte(s))
	return b.String()
}

// WaitInterrupt waits, and reports whether Ctrl-C or q came first.
func (t *Terminal) WaitInterrupt(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			return false
		case r, ok := <-t.keys:
			if !ok || r == 3 || r == 'q' {
				return true
			}
		case <-t.stop:
			return true
		}
	}
}

// Color reports whether the terminal can show colour: not with NO_COLOR, a dumb terminal or a
// VT100.
func (t *Terminal) Color() bool { return t.color }

// visibleLen is how many columns s takes on screen: its runes, less any colour sequences.
func visibleLen(s string) int {
	n, esc := 0, false
	for _, r := range s {
		switch {
		case esc:
			if r >= 0x40 && r <= 0x7e && r != '[' {
				esc = false
			}
		case r == 0x1b:
			esc = true
		default:
			n++
		}
	}
	return n
}

func (t *Terminal) renderLocked() {
	w, _ := t.sizeLocked()
	plen := visibleLen(t.prompt)
	avail := w - plen - 1
	if avail < 10 {
		avail = 10
	}
	start := 0
	if t.cursor > avail {
		start = t.cursor - avail
	}
	end := min(len(t.buf), start+avail)
	fmt.Fprintf(t.out, "\r%s%s\x1b[K\r", t.prompt, shown(t.buf[start:end], t.unicode))
	if col := plen + t.cursor - start; col > 0 {
		fmt.Fprintf(t.out, "\x1b[%dC", col)
	}
}

// shown is text as the line editor draws it: a control character, which a paste can carry, is one visible
// stand-in cell and never reaches the terminal as a command (A-796).
func shown(rs []rune, uni bool) string {
	var b strings.Builder
	for _, r := range rs {
		switch {
		case r < 0x20 && uni:
			b.WriteRune(0x2400 + r)
		case r == 0x7f && uni:
			b.WriteRune(0x2421)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			b.WriteByte('.')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// echoLocked writes a queued line after its prompt, as if it had been typed.
func (t *Terminal) echoLocked(prompt, text string) {
	fmt.Fprintf(t.out, "\r\x1b[K%s%s\r\n", prompt, shown([]rune(text), t.unicode))
}

// holdLineLocked finishes a pasted line: it stays on screen, nothing runs.
func (t *Terminal) holdLineLocked() {
	if len(t.held) == 0 {
		t.firstPrompt = t.prompt
	}
	t.renderLocked()
	fmt.Fprint(t.out, "\r\n")
	t.held = append(t.held, string(t.buf))
	t.buf, t.cursor = nil, 0
	t.prompt = "...> "
}

// dropHeldLocked forgets a held paste, as Ctrl-C does.
func (t *Terminal) dropHeldLocked() {
	if len(t.held) > 0 {
		t.prompt = t.firstPrompt
	}
	t.held = nil
}

func (t *Terminal) sizeLocked() (int, int) {
	w, h := t.width, t.height
	if ws, hs := winSize(t.in); ws > 0 {
		w, h = ws, hs
	}
	if t.overrideW > 0 {
		w = t.overrideW
	}
	if t.overrideH > 0 {
		h = t.overrideH
	}
	if w <= 0 {
		w = 80
	}
	if h <= 0 {
		h = 24
	}
	return w, h
}

// Line is what ReadLine returns.
type Line struct {
	Text   string
	Pasted bool
}

func (t *Terminal) next(idle time.Duration) (rune, error) {
	var timeout <-chan time.Time
	if idle > 0 {
		timer := time.NewTimer(idle)
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case r, ok := <-t.keys:
		if !ok {
			return 0, io.EOF
		}
		return r, nil
	case <-timeout:
		return 0, ErrIdle
	case <-t.stop:
		return 0, ErrInterrupt
	}
}

// ReadLine reads one line with editing.
func (t *Terminal) ReadLine(prompt string, h Handlers) (Line, error) {
	t.mu.Lock()
	if len(t.queue) > 0 { // the rest of a paste that Enter released
		l := t.queue[0]
		t.queue = t.queue[1:]
		t.echoLocked(prompt, l)
		t.mu.Unlock()
		return Line{Text: l, Pasted: true}, nil
	}
	t.held = nil
	t.prompt, t.buf, t.cursor, t.editing = prompt, nil, 0, true
	t.renderLocked()
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		t.editing = false
		t.mu.Unlock()
	}()
	var kill []rune
	lastCR := false
	hist := len(t.History)
	var saved []rune
	for {
		r, err := t.next(h.Idle)
		if err != nil {
			if err == ErrIdle || err == ErrInterrupt {
				fmt.Fprint(t.out, "\r\n")
			}
			return Line{}, err
		}
		if h.Heartbeat != nil {
			h.Heartbeat()
		}
		t.mu.Lock()
		if t.pasting {
			switch r {
			case 0x1b:
				t.mu.Unlock()
				if t.escape(nil) == "paste-end" {
					t.mu.Lock()
					t.pasting = false
					t.renderLocked()
					t.mu.Unlock()
				}
				continue
			case '\r', '\n':
				// A CR LF pair is one line end. The lines are held, drawn, and not run (A-4429).
				if r == '\n' && lastCR {
					lastCR = false
				} else {
					lastCR = r == '\r'
					t.holdLineLocked()
				}
				t.mu.Unlock()
				continue
			default:
				lastCR = false
				t.insertLocked(r)
				t.mu.Unlock()
				continue
			}
		}
		switch r {
		case '\r', '\n':
			if len(t.held) > 0 {
				// Enter after a held paste: the lines run in order, each as if typed.
				lines := append(t.held, string(t.buf))
				if len(t.buf) == 0 {
					lines = lines[:len(lines)-1]
				}
				fmt.Fprintf(t.out, "\x1b[%dA\r\x1b[J", len(t.held))
				t.held, t.prompt = nil, t.firstPrompt
				t.queue = lines[1:]
				t.echoLocked(t.firstPrompt, lines[0])
				t.mu.Unlock()
				return Line{Text: lines[0], Pasted: true}, nil
			}
			line := string(t.buf)
			fmt.Fprint(t.out, "\r\n")
			t.mu.Unlock()
			return Line{Text: line}, nil
		case 1: // Ctrl-A
			t.cursor = 0
		case 5: // Ctrl-E
			t.cursor = len(t.buf)
		case 2: // Ctrl-B
			if t.cursor > 0 {
				t.cursor--
			}
		case 6: // Ctrl-F
			if t.cursor < len(t.buf) {
				t.cursor++
			}
		case 11: // Ctrl-K
			kill = append([]rune{}, t.buf[t.cursor:]...)
			t.buf = t.buf[:t.cursor]
		case 21: // Ctrl-U
			kill = append([]rune{}, t.buf[:t.cursor]...)
			t.buf = append([]rune{}, t.buf[t.cursor:]...)
			t.cursor = 0
		case 23: // Ctrl-W
			i := t.cursor
			for i > 0 && t.buf[i-1] == ' ' {
				i--
			}
			for i > 0 && t.buf[i-1] != ' ' {
				i--
			}
			kill = append([]rune{}, t.buf[i:t.cursor]...)
			t.buf = append(t.buf[:i], t.buf[t.cursor:]...)
			t.cursor = i
		case 25: // Ctrl-Y
			for _, k := range kill {
				t.insertLocked(k)
			}
		case 4: // Ctrl-D
			if len(t.buf) == 0 && len(t.held) == 0 {
				fmt.Fprint(t.out, "\r\n")
				t.mu.Unlock()
				return Line{}, io.EOF
			}
			if t.cursor < len(t.buf) {
				t.buf = append(t.buf[:t.cursor], t.buf[t.cursor+1:]...)
			}
		case 8, 127: // Backspace
			if t.cursor > 0 {
				t.buf = append(t.buf[:t.cursor-1], t.buf[t.cursor:]...)
				t.cursor--
			} else if len(t.held) > 0 && len(t.buf) == 0 {
				// Backspace at the start of the last line of a held paste takes the line before it
				// back into the edit; the lines before that stay (A-4429).
				n := len(t.held) - 1
				t.buf = []rune(t.held[n])
				t.cursor = len(t.buf)
				t.held = t.held[:n]
				if n == 0 {
					t.prompt = t.firstPrompt
				}
				fmt.Fprint(t.out, "\x1b[A\r\x1b[J")
			}
		case 12: // Ctrl-L
			if len(t.held) == 0 { // a held paste would be wiped from the screen
				fmt.Fprint(t.out, "\x1b[H\x1b[2J")
			}
		case 3: // Ctrl-C cancels the line, and with it a held paste
			fmt.Fprint(t.out, "^C\r\n")
			t.dropHeldLocked()
			t.buf, t.cursor = nil, 0
		case 16, 14: // Ctrl-P, Ctrl-N
			t.historyMoveLocked(r == 16, &hist, &saved)
		case 18: // Ctrl-R
			t.mu.Unlock()
			t.reverseSearch(h)
			t.mu.Lock()
		case 24: // Ctrl-X: safe mode, without clearing the line
			t.mu.Unlock()
			if h.SafeMode != nil {
				if msg := h.SafeMode(); msg != "" {
					t.Notice(msg)
				}
				if h.Prompt != nil {
					t.mu.Lock()
					t.prompt = h.Prompt()
					t.mu.Unlock()
				}
			}
			t.mu.Lock()
		case '\t':
			t.mu.Unlock()
			t.complete(h)
			t.mu.Lock()
		case '?':
			if inQuotes(t.buf[:t.cursor]) || h.Help == nil {
				t.insertLocked(r)
				break
			}
			line := string(t.buf)
			fmt.Fprint(t.out, "?\r\n")
			t.mu.Unlock()
			h.Help(line)
			t.mu.Lock()
		case 0x1b:
			t.mu.Unlock()
			switch t.escape(&hist) {
			case "up":
				t.mu.Lock()
				t.historyMoveLocked(true, &hist, &saved)
				t.mu.Unlock()
			case "down":
				t.mu.Lock()
				t.historyMoveLocked(false, &hist, &saved)
				t.mu.Unlock()
			case "left":
				t.mu.Lock()
				if t.cursor > 0 {
					t.cursor--
				}
				t.mu.Unlock()
			case "right":
				t.mu.Lock()
				if t.cursor < len(t.buf) {
					t.cursor++
				}
				t.mu.Unlock()
			case "home":
				t.mu.Lock()
				t.cursor = 0
				t.mu.Unlock()
			case "end":
				t.mu.Lock()
				t.cursor = len(t.buf)
				t.mu.Unlock()
			case "delete":
				t.mu.Lock()
				if t.cursor < len(t.buf) {
					t.buf = append(t.buf[:t.cursor], t.buf[t.cursor+1:]...)
				}
				t.mu.Unlock()
			case "word-left":
				t.mu.Lock()
				for t.cursor > 0 && t.buf[t.cursor-1] == ' ' {
					t.cursor--
				}
				for t.cursor > 0 && t.buf[t.cursor-1] != ' ' {
					t.cursor--
				}
				t.mu.Unlock()
			case "word-right":
				t.mu.Lock()
				for t.cursor < len(t.buf) && t.buf[t.cursor] == ' ' {
					t.cursor++
				}
				for t.cursor < len(t.buf) && t.buf[t.cursor] != ' ' {
					t.cursor++
				}
				t.mu.Unlock()
			case "paste-start":
				t.mu.Lock()
				t.pasting = true
				t.mu.Unlock()
			}
			t.mu.Lock()
		default:
			if r >= 0x20 {
				t.insertLocked(r)
			}
		}
		t.renderLocked()
		t.mu.Unlock()
	}
}

func (t *Terminal) insertLocked(r rune) {
	t.buf = append(t.buf[:t.cursor], append([]rune{r}, t.buf[t.cursor:]...)...)
	t.cursor++
}

func inQuotes(rs []rune) bool {
	n := 0
	for i, r := range rs {
		if r == '"' && (i == 0 || rs[i-1] != '\\') {
			n++
		}
	}
	return n%2 == 1
}

func (t *Terminal) historyMoveLocked(up bool, hist *int, saved *[]rune) {
	if *hist == len(t.History) {
		*saved = append([]rune{}, t.buf...)
	}
	switch {
	case up && *hist > 0:
		*hist--
	case !up && *hist < len(t.History):
		*hist++
	default:
		return
	}
	if *hist == len(t.History) {
		t.buf = append([]rune{}, *saved...)
	} else {
		t.buf = []rune(t.History[*hist])
	}
	t.cursor = len(t.buf)
}

// escape reads an escape sequence after ESC and names it.
func (t *Terminal) escape(_ *int) string {
	r, err := t.next(100 * time.Millisecond)
	if err != nil {
		return ""
	}
	switch r {
	case 'b':
		return "word-left"
	case 'f':
		return "word-right"
	case '[', 'O':
	default:
		return ""
	}
	var seq []rune
	for {
		c, err := t.next(100 * time.Millisecond)
		if err != nil {
			return ""
		}
		seq = append(seq, c)
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '~' {
			break
		}
		if len(seq) > 8 {
			return ""
		}
	}
	switch string(seq) {
	case "A":
		return "up"
	case "B":
		return "down"
	case "C":
		return "right"
	case "D":
		return "left"
	case "H", "1~", "7~":
		return "home"
	case "F", "4~", "8~":
		return "end"
	case "3~":
		return "delete"
	case "1;5D", "1;3D":
		return "word-left"
	case "1;5C", "1;3C":
		return "word-right"
	case "200~":
		return "paste-start"
	case "201~":
		return "paste-end"
	}
	return ""
}

func (t *Terminal) complete(h Handlers) {
	if h.Complete == nil {
		return
	}
	t.mu.Lock()
	line := string(t.buf[:t.cursor])
	t.mu.Unlock()
	partial, choices := h.Complete(line)
	switch len(choices) {
	case 0:
		fmt.Fprint(t.out, "\a")
		return
	case 1:
		t.mu.Lock()
		add := strings.TrimPrefix(choices[0], partial)
		for _, r := range add {
			t.insertLocked(r)
		}
		if !strings.HasSuffix(choices[0], "=") && !strings.HasSuffix(choices[0], "/") {
			t.insertLocked(' ')
		}
		t.mu.Unlock()
		return
	}
	// The longest common start, then the list.
	common := choices[0]
	for _, ch := range choices[1:] {
		for !strings.HasPrefix(ch, common) {
			common = common[:len(common)-1]
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(common) > len(partial) {
		for _, r := range strings.TrimPrefix(common, partial) {
			t.insertLocked(r)
		}
		return
	}
	w, _ := t.sizeLocked()
	colW := 0
	choices = slices.Clone(choices)
	for i := range choices {
		choices[i] = safeText(choices[i])
	}
	for _, ch := range choices {
		colW = max(colW, len(ch)+2)
	}
	per := max(1, w/colW)
	fmt.Fprint(t.out, "\r\n")
	for i, ch := range choices {
		fmt.Fprintf(t.out, "%-*s", colW, ch)
		if (i+1)%per == 0 {
			fmt.Fprint(t.out, "\r\n")
		}
	}
	if len(choices)%per != 0 {
		fmt.Fprint(t.out, "\r\n")
	}
}

func (t *Terminal) reverseSearch(h Handlers) {
	var q []rune
	idx := len(t.History)
	match := ""
	draw := func() {
		t.mu.Lock()
		fmt.Fprintf(t.out, "\r(reverse-i-search)'%s': %s\x1b[K", string(q), safeText(match))
		t.mu.Unlock()
	}
	find := func(from int) {
		for i := from - 1; i >= 0; i-- {
			if strings.Contains(t.History[i], string(q)) {
				idx, match = i, t.History[i]
				return
			}
		}
	}
	draw()
	for {
		r, err := t.next(h.Idle)
		if err != nil {
			return
		}
		switch r {
		case 18:
			find(idx)
		case 7, 3, 0x1b:
			t.mu.Lock()
			t.renderLocked()
			t.mu.Unlock()
			return
		case 8, 127:
			if len(q) > 0 {
				q = q[:len(q)-1]
				idx = len(t.History)
				match = ""
				find(idx)
			}
		case '\r', '\n', 1, 5, 2, 6:
			t.mu.Lock()
			t.buf = []rune(match)
			t.cursor = len(t.buf)
			t.mu.Unlock()
			if r == '\r' || r == '\n' {
				// Accepted onto the line, to edit or run.
			}
			return
		default:
			if r >= 0x20 {
				q = append(q, r)
				idx = len(t.History)
				find(idx)
			}
		}
		draw()
	}
}

// ReadSecret reads a line with no echo.
func (t *Terminal) ReadSecret(prompt string) (string, error) {
	fmt.Fprint(t.out, prompt)
	var buf []rune
	for {
		r, err := t.next(0)
		if err != nil {
			return "", err
		}
		switch r {
		case '\r', '\n':
			fmt.Fprint(t.out, "\r\n")
			return string(buf), nil
		case 3:
			fmt.Fprint(t.out, "^C\r\n")
			return "", ErrInterrupt
		case 8, 127:
			if len(buf) > 0 {
				buf = buf[:len(buf)-1]
			}
		case 0x1b:
			t.escape(nil)
		default:
			if r >= 0x20 {
				buf = append(buf, r)
			}
		}
	}
}

// Page shows text a screen at a time: Space for a page, Enter for a line, q to stop, / to
// search.
func (t *Terminal) Page(text string) error {
	lines := strings.Split(strings.TrimRight(safeText(text), "\n"), "\n")
	_, h := t.Size()
	if len(lines) < h {
		for _, l := range lines {
			fmt.Fprintf(t.out, "%s\r\n", l)
		}
		return nil
	}
	i := 0
	show := func(n int) {
		for ; n > 0 && i < len(lines); n-- {
			fmt.Fprintf(t.out, "%s\r\n", lines[i])
			i++
		}
	}
	show(h - 1)
	for i < len(lines) {
		fmt.Fprint(t.out, "-- more: space, enter, q, / --")
		r, err := t.next(0)
		fmt.Fprint(t.out, "\r\x1b[K")
		if err != nil {
			return nil
		}
		switch r {
		case ' ':
			show(h - 1)
		case '\r', '\n':
			show(1)
		case 'q', 3:
			return nil
		case '/':
			q, err := t.ReadSecretEcho("/")
			if err != nil {
				return nil
			}
			for j := i; j < len(lines); j++ {
				if strings.Contains(lines[j], q) {
					i = j
					break
				}
			}
			show(h - 1)
		}
	}
	return nil
}

// ReadSecretEcho reads a short line with echo, for the pager's search.
func (t *Terminal) ReadSecretEcho(prompt string) (string, error) {
	fmt.Fprint(t.out, prompt)
	var buf []rune
	for {
		r, err := t.next(0)
		if err != nil {
			return "", err
		}
		switch r {
		case '\r', '\n':
			fmt.Fprint(t.out, "\r\n")
			return string(buf), nil
		case 3:
			return "", ErrInterrupt
		case 8, 127:
			if len(buf) > 0 {
				buf = buf[:len(buf)-1]
				fmt.Fprint(t.out, "\b \b")
			}
		default:
			if r >= 0x20 {
				buf = append(buf, r)
				fmt.Fprint(t.out, string(r))
			}
		}
	}
}
