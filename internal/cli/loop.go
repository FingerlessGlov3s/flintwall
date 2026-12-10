package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// Script runs lines from a file or stdin, with no terminal: no prompt, abbreviations or
// notices, stopping at the first error, whose exit code it returns (05-cli).
func (c *CLI) Script(r io.Reader) int {
	if br, ok := r.(*bufio.Reader); ok {
		c.in = br
	} else {
		c.in = bufio.NewReader(r)
	}
	for !c.quit {
		line, err := c.readContinued()
		if err == io.EOF && line == "" {
			return ExitOK
		}
		if rerr := c.Run(line); rerr != nil {
			ErrorLine(c.errw, rerr)
			return CodeOf(rerr)
		}
		if err == io.EOF {
			return ExitOK
		}
		if c.Killed() {
			return ExitError
		}
	}
	return ExitOK
}

// readContinued reads a line, joining lines that end with \.
func (c *CLI) readContinued() (string, error) {
	var parts []string
	for {
		s, err := c.in.ReadString('\n')
		s = strings.TrimRight(s, "\r\n")
		if strings.HasSuffix(s, "\\") {
			parts = append(parts, strings.TrimSuffix(s, "\\"))
			if err != nil {
				return strings.Join(parts, " "), err
			}
			continue
		}
		parts = append(parts, s)
		return strings.Join(parts, " "), err
	}
}

// Loop runs the session on a terminal until it ends, and returns the exit code.
func (c *CLI) Loop() int {
	t := c.o.Term
	t.History = c.history
	c.loginSummary()
	idle := c.idleTimeout()
	var hbMu sync.Mutex
	var lastHB time.Time
	h := Handlers{
		Complete: c.Complete,
		Help: func(line string) {
			words, _ := tokenizeLoose(line)
			if len(words) == 0 {
				c.help(c.s.Find(c.cwd), nil)
				return
			}
			n, rest, _ := c.resolve(words)
			c.help(n, rest)
		},
		SafeMode: c.ToggleSafeMode,
		Prompt:   c.Prompt,
		Idle:     idle,
		Heartbeat: func() {
			// A serial console's safe-mode timer starts again with each key (A-140), a few
			// seconds apart at most.
			hbMu.Lock()
			defer hbMu.Unlock()
			if time.Since(lastHB) < 5*time.Second {
				return
			}
			lastHB = time.Now()
			c.mu.Lock()
			mine := c.safe != nil && c.safe.Session == c.c.Session
			c.mu.Unlock()
			if mine {
				go c.c.Do(http.MethodPost, "/rest/safe-mode/heartbeat", map[string]any{}, false)
			}
		},
	}
	go c.watchNotices()
	for !c.quit {
		if c.Killed() {
			return ExitError
		}
		c.refresh()
		line, err := t.ReadLine(c.Prompt(), h)
		switch {
		case errors.Is(err, io.EOF):
			return ExitOK
		case errors.Is(err, ErrIdle):
			fmt.Fprintf(c.out, "logged out after %s with no input\n", schema.FormatDuration(idle))
			return ExitOK
		case errors.Is(err, ErrInterrupt):
			if c.Killed() {
				return ExitError
			}
			continue
		case err != nil:
			return ExitError
		}
		text := line.Text
		for strings.HasSuffix(text, "\\") {
			more, err := t.ReadLine("...> ", h)
			if err != nil {
				break
			}
			text = strings.TrimSuffix(text, "\\") + " " + more.Text
		}
		if strings.TrimSpace(text) == "" {
			continue
		}
		c.remember(text)
		t.History = c.history
		if strings.TrimSpace(text) == "/system/shell" || (strings.TrimSpace(text) == "shell" && c.cwd == "/system") {
			if err := c.Shell(); err != nil {
				fmt.Fprintln(c.errw, "error:", err)
			}
			continue
		}
		if err := c.Run(text); err != nil {
			ErrorLine(c.errw, err)
		}
	}
	return ExitOK
}

// watchNotices prints what happens while the prompt waits: another admin's commit, a confirm
// about to run out, safe mode taken over (05-cli).
func (c *CLI) watchNotices() {
	head := -1
	warned := 0
	shown := map[int]bool{}
	for !c.quit && !c.Killed() {
		time.Sleep(5 * time.Second)
		r, err := c.c.Do(http.MethodGet, "/rest/status", nil, false)
		if err == nil && r.OK() {
			var st struct {
				Running int `json:"running"`
				Head    int `json:"head"`
				Notices []struct {
					ID   int    `json:"id"`
					Text string `json:"text"`
				} `json:"notices"`
			}
			r.JSON(&st)
			// A message for every session, such as a reboot counting down, shown once as it comes.
			for _, n := range st.Notices {
				if !shown[n.ID] {
					shown[n.ID] = true
					c.notice(n.Text)
				}
			}
			if head >= 0 && st.Head > head {
				c.notice(fmt.Sprintf("commit %d was made; this session's last was before it", st.Head))
			}
			head = st.Head
		}
		before := c.safe
		c.pollGuards()
		c.mu.Lock()
		after, conf := c.safe, c.confirm
		c.mu.Unlock()
		if before != nil && before.Session == c.c.Session && (after == nil || after.Session != c.c.Session) {
			if after != nil {
				c.notice("safe mode was taken over by " + after.Owner)
			} else {
				c.notice("safe mode ended")
			}
		}
		if conf != nil && conf.User == c.user && time.Until(conf.Deadline) < time.Minute && warned != conf.Rev {
			warned = conf.Rev
			c.notice(fmt.Sprintf("commit %d reverts in under a minute unless /confirm", conf.Rev))
		}
	}
}

// idleTimeout is the shorter of the user's inactivity-timeout and the channel's own (A-137).
func (c *CLI) idleTimeout() time.Duration {
	var d time.Duration
	take := func(text string) {
		if text == "" || text == "none" {
			return
		}
		if x, err := schema.ParseDuration(text); err == nil && x > 0 && (d == 0 || x < d) {
			d = x
		}
	}
	if r, err := c.c.Do(http.MethodGet, RestPath("/system/user", c.user)+"?view=effective", nil, false); err == nil && r.OK() {
		var row effRow
		r.JSON(&row)
		if row.Fields["inactivity-policy"].Value != "none" {
			take(fmt.Sprint(row.Fields["inactivity-timeout"].Value))
		}
	}
	if c.o.Via == "console" {
		if r, err := c.c.Do(http.MethodGet, "/rest/system/console?view=effective", nil, false); err == nil && r.OK() {
			var row effRow
			r.JSON(&row)
			take(fmt.Sprint(row.Fields["idle-timeout"].Value))
		}
	}
	if c.o.Via == "ssh" {
		if r, err := c.c.Do(http.MethodGet, "/rest/system/service/ssh?view=effective", nil, false); err == nil && r.OK() {
			var row effRow
			r.JSON(&row)
			take(fmt.Sprint(row.Fields["idle-timeout"].Value))
		}
	}
	return d
}

// loginSummary is what the CLI says after login (05-cli).
func (c *CLI) loginSummary() {
	if r, err := c.c.Do(http.MethodGet, RestPath("/system/user", c.user, "status"), nil, false); err == nil && r.OK() {
		var st map[string]any
		r.JSON(&st)
		if v, _ := st["previous-login"].(string); v != "" {
			fmt.Fprintf(c.out, "Last login: %s\n", v)
		}
		if n := fmt.Sprint(st["failed-logins"]); n != "0" && n != "<nil>" {
			fmt.Fprintf(c.out, "Failed logins since: %s\n", n)
		}
		// Reverts since that login, with the commits each undid (05-cli).
		if v, _ := st["previous-login"].(string); v != "" {
			if since, err := time.Parse(time.RFC3339, strings.Fields(v)[0]); err == nil {
				for _, l := range c.revertsSince(since) {
					fmt.Fprintln(c.out, l)
				}
			}
		}
	}
	// What every session has been told and is still true, such as a reboot counting down.
	if r, err := c.c.Do(http.MethodGet, "/rest/status", nil, false); err == nil && r.OK() {
		var st struct {
			Notices []struct {
				Text string `json:"text"`
			} `json:"notices"`
		}
		r.JSON(&st)
		for _, n := range st.Notices {
			fmt.Fprintln(c.out, "NOTICE "+n.Text)
		}
	}
	if r, err := c.c.Do(http.MethodGet, "/rest/alarm", nil, false); err == nil && r.OK() {
		var doc alarmDoc
		r.JSON(&doc)
		for _, l := range alarmLines(doc) {
			fmt.Fprintln(c.out, l)
		}
	}
	if list, err := c.candidates(); err == nil {
		for _, x := range list {
			if x.Pending > 0 {
				via := x.Via
				if via == "" {
					via = "another session"
				}
				fmt.Fprintf(c.out, "You have candidate %s from %s, with %d changes: /candidate attach %s\n", x.ID, via, x.Pending, x.ID)
			}
		}
	}
	c.pollGuards()
	c.mu.Lock()
	safe, conf := c.safe, c.confirm
	c.mu.Unlock()
	if safe != nil {
		fmt.Fprintf(c.out, "Safe mode is held by %s\n", safe.Owner)
	}
	if conf != nil {
		fmt.Fprintf(c.out, "Commit %d of %s's waits for /confirm until %s\n", conf.Rev, conf.User, conf.Deadline.Local().Format("15:04:05"))
	}
	if c.o.CoreState != nil {
		if s := c.o.CoreState(); s != "" {
			fmt.Fprintln(c.out, s)
		}
	}
	// The operator's note, last, if show-at-login is on.
	if r, err := c.c.Do(http.MethodGet, "/rest/system/note", nil, false); err == nil && r.OK() {
		var note struct {
			Note string `json:"note"`
			Show *bool  `json:"show-at-login"`
		}
		r.JSON(&note)
		if note.Note != "" && (note.Show == nil || *note.Show) {
			fmt.Fprintf(c.out, "Note: %s\n", strings.TrimRight(note.Note, "\n"))
		}
	}
}

// revertsSince lists the reverts after a time, each with the commits it undid: a safe mode or
// confirm revert undid those after the revision it went back to, and a commit that reverted
// itself after a failed verify undid itself.
func (c *CLI) revertsSince(since time.Time) []string {
	r, err := c.c.Do(http.MethodGet, "/rest/history?limit=200", nil, false)
	if err != nil || !r.OK() {
		return nil
	}
	var doc struct {
		Commits []struct {
			Rev      int       `json:"rev"`
			Status   string    `json:"status"`
			Source   string    `json:"source"`
			Time     time.Time `json:"time"`
			Author   string    `json:"author"`
			RevertTo *int      `json:"revert-to"`
			Reason   string    `json:"reason"`
		} `json:"commits"`
	}
	r.JSON(&doc)
	var out []string
	for _, h := range doc.Commits {
		if !h.Time.After(since) {
			continue
		}
		switch {
		case h.RevertTo != nil && (h.Source == "safe-mode-revert" || h.Source == "confirm-revert"):
			undid := fmt.Sprintf("commit %d", h.Rev-1)
			if h.Rev-1 > *h.RevertTo+1 {
				undid = fmt.Sprintf("commits %d to %d", *h.RevertTo+1, h.Rev-1)
			}
			why := map[string]string{"safe-mode-revert": "safe mode", "confirm-revert": "no /confirm"}[h.Source]
			out = append(out, fmt.Sprintf("Reverted at %s by %s: commit %d undid %s, back to %d", h.Time.Local().Format("2006-01-02 15:04:05"), why, h.Rev, undid, *h.RevertTo))
		case h.Status == "reverted":
			out = append(out, fmt.Sprintf("Reverted at %s: commit %d of %s's undid itself: %s", h.Time.Local().Format("2006-01-02 15:04:05"), h.Rev, h.Author, h.Reason))
		}
	}
	return out
}

// remember adds a line to history with every secret's value replaced, so nothing typed into a
// password, a key or a passphrase is ever stored (05-cli).
func (c *CLI) remember(line string) {
	line = c.scrub(line)
	if n := len(c.history); n > 0 && c.history[n-1] == line {
		return
	}
	c.history = append(c.history, line)
	c.trimHistory()
}

func (c *CLI) scrub(line string) string {
	words, err := schema.Tokenize(line)
	if err != nil {
		// A line that doesn't parse might hold anything: keep only its first word.
		f := strings.Fields(line)
		if len(f) == 0 {
			return ""
		}
		return f[0] + " (unparsed)"
	}
	// After the name of an action that takes a secret as text, a word with no = may be a secret typed without
	// its name or with a space for the =; nothing says which, so every such word goes (json is a keyword).
	afterSecretAction := false
	for i, w := range words {
		name, val, ok := strings.Cut(w, "=")
		if afterSecretAction && !ok && w != "json" {
			words[i] = "(secret)"
			continue
		}
		if i > 0 && !ok && c.s != nil && c.s.secretActions[w] {
			afterSecretAction = true
		}
		if ok && val != "" && c.s != nil && c.s.LooksSecret(strings.TrimRight(name, "+-")) {
			words[i] = name + "=(secret)"
			continue
		}
		words[i] = schema.QuoteWord(w, false)
		if ok {
			words[i] = name + "=" + schema.QuoteWord(val, false)
		}
	}
	return strings.Join(words, " ")
}

func (c *CLI) loadHistory() {
	if c.o.History == "" {
		return
	}
	data, err := os.ReadFile(c.o.History)
	if err != nil {
		return
	}
	for _, l := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if l != "" {
			c.history = append(c.history, l)
		}
	}
}

func (c *CLI) saveHistory() {
	if c.o.History == "" || len(c.history) == 0 {
		return
	}
	os.MkdirAll(filepath.Dir(c.o.History), 0o700)
	tmp := c.o.History + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(c.history, "\n")+"\n"), 0o600); err == nil {
		os.Rename(tmp, c.o.History)
	}
}

// readBlock reads a multi-line value, ending with a line holding only a dot, or Ctrl-D.
func (c *CLI) readBlock(what string) (string, error) {
	var lines []string
	if c.o.Term == nil {
		for {
			s, err := c.in.ReadString('\n')
			s = strings.TrimRight(s, "\r\n")
			if s == "." || (err != nil && s == "") {
				break
			}
			lines = append(lines, s)
			if err != nil {
				break
			}
		}
		return strings.Join(lines, "\n"), nil
	}
	fmt.Fprintf(c.out, "%s: end with a line holding only a dot\n", what)
	for {
		l, err := c.o.Term.ReadLine("", Handlers{})
		if err != nil || l.Text == "." {
			break
		}
		lines = append(lines, l.Text)
	}
	return strings.Join(lines, "\n"), nil
}

// askSecret asks with no echo, twice for something new. Without a terminal it's read from
// stdin, so it never needs to be on the command line.
func (c *CLI) askSecret(name string, twice bool) (string, error) {
	if c.o.Term == nil {
		s, err := c.in.ReadString('\n')
		s = strings.TrimRight(s, "\r\n")
		if s == "" {
			return "", usageErr("%s= needs a value, which without a terminal is read from the next line of stdin", name)
		}
		return s, err
	}
	a, err := c.o.Term.ReadSecret(name + ": ")
	if err != nil {
		return "", err
	}
	if twice {
		b, err := c.o.Term.ReadSecret(name + " again: ")
		if err != nil {
			return "", err
		}
		if a != b {
			return "", usageErr("the two didn't match")
		}
	}
	if a == "" {
		return "", usageErr("%s can't be blank", name)
	}
	return a, nil
}
