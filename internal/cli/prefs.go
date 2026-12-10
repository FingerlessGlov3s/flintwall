package cli

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// prefs are the user's own /system/user/preferences that the CLI uses: they're personal, so
// they're read at start and after a set, and never staged.
type prefs struct {
	historySize   int
	width, height int // 0 is auto
	color, uni    string
	// commitMode is how an interactive session starts, staged or auto (D-05).
	commitMode string
}

const preferencesPath = "/system/user/preferences"

func (c *CLI) loadPrefs() {
	c.prefs = prefs{historySize: 1000, color: "auto", uni: "auto", commitMode: "staged"}
	r, err := c.c.Do(http.MethodGet, RestPath(preferencesPath), nil, false)
	if err != nil || !r.OK() {
		return
	}
	var row map[string]any
	r.JSON(&row)
	num := func(v any) int {
		n, _ := strconv.Atoi(strings.TrimSpace(fmt.Sprint(v)))
		return n
	}
	if v, ok := row["history-size"]; ok {
		c.prefs.historySize = num(v)
	}
	c.prefs.width, c.prefs.height = num(row["width"]), num(row["height"])
	if v, ok := row["color"].(string); ok {
		c.prefs.color = v
	}
	if v, ok := row["unicode"].(string); ok {
		c.prefs.uni = v
	}
	if v, ok := row["commit-mode"].(string); ok {
		c.prefs.commitMode = v
	}
	if c.o.Term != nil {
		c.o.Term.SetSize(c.prefs.width, c.prefs.height)
	}
	c.trimHistory()
}

func (c *CLI) trimHistory() {
	if n := c.prefs.historySize; len(c.history) > n {
		c.history = c.history[len(c.history)-n:]
	}
}

// personal writes the user's own row at once, with no candidate, and says so.
func (c *CLI) personal(o *Object, cmd string, args []string) error {
	fields := map[string]any{}
	if cmd == "unset" {
		for _, w := range args {
			name, err := c.checkField(o, w)
			if err != nil {
				return err
			}
			fields[name] = nil
		}
	} else {
		var err error
		if fields, _, err = c.assignments(o, args, func(string) any { return nil }); err != nil {
			return err
		}
	}
	if len(fields) == 0 {
		return usageErr("%s %s: what to change is missing", o.Path, cmd)
	}
	r, err := c.c.Do(http.MethodPatch, RestPath(o.Path), fields, false)
	if err != nil {
		return err
	}
	if err := fromResponse(r); err != nil {
		return err
	}
	if o.Path == preferencesPath {
		c.loadPrefs()
	}
	c.say("saved: your own, so it's in effect now, with nothing to commit")
	if _, ok := fields["commit-mode"]; ok && o.Path == preferencesPath {
		// It's how a session starts: this one keeps its own mode (A-370).
		c.say("commit-mode decides how your next interactive sessions start: /commit auto=on or auto=off changes this one")
	}
	return nil
}

// clearHistory empties this user's history, in memory and on disk.
func (c *CLI) clearHistory() {
	c.history = nil
	if c.o.Term != nil {
		c.o.Term.History = nil
	}
	if c.o.History != "" {
		os.Remove(c.o.History)
	}
}
