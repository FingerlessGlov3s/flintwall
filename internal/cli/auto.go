package cli

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// Auto-commit (D-05): a session that turns it on commits after each command that changes
// its candidate, if the candidate validates, through the same pipeline as /commit, with the
// command as the message. A candidate that doesn't validate yet stays staged, with a line
// saying why, and the next command that makes it valid commits everything staged since.
// What a /commit would ask, a confirm or an acknowledge, it still asks.

// setAuto turns this session's auto-commit on or off. The core holds the mode on the
// session, so it marks the session's commits, and /system/user/session shows it.
func (c *CLI) setAuto(on bool) error {
	mode := "staged"
	if on {
		mode = "auto"
	}
	r, err := c.c.Do(http.MethodPatch, "/rest/session", map[string]any{"commit-mode": mode}, false)
	if err != nil {
		return err
	}
	if err := fromResponse(r); err != nil {
		return err
	}
	c.mu.Lock()
	c.auto = on
	pending := c.pending
	c.mu.Unlock()
	if c.c.Candidate != "" {
		if info, err := c.candidateInfo(); err == nil {
			pending = info.Pending
		}
	}
	if on {
		c.say("auto-commit on for this session: each change that validates is committed at once, with the command as its message. /rollback session=%s undoes this session's commits", c.c.Session)
		if pending > 0 {
			// Turning it on changes nothing staged, so it commits nothing by itself (A-374).
			c.say("%d changes already staged go with the next change that validates, or with /commit", pending)
		}
		return nil
	}
	c.autoPending = nil
	c.say("auto-commit off: changes are staged until /commit")
	if pending > 0 {
		c.say("%d changes stay staged", pending)
	}
	return nil
}

// candidateDigest says what's staged, so a command that changed it can be told from one
// that didn't. Nothing staged is empty.
func (c *CLI) candidateDigest() string {
	if c.c.Candidate == "" {
		return ""
	}
	info, err := c.candidateInfo()
	if err != nil || info.Pending == 0 {
		return ""
	}
	return info.ID + ":" + info.Digest
}

// note is a line for a person about what just happened: on the terminal, or on stderr in a
// script, so stdout stays only what was asked for.
func (c *CLI) note(format string, a ...any) {
	if c.o.Term != nil {
		fmt.Fprintf(c.out, format+"\n", a...)
		return
	}
	fmt.Fprintf(c.errw, "notice: "+format+"\n", a...)
}

// autoCommit commits the candidate after a command changed it.
func (c *CLI) autoCommit(line string) error {
	pending := append(append([]string{}, c.autoPending...), c.scrub(line))
	body := map[string]any{"message": strings.Join(pending, "; ")}
	r, err := c.c.Do(http.MethodPost, "/rest/commit", body, true)
	if err != nil {
		c.autoPending = pending
		return err
	}
	var rep report
	if r.JSON(&rep) != nil {
		c.autoPending = pending
		return fromResponse(r)
	}
	if c.o.JSON {
		c.out.Write(r.Body)
	}
	switch rep.Status {
	case "applied":
		c.c.Candidate = ""
		c.autoPending = nil
		if !c.o.JSON {
			c.say("auto: commit %d applied and verified", rep.Rev)
			if c.o.Term == nil {
				fmt.Fprintf(c.out, "applied %d\n", rep.Rev)
			}
			c.printNotices(rep, false)
		}
		return nil
	case "no-change":
		c.autoPending = nil
		return nil
	case "rejected":
		// Not valid yet: staged, with one line saying why. Not an error, as building up to
		// something valid is what staging is for.
		c.autoPending = pending
		lines := strings.Split(ProblemText(r.Body), "\n")
		why := lines[0]
		if len(lines) > 1 {
			why += fmt.Sprintf(" (and %d more)", len(lines)-1)
		}
		c.note("staged, not committed yet: %s", why)
		return nil
	case "needs-ack":
		c.autoPending = pending
		var codes []string
		for _, p := range rep.Problems {
			if p.Severity == "warning" && !p.Standing {
				codes = append(codes, p.Code)
				fmt.Fprintf(c.errw, "warning[%s]: %s %s\n", p.Code, strings.TrimSpace(p.Path+" "+p.Field), p.Message)
			}
		}
		c.printStanding(rep)
		sort.Strings(codes)
		return refusedErr("staged, not committed: these warnings need acknowledging, with /commit acknowledge=" + strings.Join(uniq(codes), ","))
	case "refused":
		// A confirm required, a guard held: asked exactly as /commit would.
		c.autoPending = pending
		return refusedErr("staged, not committed: " + ProblemText(r.Body))
	case "reverted":
		c.c.Candidate = ""
		c.autoPending = nil
		return &exitError{code: ExitReverted, msg: "auto: commit " + strconv.Itoa(rep.Rev) + " reverted: " + ProblemText(r.Body)}
	}
	c.autoPending = pending
	return fromResponse(Response{Status: max(r.Status, 400), Body: r.Body})
}
