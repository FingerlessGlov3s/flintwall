package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

func (c *CLI) root(cmd string, args []string, n *Node) error {
	c.lastCmd = cmd
	switch cmd {
	case "quit", "exit":
		c.quit = true
		return nil
	case "help":
		c.help(n, args)
		return nil
	case "diff":
		return c.diff(args)
	case "commit":
		return c.commit(args)
	case "confirm":
		if len(args) > 0 {
			return usageErr("/confirm takes nothing")
		}
		r, err := c.c.Do(http.MethodPost, "/rest/commit/confirm", map[string]any{}, false)
		if err != nil {
			return err
		}
		if err := fromResponse(r); err != nil {
			return err
		}
		// Said to a script too: it is the only word that the commit took (N7).
		fmt.Fprintln(c.out, "confirmed: the commit stays")
		return nil
	case "discard":
		return c.discard(args)
	case "rebase":
		body := map[string]any{}
		if len(args) == 1 {
			body["resolve"] = args[0]
		}
		cand, err := c.c.EnsureCandidate()
		if err != nil {
			return err
		}
		return c.send(http.MethodPost, "/rest/candidate/"+cand+"/rebase", body)
	case "history":
		return c.historyCmd(args)
	case "job":
		return c.jobCmd(args)
	case "rollback":
		return c.rollback(args)
	case "safe-mode":
		return c.safeMode(args)
	case "candidate":
		return c.candidate(args)
	case "undo", "redo":
		if c.c.Candidate == "" {
			return refusedErr("there's nothing staged to " + cmd)
		}
		return c.send(http.MethodPost, "/rest/candidate/"+c.c.Candidate+"/"+cmd, map[string]any{})
	case "export":
		path := ""
		if n != nil && n != c.s.Root {
			path = n.Path
		}
		return c.export(path, args)
	case "import":
		return c.importText(args)
	case "ping", "traceroute", "dns-lookup", "wol":
		// The tool's own path, words and all: /ping 192.0.2.1 is /tool/ping 192.0.2.1, and /ping alone its usage (A-5500).
		if c.s.Objects["/tool/"+cmd] == nil {
			return refusedErr("/" + cmd + " is /tool/" + cmd + ", which this box does not have")
		}
		return c.Run(strings.TrimSpace("/tool/" + cmd + " " + quoteArgs(args)))
	}
	return usageErr("no command %s", cmd)
}

// say prints a line for a person: interactively only, so a script's stdout is only what it
// asked for.
func (c *CLI) say(format string, a ...any) {
	if c.o.Term != nil {
		fmt.Fprintf(c.out, format+"\n", a...)
	}
}

type report struct {
	Status   string `json:"status"`
	Rev      int    `json:"rev"`
	DryRun   bool   `json:"dry-run"`
	Problems []struct {
		Severity string `json:"severity"`
		Code     string `json:"code"`
		Path     string `json:"path"`
		Field    string `json:"field"`
		Message  string `json:"message"`
		Standing bool   `json:"standing"`
	} `json:"problems"`
	Rows []rowDiff `json:"rows"`
	Plan []struct {
		Subsystem, Kind, Object, Detail string
		Impact                          string `json:"impact"`
		Because                         string `json:"because"`
	} `json:"plan"`
	Impact struct {
		Largest string `json:"largest"`
	} `json:"impact"`
	Failed *struct {
		Step, Subsystem, Error string
	} `json:"failed"`
	Drift []struct {
		Subsystem, Object, Field, Want, Got string
	} `json:"drift"`
	RolledBack []int `json:"rolled-back"`
	Auto       bool  `json:"auto"`
}

type rowDiff struct {
	Path   string `json:"path"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	Op     string `json:"op"`
	Moved  bool   `json:"moved"`
	Impact string `json:"impact"`
	Fields []struct {
		Name string          `json:"name"`
		Old  json.RawMessage `json:"old"`
		New  json.RawMessage `json:"new"`
	} `json:"fields"`
}

func (c *CLI) commit(args []string) error {
	body := map[string]any{}
	preview := false
	for _, w := range args {
		name, val, hasValue := strings.Cut(w, "=")
		switch {
		case name == "auto":
			// The session's own mode (D-05). It goes alone, as it commits nothing itself.
			if len(args) != 1 {
				return usageErr("/commit auto= goes on its own: /commit auto=on or /commit auto=off")
			}
			switch val {
			case "on":
				return c.setAuto(true)
			case "off":
				return c.setAuto(false)
			}
			return usageErr("/commit auto= is on or off")
		case name == "check" || name == "preview":
			body["dry-run"] = true
			preview = name == "preview"
		case name == "message" && hasValue:
			body["message"] = val
		case name == "confirm" && hasValue:
			body["confirm"] = val
		case name == "confirm":
			// One word, one meaning (A-136).
			return usageErr("/commit confirm needs a time, such as confirm=5m. To accept a commit made with one, it's /confirm")
		case name == "acknowledge" && hasValue:
			body["acknowledge"] = strings.Split(val, ",")
		case name == "max-impact" && hasValue:
			// Held in the core, where the plan is made (A-4420).
			if !slices.Contains([]string{"live", "peer", "flap", "restart", "recreate"}, val) {
				return usageErr("/commit max-impact= is live, peer, flap, restart or recreate")
			}
			body["max-impact"] = val
		default:
			return usageErr("/commit doesn't take %q: message=, check, preview, confirm=, acknowledge=, max-impact=, auto=", w)
		}
	}
	if c.auto && body["message"] == nil && body["dry-run"] == nil && len(c.autoPending) > 0 {
		// In auto mode, a /commit typed to give a confirm or an acknowledge carries the
		// commands it commits, as an auto commit would.
		body["message"] = strings.Join(c.autoPending, "; ")
	}
	if c.c.Candidate == "" {
		if body["dry-run"] == nil {
			return refusedErr("there's nothing staged to commit")
		}
	}
	if body["confirm"] != nil && body["dry-run"] == nil && c.o.Term != nil {
		// The session may be about to drop: say what's coming before it does.
		d, _ := schema.ParseDuration(body["confirm"].(string))
		c.say("applying with a confirm: unless /confirm comes from a session of yours by %s, it reverts by itself",
			time.Now().Add(time.Duration(d)).Format("15:04:05"))
	}
	start := time.Now()
	r, err := c.c.Do(http.MethodPost, "/rest/commit", body, true)
	if err != nil {
		return err
	}
	var rep report
	if r.JSON(&rep) != nil {
		return fromResponse(r)
	}
	if c.o.JSON {
		c.out.Write(r.Body)
	}
	took := time.Since(start).Round(time.Millisecond)
	if body["dry-run"] == nil && (rep.Status == "applied" || rep.Status == "reverted") {
		c.c.Candidate = "" // used up
	}
	notices := func() { c.printNotices(rep, rep.Status == "ok") }
	switch rep.Status {
	case "applied":
		if !c.o.JSON {
			disturbed := 0
			for _, op := range rep.Plan {
				if op.Impact != "live" {
					disturbed++
				}
			}
			c.say("ok: commit %d applied and verified in %s, %d objects disturbed", rep.Rev, took, disturbed)
			if c.o.Term == nil {
				fmt.Fprintf(c.out, "applied %d\n", rep.Rev)
			}
			notices()
		}
		if body["confirm"] != nil {
			c.say("waiting for /confirm")
		}
		return nil
	case "ok":
		if !c.o.JSON {
			c.say("check passed: nothing applied")
			if preview || c.o.Term != nil {
				c.printPlan(rep)
			}
			notices()
		}
		return nil
	case "no-change":
		c.say("nothing to commit: the candidate is what's running")
		return nil
	case "needs-ack":
		var codes []string
		for _, p := range rep.Problems {
			if p.Severity == "warning" && !p.Standing {
				// A confirm is what the lockout warning asks for, so with one it's not to
				// acknowledge as well (A-180).
				if p.Code != "W-FW-38" || body["confirm"] == nil {
					codes = append(codes, p.Code)
				}
				fmt.Fprintf(c.errw, "warning[%s]: %s %s\n", p.Code, strings.TrimSpace(p.Path+" "+p.Field), p.Message)
			}
		}
		c.printStanding(rep)
		sort.Strings(codes)
		return refusedErr("not committed: these warnings need acknowledging, with /commit acknowledge=" + strings.Join(uniq(codes), ","))
	case "reverted":
		return &exitError{code: ExitReverted, msg: "commit " + strconv.Itoa(rep.Rev) + " reverted: " + ProblemText(r.Body)}
	}
	return fromResponse(Response{Status: max(r.Status, 400), Body: r.Body})
}

// printNotices writes a report's notices and warnings, as a commit and a rollback both show them. A
// standing warning, one the running revision already has and an earlier commit acknowledged, is not
// news: a commit counts them in one line, and a check, which is where to read them, lists them as well
// (A-5439).
func (c *CLI) printNotices(rep report, listStanding bool) {
	for _, p := range rep.Problems {
		if p.Severity == "notice" || p.Severity == "warning" {
			if p.Standing && !listStanding {
				continue
			}
			sev := p.Severity
			if p.Standing {
				sev += " (acknowledged earlier)"
			}
			fmt.Fprintf(c.errw, "%s %s: %s %s\n", sev, p.Code, strings.TrimSpace(p.Path+" "+p.Field), p.Message)
		}
	}
	if !listStanding {
		c.printStanding(rep)
	}
}

// printStanding counts the standing warnings in one line, so they are not silent and not repeated.
func (c *CLI) printStanding(rep report) {
	n := 0
	for _, p := range rep.Problems {
		if p.Severity == "warning" && p.Standing {
			n++
		}
	}
	switch n {
	case 0:
	case 1:
		fmt.Fprintln(c.errw, "1 warning acknowledged earlier still stands, not repeated: /commit check lists it")
	default:
		fmt.Fprintf(c.errw, "%d warnings acknowledged earlier still stand, not repeated: /commit check lists them\n", n)
	}
}

func uniq(s []string) []string {
	var out []string
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}

func (c *CLI) printPlan(rep report) {
	for _, op := range rep.Plan {
		line := fmt.Sprintf("  %s: %s %s", op.Subsystem, op.Kind, op.Object)
		if op.Detail != "" {
			line += " (" + op.Detail + ")"
		}
		line += " [" + op.Impact + "]"
		if op.Because != "" {
			line += ", because " + op.Because
		}
		fmt.Fprintln(c.out, line)
	}
}

// diff shows the candidate's changes, with their impact; detail adds old and new values.
func (c *CLI) diff(args []string) error {
	detail, under, from := false, "", ""
	for _, a := range args {
		switch {
		case a == "detail":
			detail = true
		case strings.HasPrefix(a, "/"):
			under = strings.TrimSuffix(a, "/")
		case strings.HasPrefix(a, "from="):
			from = strings.TrimPrefix(a, "from=")
			if _, err := strconv.Atoi(from); err != nil {
				return usageErr("/diff from= takes a revision number")
			}
		default:
			return usageErr("/diff takes detail, a path and from=")
		}
	}
	target := "/rest/diff"
	if from != "" {
		// The candidate, or running with none, against that revision.
		target += "?from=" + from
	} else if c.c.Candidate == "" {
		c.say("nothing staged")
		return nil
	}
	r, err := c.c.Do(http.MethodGet, target, nil, c.c.Candidate != "")
	if err != nil {
		return err
	}
	if err := fromResponse(r); err != nil {
		return err
	}
	if c.o.JSON {
		c.out.Write(r.Body)
		return nil
	}
	var d struct {
		Rows []rowDiff `json:"rows"`
	}
	r.JSON(&d)
	others := c.otherCandidates()
	for _, row := range d.Rows {
		if under != "" && row.Path != under && !strings.HasPrefix(row.Path, under+"/") {
			continue
		}
		sym := map[string]string{"add": "+", "update": "~", "remove": "-"}[row.Op]
		name := row.Name
		if name == "" {
			name = row.ID
		}
		var parts []string
		for _, f := range row.Fields {
			if detail {
				parts = append(parts, fmt.Sprintf("%s: %s -> %s", f.Name, rawText(f.Old), rawText(f.New)))
			} else if row.Op == "update" {
				parts = append(parts, f.Name)
			}
		}
		if row.Moved {
			parts = append(parts, "moved")
		}
		line := fmt.Sprintf("%s %s %s", sym, row.Path, name)
		if len(parts) > 0 && !detail {
			line += " " + strings.Join(parts, ",")
		}
		fmt.Fprintf(c.out, "%-60s %s\n", line, row.Impact)
		if detail {
			for _, p := range parts {
				fmt.Fprintln(c.out, "    "+p)
			}
		}
	}
	if others > 0 {
		c.say("you have %d other open candidates: /candidate print", others)
	}
	return nil
}

func rawText(r json.RawMessage) string {
	if len(r) == 0 || string(r) == "null" {
		return "(unset)"
	}
	return valueText(TypeMeta{}, rawValue(r))
}

func (c *CLI) otherCandidates() int {
	list, err := c.candidates()
	if err != nil {
		return 0
	}
	n := 0
	for _, x := range list {
		if x.ID != c.c.Candidate && x.Pending > 0 {
			n++
		}
	}
	return n
}

func (c *CLI) candidates() ([]candInfo, error) {
	r, err := c.c.Do(http.MethodGet, "/rest/candidate", nil, false)
	if err != nil {
		return nil, err
	}
	if !r.OK() {
		return nil, fromResponse(r)
	}
	var doc struct {
		Candidates []candInfo `json:"candidates"`
	}
	err = r.JSON(&doc)
	return doc.Candidates, err
}

func (c *CLI) discard(args []string) error {
	if c.c.Candidate == "" {
		return nil
	}
	if len(args) == 0 {
		r, err := c.c.Do(http.MethodPost, "/rest/discard", map[string]any{}, true)
		if err != nil {
			return err
		}
		if err := fromResponse(r); err != nil {
			return err
		}
		c.c.Candidate = ""
		return nil
	}
	body := map[string]any{"path": args[0]}
	if len(args) > 1 {
		o := c.s.Objects[args[0]]
		if o == nil {
			return usageErr("%s: a row can only be named on an object's path", args[0])
		}
		ids, _, err := c.pick(o, args[1:])
		if err != nil {
			return err
		}
		body["selector"] = ids[0]
	}
	return c.send(http.MethodPost, "/rest/discard", body)
}

func (c *CLI) historyCmd(args []string) error {
	if len(args) > 0 && args[0] == "diff" {
		q := url.Values{}
		for _, a := range args[1:] {
			k, v, _ := strings.Cut(a, "=")
			if k != "from" && k != "to" {
				return usageErr("/history diff from=N to=M")
			}
			q.Set(k, v)
		}
		r, err := c.c.Do(http.MethodGet, "/rest/history/diff?"+q.Encode(), nil, false)
		if err != nil {
			return err
		}
		if err := fromResponse(r); err != nil {
			return err
		}
		c.out.Write(r.Body)
		return nil
	}
	target := "/rest/history"
	q := url.Values{}
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "session="); ok && v != "" {
			q.Set("session", v)
			continue
		}
		if _, err := strconv.Atoi(a); err != nil || q.Has("limit") {
			return usageErr("/history [N] [session=<id>], or /history diff from=N to=M")
		}
		q.Set("limit", a)
	}
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	r, err := c.c.Do(http.MethodGet, target, nil, false)
	if err != nil {
		return err
	}
	if err := fromResponse(r); err != nil {
		return err
	}
	if c.o.JSON {
		c.out.Write(r.Body)
		return nil
	}
	var doc struct {
		Commits []historyRow `json:"commits"`
	}
	r.JSON(&doc)
	c.printHistory(doc.Commits)
	return nil
}

type historyRow struct {
	Rev     int       `json:"rev"`
	Status  string    `json:"status"`
	Author  string    `json:"author"`
	Session string    `json:"session"`
	Auto    bool      `json:"auto"`
	Source  string    `json:"source"`
	Time    time.Time `json:"time"`
	Message string    `json:"message"`
}

// printHistory lists commits, newest first. Consecutive auto commits of one session are
// grouped under a line naming the session and how to undo it (D-05).
func (c *CLI) printHistory(rows []historyRow) {
	line := func(indent string, h historyRow) {
		fmt.Fprintf(c.out, "%s%5d  %-9s %-20s %-10s %-8s %s\n", indent, h.Rev, h.Status, h.Time.Local().Format("2006-01-02 15:04:05"), h.Author, h.Source, h.Message)
	}
	for i := 0; i < len(rows); {
		h := rows[i]
		if !h.Auto || h.Session == "" {
			line("", h)
			i++
			continue
		}
		j := i
		for j < len(rows) && rows[j].Auto && rows[j].Session == h.Session {
			j++
		}
		n := "1 commit"
		if j-i > 1 {
			n = fmt.Sprintf("%d commits, %d to %d", j-i, rows[j-1].Rev, h.Rev)
		}
		fmt.Fprintf(c.out, "auto-commit session %s of %s's, %s: /rollback session=%s undoes the session\n", h.Session, h.Author, n, h.Session)
		for k := i; k < j; k++ {
			line("  ", rows[k])
		}
		i = j
	}
}

func (c *CLI) rollback(args []string) error {
	body := map[string]any{}
	for _, a := range args {
		k, v, _ := strings.Cut(a, "=")
		switch k {
		case "to":
			n, err := strconv.Atoi(v)
			if err != nil {
				return usageErr("to= must be a revision number")
			}
			body["to"] = n
		case "session":
			// Every commit that session made, in one rollback (D-05).
			if v == "" {
				return usageErr("session= takes a session's id, as /history shows it")
			}
			body["session"] = v
		case "check":
			body["dry-run"] = true
		case "message":
			body["message"] = v
		case "acknowledge":
			body["acknowledge"] = strings.Split(v, ",")
		default:
			return usageErr("/rollback to=N or session=<id> [check] [message=] [acknowledge=]")
		}
	}
	if (body["to"] == nil) == (body["session"] == nil) {
		return usageErr("/rollback takes one of to=N or session=<id>")
	}
	r, err := c.c.Do(http.MethodPost, "/rest/rollback", body, false)
	if err != nil {
		return err
	}
	var rep report
	r.JSON(&rep)
	undid := ""
	if len(rep.RolledBack) > 0 {
		parts := make([]string, len(rep.RolledBack))
		for i, n := range rep.RolledBack {
			parts[i] = strconv.Itoa(n)
		}
		undid = "commits " + strings.Join(parts, ", ")
	}
	// What the rollback left as it was (N-USER-1) and what it warns of are as much its answer as the
	// revision it made, so they are shown, and with --json the whole report is.
	switch rep.Status {
	case "applied", "ok", "no-change":
		if c.o.JSON {
			c.out.Write(r.Body)
			return nil
		}
	}
	switch rep.Status {
	case "applied":
		if undid != "" {
			c.say("ok: rollback applied as commit %d, undoing %s", rep.Rev, undid)
		} else {
			c.say("ok: rollback applied as commit %d", rep.Rev)
		}
		c.printNotices(rep, false)
		return nil
	case "ok":
		if undid != "" {
			c.say("check passed: nothing applied. It would undo %s", undid)
		} else {
			c.say("check passed: nothing applied")
		}
		c.printNotices(rep, true)
		return nil
	case "no-change":
		c.say("nothing to roll back: running already has that content")
		return nil
	}
	return fromResponse(Response{Status: max(r.Status, 300), Body: r.Body})
}

// safeMode turns safe mode on or off. On, this session holds a connection open that keeps
// the guard alive: when the path dies, so does the connection, and the grace period starts.
func (c *CLI) safeMode(args []string) error {
	if len(args) == 0 {
		return usageErr("/safe-mode on, off, discard, status or takeover")
	}
	action := args[0]
	if action == "status" {
		r, err := c.c.Do(http.MethodGet, "/rest/safe-mode", nil, false)
		if err != nil {
			return err
		}
		if err := fromResponse(r); err != nil {
			return err
		}
		var st map[string]any
		r.JSON(&st)
		c.printMap(st, "")
		return nil
	}
	body := map[string]any{"action": action}
	for _, w := range args[1:] {
		if v, ok := strings.CutPrefix(w, "timeout="); ok {
			body["timeout"] = v
		} else {
			return usageErr("/safe-mode doesn't take %q", w)
		}
	}
	if action == "on" && c.o.Term != nil && c.o.Term.Serial() && body["timeout"] == nil {
		// A serial line can't show a dropped cable, so it has a timer (A-140).
		body["timeout"] = "5m"
	}
	r, err := c.c.Do(http.MethodPost, "/rest/safe-mode", body, false)
	if err != nil {
		return err
	}
	if err := fromResponse(r); err != nil {
		return err
	}
	switch action {
	case "on", "takeover":
		if c.guardStop != nil {
			c.guardStop()
		}
		_, stop, err := c.c.Hold("/rest/session/attach")
		if err != nil {
			fmt.Fprintln(c.errw, "warning: can't hold safe mode's guard:", err)
		}
		c.guardStop = stop
		c.say("safe mode on: if this session is lost, every commit since now is undone")
	default:
		if c.guardStop != nil {
			c.guardStop()
			c.guardStop = nil
		}
		if action == "off" {
			c.say("safe mode off: everything stays")
		}
	}
	return nil
}

// ToggleSafeMode is Ctrl-X.
func (c *CLI) ToggleSafeMode() string {
	c.pollGuards()
	c.mu.Lock()
	on := c.safe != nil && c.safe.Session == c.c.Session
	c.mu.Unlock()
	var err error
	if on {
		err = c.safeMode([]string{"off"})
	} else {
		err = c.safeMode([]string{"on"})
	}
	c.refresh()
	if err != nil {
		return err.Error()
	}
	return ""
}

func (c *CLI) candidate(args []string) error {
	if len(args) == 0 {
		return usageErr("/candidate print, attach <id>, discard <id> or keep")
	}
	switch args[0] {
	case "print":
		list, err := c.candidates()
		if err != nil {
			return err
		}
		for _, x := range list {
			mark := " "
			if x.ID == c.c.Candidate {
				mark = "*"
			}
			via := x.Via
			if via == "" {
				via = "-"
			}
			fmt.Fprintf(c.out, "%s %s  via %-7s base %-5d %d changes, last edit %s\n", mark, x.ID, via, x.Base, x.Pending, x.Touched.Local().Format("2006-01-02 15:04"))
		}
		return nil
	case "attach":
		if len(args) != 2 {
			return usageErr("/candidate attach <id>")
		}
		r, err := c.c.Do(http.MethodGet, "/rest/candidate/"+url.PathEscape(args[1]), nil, false)
		if err != nil {
			return err
		}
		if err := fromResponse(r); err != nil {
			return err
		}
		c.c.Candidate = args[1]
		c.attached = true // found, not made here: a script that ends leaves it as it was
		return nil
	case "discard":
		if len(args) != 2 {
			return usageErr("/candidate discard <id>")
		}
		r, err := c.c.Do(http.MethodDelete, "/rest/candidate/"+url.PathEscape(args[1]), nil, false)
		if err != nil {
			return err
		}
		if err := fromResponse(r); err != nil {
			return err
		}
		if c.c.Candidate == args[1] {
			c.c.Candidate = ""
		}
		return nil
	case "keep":
		c.keep = true
		return nil
	}
	return usageErr("/candidate print, attach <id>, discard <id> or keep")
}

// importText reads an export from what follows the command, up to a line holding only a dot,
// or the end: pasted interactively, or the rest of a script, so a script can go on after it
// with /diff or /commit. It's declarative (A-127).
func (c *CLI) importText(args []string) error {
	mode := ""
	passphrase, sealed := "", false
	for _, a := range args {
		if name, val, _ := strings.Cut(a, "="); name == "passphrase" {
			passphrase, sealed = val, true
			continue
		}
		switch a {
		case "mode=merge":
			mode = "merge"
		case "mode=replace":
			mode = "replace"
		default:
			return usageErr("/import takes mode=merge or mode=replace, or passphrase= for a JSON export's secrets, and reads the export from what follows")
		}
	}
	text, err := c.readBlock("import")
	if err != nil {
		return err
	}
	body := map[string]any{"text": text}
	if mode != "" {
		body["mode"] = mode
	}
	if doc := strings.TrimSpace(text); strings.HasPrefix(doc, "{") {
		// The JSON form, as /export json writes it, with its secrets sealed under a passphrase if it has a
		// secrets block (A-5733). It is a whole configuration, so it takes no mode. The passphrase is asked
		// for once with no echo, or read from the next line of stdin, when the file has secrets and the line
		// gave none; a wrong one is refused by the box with nothing staged.
		if mode != "" {
			return usageErr("a JSON export is a whole configuration: /import takes no mode= with it")
		}
		var top map[string]json.RawMessage
		if err := json.Unmarshal([]byte(doc), &top); err != nil {
			return usageErr("this starts with { but isn't a JSON export: %v", err)
		}
		if _, has := top["secrets"]; has && passphrase == "" {
			if passphrase, err = c.askSecret("passphrase", false); err != nil {
				return err
			}
		}
		body = map[string]any{"doc": json.RawMessage(doc)}
		if passphrase != "" {
			body["passphrase"] = passphrase
		}
	} else if sealed {
		return usageErr("passphrase= goes with a JSON export, which /export json passphrase= writes; a text export carries no sealed secrets")
	}
	r, err := c.c.Do(http.MethodPost, "/rest/import", body, true)
	if err != nil {
		return err
	}
	if err := fromResponse(r); err != nil {
		return err
	}
	var res struct {
		Candidate struct {
			Pending int `json:"pending"`
		} `json:"candidate"`
		Problems []struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Path    string `json:"path"`
			Field   string `json:"field"`
		} `json:"problems"`
	}
	r.JSON(&res)
	missing := 0
	for _, p := range res.Problems {
		fmt.Fprintf(c.errw, "notice: %s %s\n", strings.TrimSpace(p.Path+" "+p.Field), p.Message)
		if p.Code == "E-SECRET" {
			missing++
		}
	}
	if missing > 0 {
		fmt.Fprintf(c.errw, "notice: %d secrets have no value on this box, so /commit is refused until each is set\n", missing)
	}
	c.say("staged %d changes: /diff shows them, and nothing applies until /commit", res.Candidate.Pending)
	return nil
}

func exitf(code int, format string, a ...any) error {
	return &exitError{code: code, msg: fmt.Sprintf(format, a...)}
}

// quoteArgs puts words that were split from a line back as a line, each quoted where it must be, so a
// value with a space stays one value when the line is split again.
func quoteArgs(args []string) string {
	quoted := make([]string, len(args))
	for i, w := range args {
		if name, val, ok := strings.Cut(w, "="); ok {
			quoted[i] = name + "=" + schema.QuoteWord(val, false)
		} else {
			quoted[i] = schema.QuoteWord(w, false)
		}
	}
	return strings.Join(quoted, " ")
}
