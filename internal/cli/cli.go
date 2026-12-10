package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/termsafe"
)

// Options say how the CLI runs.
type Options struct {
	Socket string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// Term is the terminal, when there is one: a prompt, line editing, abbreviations,
	// notices and paging. Without one, output is only what was asked for (05-cli).
	Term *Terminal
	// How this session came in, as sshd and the login program say. Local is the box's address
	// and port the session reached, and Auth how it logged in, password or publickey: the
	// lockout check asks whether a commit would stop that path working (W-FW-38).
	Via, Source, Key string
	Local, Auth      string
	// JSON prints replies as JSON, as json on a command does.
	JSON bool
	// History is the history file, in the user's home on the state dataset.
	History string
	// Session is a session the core already made for this process, which the CLI uses and makes none of its
	// own: the web terminal's (A-3489). It ends with the CLI. Candidate, with it, is the web session's candidate.
	Session, Candidate string
	// Rescue runs the rescue shell, for when the core isn't answering (A-125).
	Rescue func() error
	// CoreState prints what core-state reads from the kernel.
	CoreState func() string
	// Interrupt stops a tool that's running as Ctrl-C does on a terminal, for a session with no
	// terminal of its own: flint takes SIGINT to it. It's read only while a tool runs (A-520).
	Interrupt <-chan struct{}
}

// CLI is one session.
type CLI struct {
	o    Options
	c    *Client
	s    *Schema
	cwd  string
	user string
	box  string
	out  io.Writer // through termsafe: text from the box never reaches the terminal raw
	errw io.Writer
	raw  io.Writer // the terminal itself, for the CLI's own control sequences
	// attached says the session's candidate was found with /candidate attach, not made by it.
	attached bool
	in       *bufio.Reader
	prints   map[string][]string // menu path to row ids, from its last print
	keep     bool                // /candidate keep: a script's candidate survives it
	quit     bool

	mu      sync.Mutex
	pending int
	// auto is this session's auto-commit mode (D-05), and autoPending the commands it
	// has staged since its last commit, which become that commit's message.
	auto        bool
	autoPending []string
	// lastCmd is the root command the last line ran, if it was one.
	lastCmd string
	safe    *safeInfo
	confirm *confirmInfo
	notices []string
	head    int

	guardStop func()
	watching  bool
	killed    bool
	closing   bool // the session is ending by itself, so its watch ending is no news

	history []string
	prefs   prefs
	// builtinServices are the service list's built-ins, read once, for completion.
	builtinServices []string
	readable        map[string]bool
}

type safeInfo struct {
	Owner   string `json:"owner"`
	Session string `json:"session"`
	Commits int    `json:"commits"`
}

type confirmInfo struct {
	Rev      int       `json:"rev"`
	Deadline time.Time `json:"deadline"`
	User     string    `json:"user"`
}

// CoreReplyTimeout is how long the core has to answer the schema and the session requests, which every login
// makes first. A variable so a test can shorten it.
var CoreReplyTimeout = 10 * time.Second

// ErrCoreDown says the core isn't answering, so only the rescue set works.
var ErrCoreDown = errors.New("the core isn't answering")

// New starts a session: the schema, a session on the core, and its watch.
func New(o Options) (*CLI, error) {
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	if o.Stderr == nil {
		o.Stderr = os.Stderr
	}
	if o.Stdin == nil {
		o.Stdin = os.Stdin
	}
	c := &CLI{o: o, c: NewClient(o.Socket), cwd: "/", out: termsafe.Writer{W: o.Stdout}, errw: termsafe.Writer{W: o.Stderr}, raw: o.Stdout, prints: map[string][]string{}}
	if o.Term == nil {
		c.in = bufio.NewReader(o.Stdin)
	}
	if !c.c.Reachable() {
		return c, ErrCoreDown
	}
	// A core that is stopped or stuck still accepts a connect, so the first requests have a deadline, and a
	// core that doesn't answer in time is a core that is down: the rescue set is then offered.
	c.c.HTTP.Timeout = CoreReplyTimeout
	r, err := c.c.Do(http.MethodGet, "/rest/schema", nil, false)
	if err != nil {
		return c, ErrCoreDown
	}
	if c.s, err = ParseSchema(r.Body); err != nil {
		return c, err
	}
	via := o.Via
	if via == "" {
		via = "cli"
	}
	if o.Session != "" {
		// A terminal's CLI: the core made its session when it started the program, and says who it is.
		c.c.Session, c.c.Candidate = o.Session, o.Candidate
		r, err = c.c.Do(http.MethodGet, "/rest/session", nil, false)
	} else {
		r, err = c.c.Do(http.MethodPost, "/rest/session", map[string]any{"via": via, "source": o.Source, "key": o.Key,
			"local": o.Local, "auth": o.Auth, "interactive": o.Term != nil, "pid": os.Getpid()}, false)
	}
	c.c.HTTP.Timeout = 0 // what follows is the person's own commands, some of which run long
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return c, ErrCoreDown
		}
		return c, err
	}
	if !r.OK() {
		return c, fromResponse(r)
	}
	var sess struct {
		ID           string `json:"id"`
		User         string `json:"user"`
		SecondFactor string `json:"second-factor"`
	}
	if err := r.JSON(&sess); err != nil {
		return c, err
	}
	if o.Session == "" {
		c.c.Session = sess.ID
	}
	c.user = sess.User
	if sess.SecondFactor != "" && sess.SecondFactor != "done" {
		if err := c.secondFactor(sess.SecondFactor); err != nil {
			c.c.Do(http.MethodDelete, "/rest/session", nil, false)
			c.c.Session = ""
			return c, err
		}
	}
	c.box = c.identity()
	c.startWatch()
	c.loadHistory()
	c.loadPrefs()
	if o.Term != nil && c.prefs.commitMode == "auto" {
		// The preference starts an interactive session in auto mode. A script always
		// starts staged, whoever runs it, so it never changes meaning (A-370).
		if err := c.setAuto(true); err != nil {
			fmt.Fprintln(c.errw, "warning: commit-mode=auto, but auto-commit can't be turned on:", err)
		}
	}
	return c, nil
}

func (c *CLI) identity() string {
	r, err := c.c.Do(http.MethodGet, "/rest/system/identity", nil, false)
	if err != nil || !r.OK() {
		return "flintwall"
	}
	var row map[string]any
	r.JSON(&row)
	if n, _ := row["name"].(string); n != "" {
		return n
	}
	return "flintwall"
}

// startWatch holds the session open, so a kill reaches this CLI, which then exits, and so the
// session, and any shell it started, ends when this does.
func (c *CLI) startWatch() {
	ended, _, err := c.c.Hold("/rest/session/watch")
	if err != nil {
		return
	}
	c.watching = true
	go func() {
		line := <-ended
		c.mu.Lock()
		closing := c.closing
		c.mu.Unlock()
		if strings.Contains(line, "ended") && !closing {
			c.mu.Lock()
			c.killed = true
			c.mu.Unlock()
			c.notice("this session was ended, by kill or by its user being disabled")
			if c.o.Term != nil {
				c.o.Term.Interrupt()
			}
		}
	}()
}

// Close ends the session. A script's leftover candidate is discarded, unless it said
// /candidate keep, so a script can't leave changes lying about (05-cli).
func (c *CLI) Close() {
	c.mu.Lock()
	c.closing = true
	c.mu.Unlock()
	if c.guardStop != nil {
		c.guardStop()
	}
	if c.c.Candidate != "" && c.o.Term == nil && !c.keep && !c.attached {
		// Discarded even with nothing in it: on the lab, a script whose candidate had no changes
		// left (a set to the value it had, a refused commit) left it open, and an open candidate
		// holds back update-policy=auto and anything else that waits for quiet.
		if info, err := c.candidateInfo(); err == nil {
			c.c.Do(http.MethodPost, "/rest/discard", map[string]any{}, true)
			if info.Pending > 0 {
				fmt.Fprintf(c.errw, "the script left %d staged changes, now discarded: /candidate keep keeps them\n", info.Pending)
			}
		}
	}
	if c.c.Candidate != "" && c.o.Term != nil {
		if info, err := c.candidateInfo(); err == nil && info.Pending > 0 {
			fmt.Fprintf(c.out, "%d changes are still staged in candidate %s. It's kept for 7 days: /candidate attach %s\n",
				info.Pending, info.ID, info.ID)
		}
	}
	c.saveHistory()
	if c.c.Session != "" {
		c.c.Do(http.MethodDelete, "/rest/session", nil, false)
	}
}

func (c *CLI) notice(msg string) {
	c.mu.Lock()
	c.notices = append(c.notices, msg)
	c.mu.Unlock()
	if c.o.Term != nil {
		c.o.Term.Notice(msg)
	}
}

// Killed reports whether the session was ended from outside.
func (c *CLI) Killed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.killed
}

// Interactive reports a terminal.
func (c *CLI) Interactive() bool { return c.o.Term != nil }

// Run runs one line. Errors carry an exit code.
func (c *CLI) Run(line string) error {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return nil
	}
	words, err := schema.Tokenize(line)
	if err != nil {
		return usageErr("%v", err)
	}
	if len(words) == 0 {
		return nil
	}
	c.lastCmd = ""
	watch := c.auto
	before := ""
	if watch {
		before = c.candidateDigest()
	}
	err = c.dispatch(words)
	if watch && c.auto && err == nil && !c.quit && c.lastCmd != "commit" && c.lastCmd != "candidate" {
		// A command that changed the candidate commits it, if it validates (D-05).
		if after := c.candidateDigest(); after != "" && after != before {
			err = c.autoCommit(line)
		}
	}
	if c.c.Candidate == "" {
		c.autoPending = nil
	}
	c.refresh()
	return err
}

// resolve walks a line's menu words: an absolute path from /, or one relative to where the
// session is, with spaces or slashes, and .. for up.
func (c *CLI) resolve(words []string) (*Node, []string, error) {
	n := c.s.Find(c.cwd)
	if n == nil {
		n = c.s.Root
	}
	if strings.HasPrefix(words[0], "/") {
		n = c.s.Root
		segs := strings.Split(strings.Trim(words[0], "/"), "/")
		if words[0] == "/" {
			segs = nil
		}
		words = append(segs, words[1:]...)
	} else if strings.Contains(words[0], "/") && !strings.Contains(words[0], "=") {
		words = append(strings.Split(words[0], "/"), words[1:]...)
	}
	i := 0
	for ; i < len(words); i++ {
		w := words[i]
		switch {
		case w == "":
			continue
		case w == "..":
			if n.Parent != nil {
				n = n.Parent
			}
			continue
		}
		if child := n.Children[w]; child != nil {
			n = child
			continue
		}
		if c.o.Term != nil && !c.isCommandHere(n, w) {
			if m := uniquePrefix(w, n.ChildNames()); m != "" {
				n = n.Children[m]
				continue
			}
		}
		break
	}
	return n, words[i:], nil
}

func uniquePrefix(w string, names []string) string {
	found := ""
	for _, n := range names {
		if n == w {
			return n
		}
		if strings.HasPrefix(n, w) {
			if found != "" {
				return ""
			}
			found = n
		}
	}
	return found
}

// rootCommands are at the root, and work from anywhere.
var rootCommands = []string{"diff", "commit", "confirm", "discard", "rebase", "history", "rollback", "safe-mode", "job", "candidate",
	"undo", "redo", "export", "import", "quit", "exit", "help", "ping", "traceroute", "dns-lookup", "wol"}

// toolShortcuts are the root commands that are a tool's path: /ping 192.0.2.1 is /tool/ping 192.0.2.1 (A-5500).
var toolShortcuts = []string{"ping", "traceroute", "dns-lookup", "wol"}

// objectCommands are on every object.
var objectCommands = []string{"print", "get", "add", "set", "unset", "remove", "enable", "disable", "comment", "move", "copy",
	"monitor", "export", "status", "action"}

func (c *CLI) commandsAt(n *Node) []string {
	var out []string
	if o := n.Object; o != nil && o.Runs != "" {
		// A command, not a table: its actions alone, and the one its path runs is not offered by name, as the path
		// says it (the name still works, for scripts) (A-5500).
		for _, a := range o.Actions {
			if a.Name != o.Runs {
				out = append(out, a.Name)
			}
		}
	} else if n.Object != nil {
		for _, cmd := range objectCommands {
			if !c.allowed(n.Object, cmd) {
				continue
			}
			out = append(out, cmd)
		}
		for _, a := range n.Object.Actions {
			out = append(out, a.Name)
		}
	}
	if n == c.s.Root {
		out = append(out, rootCommands...)
	}
	sort.Strings(out)
	return out
}

// allowed hides commands an object doesn't have: no add on a singleton or a view, no move off
// an ordered collection, nothing to set where there are no settings, nothing to print where there is
// nothing to show, and none of them on a menu that is a command (A-5500).
func (c *CLI) allowed(o *Object, cmd string) bool {
	if o.Runs != "" {
		return false
	}
	settings := len(o.Fields) > 0
	switch cmd {
	case "print", "get", "monitor", "status":
		// /system/reboot has no settings and no status: a print there showed an empty row.
		return settings || len(o.Status) > 0 || o.View
	case "export":
		return settings
	case "action":
		return len(o.Actions) > 0
	}
	switch cmd {
	case "add", "remove", "copy":
		return !o.Singleton() && !o.View
	case "move":
		return o.Kind == "ordered"
	case "set", "unset":
		return !o.View && settings
	case "enable", "disable":
		// A single object that has a disabled setting, a service or a component, is turned on and off the same way.
		return !o.View && (!o.Singleton() || o.Field("disabled") != nil)
	case "comment":
		return !o.Singleton() && !o.View
	}
	return true
}

func (c *CLI) isCommandHere(n *Node, w string) bool {
	for _, cmd := range c.commandsAt(n) {
		if cmd == w {
			return true
		}
	}
	return false
}

func (c *CLI) dispatch(words []string) error {
	n, rest, err := c.resolve(words)
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		if o := n.Object; o != nil && o.Runs != "" {
			// The path of a command typed alone: what it takes, never a run on a missing word (A-5500).
			return c.runsUsage(o)
		}
		// A menu of actions alone, run with no terminal to type the action in: going there does nothing, and a
		// script that meant the action would read the silence as done (N6).
		if o := n.Object; o != nil && c.o.Term == nil && o.Singleton() && len(o.Fields) == 0 && len(o.Status) == 0 && len(o.Actions) > 0 && len(n.Children) == 0 {
			var names []string
			for _, a := range o.Actions {
				names = append(names, a.Name)
			}
			if actionsDisrupt(o) {
				return usageErr("%s does nothing on its own: it takes an action, one of %s, such as %s %s", n.Path, strings.Join(names, ", "), n.Path, names[0])
			}
		}
		// Only menus: go there.
		c.cwd = n.Path
		return nil
	}
	cmd, args := rest[0], rest[1:]
	if n.Path == "/system/shell" && n.Object != nil {
		if strings.HasPrefix(cmd, "command=") {
			return c.shellCommand(n.Object, rest)
		}
	}
	if cmd == "?" {
		c.help(n, nil)
		return nil
	}
	if o := n.Object; o != nil && o.Runs != "" {
		return c.runsLine(n, rest)
	}
	cmds := c.commandsAt(n)
	// A command with ? last asks for that command's help, as ? alone asks for the menu's (F10).
	if len(rest) > 1 && rest[len(rest)-1] == "?" && (contains(cmds, cmd) || contains(rootCommands, cmd)) && cmd != "help" {
		c.help(n, rest[:len(rest)-1])
		return nil
	}
	if !contains(cmds, cmd) && !contains(rootCommands, cmd) && c.o.Term != nil {
		// Abbreviations, interactively only, so a script can't change meaning when a release
		// adds a word with the same start.
		if m := uniquePrefix(cmd, append(append([]string{}, cmds...), rootCommands...)); m != "" {
			cmd = m
		}
	}
	switch {
	case cmd == "export" && n.Object == nil:
		// A menu with no object of its own exports what's under it.
		return c.root(cmd, args, n)
	case contains(cmds, cmd) && !(n == c.s.Root && contains(rootCommands, cmd)):
		return c.object(n, n.Object, cmd, args)
	case contains(rootCommands, cmd):
		return c.root(cmd, args, n)
	case isInterfaceWrite(n.Object, cmd):
		// A write at the view of every interface: the command that makes it, at the interface's type (A-5053).
		return c.interfaceWriteHint(n.Object, cmd, args)
	}
	return c.unknown(n, cmd)
}

// actionsDisrupt says every action of an object disrupts or destroys, such as reboot and shutdown.
func actionsDisrupt(o *Object) bool {
	for _, a := range o.Actions {
		if a.Impact != "disrupts" && a.Impact != "destroys" {
			return false
		}
	}
	return len(o.Actions) > 0
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// unknown says what's here, naming the nearest word (R-06).
func (c *CLI) unknown(n *Node, w string) error {
	choices := append(c.commandsAt(n), n.ChildNames()...)
	msg := fmt.Sprintf("%s: no command or menu %q here", n.Path, w)
	if near := nearest(w, choices); near != "" {
		msg += fmt.Sprintf(": did you mean %s?", near)
	}
	return usageErr("%s", msg)
}

// nearest is the closest word by edit distance, if it's close enough to be a likely typo.
func nearest(w string, choices []string) string {
	best, bestD := "", 1<<30
	for _, ch := range choices {
		if d := editDistance(w, ch); d < bestD {
			best, bestD = ch, d
		}
	}
	if bestD <= max(2, len(w)/3) {
		return best
	}
	return ""
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

// refresh reads what the prompt shows: pending changes, safe mode and a confirm.
func (c *CLI) refresh() {
	if c.o.Term == nil {
		return
	}
	if c.c.Candidate != "" {
		if info, err := c.candidateInfo(); err == nil {
			c.mu.Lock()
			c.pending = info.Pending
			c.mu.Unlock()
		} else {
			c.c.Candidate = ""
			c.mu.Lock()
			c.pending = 0
			c.mu.Unlock()
		}
	} else {
		c.mu.Lock()
		c.pending = 0
		c.mu.Unlock()
	}
	c.pollGuards()
}

func (c *CLI) pollGuards() {
	r, err := c.c.Do(http.MethodGet, "/rest/safe-mode", nil, false)
	if err != nil || !r.OK() {
		return
	}
	var st struct {
		Safe    *safeInfo    `json:"safe-mode"`
		Confirm *confirmInfo `json:"confirm"`
	}
	r.JSON(&st)
	c.mu.Lock()
	c.safe, c.confirm = st.Safe, st.Confirm
	c.mu.Unlock()
}

type candInfo struct {
	ID      string    `json:"id"`
	Base    int       `json:"base"`
	Pending int       `json:"pending"`
	Via     string    `json:"via"`
	Touched time.Time `json:"touched"`
	Undo    int       `json:"undo"`
	Redo    int       `json:"redo"`
	Digest  string    `json:"digest"`
}

func (c *CLI) candidateInfo() (candInfo, error) {
	var info candInfo
	r, err := c.c.Do(http.MethodGet, "/rest/candidate/"+c.c.Candidate, nil, false)
	if err != nil {
		return info, err
	}
	if !r.OK() {
		return info, fromResponse(r)
	}
	err = r.JSON(&info)
	return info, err
}

// Prompt is the prompt line (05-cli). With colour on, the box's name is green, the path blue,
// safe mode and staged changes yellow, auto-commit cyan and a pending confirm red, so the state
// that matters is seen at a glance. /system/shell's root prompt is red (A-459).
func (c *CLI) Prompt() string {
	col := c.colorOn()
	paint := func(code, s string) string {
		if !col {
			return s
		}
		return "[" + code + "m" + s + "[0m"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	if c.safe != nil && c.safe.Session == c.c.Session {
		b.WriteString(paint("1;33", fmt.Sprintf("<SAFE %d>", c.safe.Commits)) + " ")
	}
	if c.auto {
		b.WriteString(paint("1;36", "<AUTO>") + " ")
	}
	if c.confirm != nil && c.confirm.User == c.user {
		left := time.Until(c.confirm.Deadline).Round(time.Second)
		if left < 0 {
			left = 0
		}
		b.WriteString(paint("1;31", "<CONFIRM "+schema.FormatDuration(left)+">") + " ")
	}
	b.WriteString(paint("1;32", "["+safeText(c.user)+"@"+safeText(c.box)+"]") + " ")
	if c.cwd != "/" {
		b.WriteString(paint("1;34", safeText(c.cwd)) + " ")
	}
	if c.pending > 0 {
		b.WriteString(paint("33", fmt.Sprintf("[+%d]", c.pending)) + " ")
	}
	b.WriteString("> ")
	return b.String()
}

// colorOn is the user's `color` preference: `yes` and `no` say so, and `auto` follows the
// terminal, which is off with NO_COLOR, a dumb terminal or no terminal at all.
func (c *CLI) colorOn() bool {
	switch c.prefs.color {
	case "yes":
		return true
	case "no":
		return false
	}
	return c.o.Term != nil && c.o.Term.Color()
}

// Quit reports whether the session asked to end.
func (c *CLI) Quit() bool { return c.quit }

// Cwd is where the session is.
func (c *CLI) Cwd() string { return c.cwd }

// Session is the core's session id.
func (c *CLI) Session() string { return c.c.Session }

// Schema is the schema the core served.
func (c *CLI) Schema() *Schema { return c.s }
