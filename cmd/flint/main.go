// Command flint is the CLI (05-cli.md), each account's login shell, over flintwalld's REST
// API on its Unix socket. It has no logic or privileges of its own: it reads the schema from
// the daemon, and everything else is the server's decision, including whether a field exists.
// M2's simple commands, such as get and commit, stay for the tests and tools that use them.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/cli"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/termsafe"
)

const usage = `flint: a simple client for flintwalld.

  flint [--socket PATH] [--json] COMMAND...

With no command, reads commands from stdin, one per line, in one session, and stops at
the first error.

  get PATH [SELECTOR] [--effective] [--candidate]   read rows
  status PATH [SELECTOR]                            live status
  add PATH a=b ... [before=SEL] [after=SEL]         stage a new row
  set PATH [SELECTOR] a=b ...                       stage changes
  unset PATH [SELECTOR] a ...                       back to the defaults
  remove PATH SELECTOR                              stage removing a row
  move PATH SELECTOR before=SEL|after=SEL           stage a new position
  diff | discard                                    this candidate
  commit [message=TEXT] [check] [confirm=5m] [acknowledge=L-1,L-2]
  commit-confirm                                    accept a commit with a timer
  rebase [ours|theirs]                              move onto running
  history [N] | history-diff FROM TO | rollback N [check]
  safe-mode on|off|discard|status|takeover|heartbeat [timeout=5m]
  export [json|cli] | export-secrets passphrase-file=PATH | import FILE [passphrase-file=PATH]
  audit [after=SEQ] | verify | whoami-status | schema | openapi
  session                                           start a session and print its id

A passphrase is never an argument, which every local user could read in the process list: it
is read from a file (passphrase-file=/dev/stdin reads it from standard input).

Values are typed from the schema. Addresses take any valid spelling, and an endpoint
with IPv6 is [addr]:port. FLINT_SESSION and FLINT_CANDIDATE name what to use.
`

type client struct {
	http      *http.Client
	socket    string
	session   string
	candidate string
	schema    map[string]objectMeta
	stdout    io.Writer
	stderr    io.Writer
	jsonOnly  bool
	attach    context.CancelFunc
}

type objectMeta struct {
	Path   string      `json:"path"`
	Kind   string      `json:"kind"`
	Fields []fieldMeta `json:"fields"`
}

type fieldMeta struct {
	Name string   `json:"name"`
	Type typeMeta `json:"type"`
}

type typeMeta struct {
	Values []string  `json:"values"`
	Kind   string    `json:"kind"`
	Elem   *typeMeta `json:"elem"`
}

func newClient(socket string, stdout, stderr io.Writer) *client {
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}
	return &client{
		http:    &http.Client{Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true}},
		socket:  socket,
		session: os.Getenv("FLINT_SESSION"), candidate: os.Getenv("FLINT_CANDIDATE"),
		// Text from the box reaches the terminal through termsafe, as in the main CLI.
		stdout: termsafe.Writer{W: stdout}, stderr: termsafe.Writer{W: stderr},
	}
}

func (c *client) do(method, target string, body any, withCandidate bool) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, "http://flintwall"+target, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Flintwall-Via", "cli")
	if c.session != "" {
		req.Header.Set("X-Flintwall-Session", c.session)
	}
	if withCandidate {
		id, err := c.ensureCandidate()
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("X-Flintwall-Candidate", id)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp.StatusCode, data, err
}

// ensureCandidate reattaches to the user's newest candidate, or starts one. Candidates
// belong to the user and live on the daemon, so one flint process can stage a change
// and a later one can commit it.
func (c *client) ensureCandidate() (string, error) {
	if c.candidate != "" {
		return c.candidate, nil
	}
	status, data, err := c.do(http.MethodGet, "/rest/candidate", nil, false)
	if err != nil {
		return "", err
	}
	if status == http.StatusOK {
		var list struct {
			Candidates []struct {
				ID string `json:"id"`
			} `json:"candidates"`
		}
		if err := json.Unmarshal(data, &list); err != nil {
			return "", err
		}
		if n := len(list.Candidates); n > 0 {
			c.candidate = list.Candidates[n-1].ID
			return c.candidate, nil
		}
	}
	status, data, err = c.do(http.MethodPost, "/rest/candidate", map[string]any{}, false)
	if err != nil {
		return "", err
	}
	if status >= 300 {
		return "", errors.New(problemText(data))
	}
	var info struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(data, &info); err != nil {
		return "", err
	}
	c.candidate = info.ID
	return c.candidate, nil
}

func (c *client) loadSchema() error {
	if c.schema != nil {
		return nil
	}
	_, data, err := c.do(http.MethodGet, "/rest/schema", nil, false)
	if err != nil {
		return err
	}
	var doc struct {
		Objects []objectMeta `json:"objects"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	c.schema = map[string]objectMeta{}
	for _, o := range doc.Objects {
		c.schema[o.Path] = o
	}
	return nil
}

// typedValue converts a command-line word to JSON by the field's type. A field the
// schema doesn't list goes through as a string, so the server is what refuses it, on
// this surface as on all the others.
func (o objectMeta) typedValue(name, text string) any {
	for _, f := range o.Fields {
		if f.Name == name {
			return convert(f.Type, text)
		}
	}
	return text
}

func convert(t typeMeta, text string) any {
	switch t.Kind {
	case "or":
		if t.Elem != nil && !isWord(t, text) {
			return convert(*t.Elem, text)
		}
	case "int", "size", "rate":
		// Sizes and rates can also be text like 64M, and the server reads those.
		if _, err := strconv.ParseInt(text, 10, 64); err == nil {
			return json.Number(text)
		}
	case "bool":
		switch text {
		case "yes", "true":
			return true
		case "no", "false":
			return false
		}
	case "list":
		items := []any{}
		if text == "" {
			return items
		}
		for _, part := range strings.Split(text, ",") {
			if t.Elem != nil {
				items = append(items, convert(*t.Elem, part))
			} else {
				items = append(items, part)
			}
		}
		return items
	}
	return text
}

// assignments parses a=b words. Only the first = splits, so values can hold anything.
func assignments(o objectMeta, words []string) (map[string]any, map[string]string, error) {
	out := map[string]any{}
	place := map[string]string{}
	for _, w := range words {
		name, val, ok := strings.Cut(w, "=")
		if !ok {
			return nil, nil, fmt.Errorf("%q isn't name=value", w)
		}
		if name == "before" || name == "after" {
			place[name] = val
			continue
		}
		out[name] = o.typedValue(name, val)
	}
	return out, place, nil
}

// pathFor builds a REST path. Selectors are escaped, as a route's key can hold a slash.
func pathFor(path string, rest ...string) string {
	out := "/rest" + path
	for _, r := range rest {
		out += "/" + url.PathEscape(r)
	}
	return out
}

func (c *client) object(path string) (objectMeta, error) {
	if err := c.loadSchema(); err != nil {
		return objectMeta{}, err
	}
	o, ok := c.schema[path]
	if !ok {
		return objectMeta{}, fmt.Errorf("%s: no such object type", path)
	}
	return o, nil
}

// splitSelector pulls an optional selector from the front of the words.
func splitSelector(o objectMeta, words []string) (string, []string, error) {
	if o.Kind == "singleton" {
		return "", words, nil
	}
	if len(words) == 0 {
		return "", nil, errors.New(o.Path + " needs a row selector")
	}
	return words[0], words[1:], nil
}

// run performs one command. The result is printed, and an error means the command
// failed, including being refused by the server.
func (c *client) run(args []string) error {
	if len(args) == 0 {
		return nil
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "get":
		return c.cmdGet(rest)
	case "status":
		if len(rest) < 1 {
			return errors.New("status needs a path")
		}
		return c.show(c.do(http.MethodGet, pathFor(rest[0], append(rest[1:], "status")...), nil, false))
	case "add":
		if len(rest) < 1 {
			return errors.New("add needs a path")
		}
		o, err := c.object(rest[0])
		if err != nil {
			return err
		}
		fields, place, err := assignments(o, rest[1:])
		if err != nil {
			return err
		}
		target := pathFor(rest[0])
		if len(place) > 0 {
			q := url.Values{}
			for k, v := range place {
				q.Set(k, v)
			}
			target += "?" + q.Encode()
		}
		return c.show(c.do(http.MethodPost, target, fields, true))
	case "set":
		if len(rest) < 1 {
			return errors.New("set needs a path")
		}
		o, err := c.object(rest[0])
		if err != nil {
			return err
		}
		sel, words, err := splitSelector(o, rest[1:])
		if err != nil {
			return err
		}
		fields, _, err := assignments(o, words)
		if err != nil {
			return err
		}
		return c.show(c.do(http.MethodPatch, rowPath(rest[0], sel), fields, true))
	case "unset":
		if len(rest) < 1 {
			return errors.New("unset needs a path")
		}
		o, err := c.object(rest[0])
		if err != nil {
			return err
		}
		sel, words, err := splitSelector(o, rest[1:])
		if err != nil {
			return err
		}
		fields := map[string]any{}
		for _, w := range words {
			fields[w] = nil
		}
		return c.show(c.do(http.MethodPatch, rowPath(rest[0], sel), fields, true))
	case "remove":
		if len(rest) != 2 {
			return errors.New("remove needs a path and a selector")
		}
		return c.show(c.do(http.MethodDelete, pathFor(rest[0], rest[1]), nil, true))
	case "move":
		if len(rest) != 3 {
			return errors.New("move needs a path, a selector, and before= or after=")
		}
		name, val, _ := strings.Cut(rest[2], "=")
		return c.show(c.do(http.MethodPost, pathFor(rest[0], rest[1], "move"), map[string]any{name: val}, true))
	case "diff":
		return c.show(c.do(http.MethodGet, "/rest/diff", nil, true))
	case "discard":
		err := c.show(c.do(http.MethodPost, "/rest/discard", map[string]any{}, true))
		c.candidate = ""
		return err
	case "commit":
		return c.cmdCommit(rest)
	case "commit-confirm":
		return c.show(c.do(http.MethodPost, "/rest/commit/confirm", map[string]any{}, false))
	case "rebase":
		body := map[string]any{}
		if len(rest) == 1 {
			body["resolve"] = rest[0]
		}
		id, err := c.ensureCandidate()
		if err != nil {
			return err
		}
		return c.show(c.do(http.MethodPost, "/rest/candidate/"+id+"/rebase", body, false))
	case "history":
		target := "/rest/history"
		if len(rest) == 1 {
			target += "?limit=" + url.QueryEscape(rest[0])
		}
		return c.show(c.do(http.MethodGet, target, nil, false))
	case "history-diff":
		if len(rest) != 2 {
			return errors.New("history-diff needs two revisions")
		}
		return c.show(c.do(http.MethodGet, "/rest/history/diff?from="+url.QueryEscape(rest[0])+"&to="+url.QueryEscape(rest[1]), nil, false))
	case "rollback":
		if len(rest) < 1 {
			return errors.New("rollback needs a revision")
		}
		n, err := strconv.Atoi(rest[0])
		if err != nil {
			return errors.New("rollback needs a revision number")
		}
		return c.show(c.do(http.MethodPost, "/rest/rollback", map[string]any{"to": n, "dry-run": len(rest) > 1 && rest[1] == "check"}, false))
	case "safe-mode":
		return c.cmdSafeMode(rest)
	case "export":
		format := "cli"
		if len(rest) == 1 {
			format = rest[0]
		}
		return c.show(c.do(http.MethodGet, "/rest/export?format="+url.QueryEscape(format), nil, false))
	case "export-secrets":
		pass, left, err := passphraseArg(rest)
		if err != nil {
			return err
		}
		if pass == "" || len(left) != 0 {
			return errors.New("export-secrets needs passphrase-file=PATH")
		}
		return c.show(c.do(http.MethodPost, "/rest/export", map[string]any{"format": "json", "passphrase": pass}, false))
	case "import":
		if len(rest) < 1 {
			return errors.New("import needs a file")
		}
		pass, left, err := passphraseArg(rest[1:])
		if err != nil {
			return err
		}
		if len(left) != 0 {
			return fmt.Errorf("import: unexpected %q; a passphrase is passphrase-file=PATH", left[0])
		}
		data, err := os.ReadFile(rest[0])
		if err != nil {
			return err
		}
		body := map[string]any{"doc": json.RawMessage(data)}
		if pass != "" {
			body["passphrase"] = pass
		}
		return c.show(c.do(http.MethodPost, "/rest/import", body, true))
	case "audit":
		target := "/rest/audit"
		if len(rest) == 1 {
			if v, ok := strings.CutPrefix(rest[0], "after="); ok {
				target += "?after=" + url.QueryEscape(v)
			}
		}
		return c.show(c.do(http.MethodGet, target, nil, false))
	case "verify":
		return c.show(c.do(http.MethodGet, "/rest/history/verify", nil, false))
	case "whoami-status":
		return c.show(c.do(http.MethodGet, "/rest/status", nil, false))
	case "schema":
		return c.show(c.do(http.MethodGet, "/rest/schema", nil, false))
	case "openapi":
		return c.show(c.do(http.MethodGet, "/rest/openapi.json", nil, false))
	case "session":
		status, data, err := c.do(http.MethodPost, "/rest/session", map[string]any{}, false)
		if err != nil {
			return err
		}
		if status >= 300 {
			return errors.New(problemText(data))
		}
		var s struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		c.session = s.ID
		fmt.Fprintln(c.stdout, s.ID)
		return nil
	case "help":
		fmt.Fprint(c.stdout, usage)
		return nil
	}
	return fmt.Errorf("unknown command %q: try help", cmd)
}

func rowPath(path, sel string) string {
	if sel == "" {
		return pathFor(path)
	}
	return pathFor(path, sel)
}

func (c *client) cmdGet(rest []string) error {
	var words []string
	var effective, withCandidate bool
	for _, w := range rest {
		switch w {
		case "--effective":
			effective = true
		case "--candidate":
			withCandidate = true
		default:
			words = append(words, w)
		}
	}
	if len(words) < 1 {
		return errors.New("get needs a path")
	}
	target := pathFor(words[0], words[1:]...)
	if effective {
		target += "?view=effective"
	}
	return c.show(c.do(http.MethodGet, target, nil, withCandidate))
}

func (c *client) cmdCommit(rest []string) error {
	body := map[string]any{}
	for _, w := range rest {
		name, val, hasValue := strings.Cut(w, "=")
		switch {
		case name == "check" || name == "preview":
			body["dry-run"] = true
		case name == "message" && hasValue:
			body["message"] = val
		case name == "confirm" && hasValue:
			body["confirm"] = val
		case name == "acknowledge" && hasValue:
			body["acknowledge"] = strings.Split(val, ",")
		default:
			return fmt.Errorf("commit doesn't understand %q", w)
		}
	}
	err := c.show(c.do(http.MethodPost, "/rest/commit", body, true))
	if body["dry-run"] == nil && err == nil {
		c.candidate = "" // used up
	}
	return err
}

func (c *client) cmdSafeMode(rest []string) error {
	if len(rest) < 1 {
		return errors.New("safe-mode needs on, off, discard, status, takeover or heartbeat")
	}
	action := rest[0]
	switch action {
	case "status":
		return c.show(c.do(http.MethodGet, "/rest/safe-mode", nil, false))
	case "heartbeat":
		return c.show(c.do(http.MethodPost, "/rest/safe-mode/heartbeat", map[string]any{}, false))
	}
	body := map[string]any{"action": action}
	for _, w := range rest[1:] {
		if v, ok := strings.CutPrefix(w, "timeout="); ok {
			body["timeout"] = v
		} else {
			return fmt.Errorf("safe-mode doesn't understand %q", w)
		}
	}
	if err := c.show(c.do(http.MethodPost, "/rest/safe-mode", body, false)); err != nil {
		return err
	}
	if action == "on" || action == "takeover" {
		c.holdGuard()
	} else if c.attach != nil {
		c.attach()
		c.attach = nil
	}
	return nil
}

// holdGuard opens the connection that keeps safe mode alive. When this process dies,
// or the path to it does, the connection closes and the grace period starts.
func (c *client) holdGuard() {
	ctx, cancel := context.WithCancel(context.Background())
	c.attach = cancel
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://flintwall/rest/session/attach", nil)
	if err != nil {
		fmt.Fprintln(c.stderr, "warning: can't hold the guard:", err)
		return
	}
	req.Header.Set("X-Flintwall-Session", c.session)
	ready := make(chan struct{})
	go func() {
		defer close(ready)
		resp, err := c.http.Do(req)
		if err != nil {
			fmt.Fprintln(c.stderr, "warning: can't hold the guard:", err)
			return
		}
		go func() {
			defer resp.Body.Close()
			io.Copy(io.Discard, resp.Body)
		}()
	}()
	<-ready
}

// show prints a response, and turns a refusal into an error naming what's wrong.
func (c *client) show(status int, data []byte, err error) error {
	if err != nil {
		return err
	}
	if status >= 300 {
		if c.jsonOnly {
			c.stdout.Write(data)
		}
		return errors.New(problemText(data))
	}
	c.stdout.Write(data)
	return nil
}

// problemText turns a problem document or a commit report into lines for a person.
func problemText(data []byte) string {
	var doc struct {
		Status   any `json:"status"`
		Detail   string
		Problems []struct {
			Path, ID, Field, Message, Shown string
		} `json:"problems"`
		Failed *struct {
			Step, Subsystem, Error string
		} `json:"failed"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return strings.TrimSpace(string(data))
	}
	var lines []string
	for _, p := range doc.Problems {
		loc := strings.TrimSpace(p.Path + " " + p.ID)
		switch {
		case p.Shown != "":
			loc += " " + p.Shown
		case p.Field != "":
			loc += " " + p.Field
		}
		lines = append(lines, strings.TrimSpace(loc)+": "+p.Message)
	}
	if doc.Failed != nil {
		lines = append(lines, strings.TrimSpace(doc.Failed.Step+" "+doc.Failed.Subsystem)+": "+doc.Failed.Error)
	}
	if s, ok := doc.Status.(string); ok && s != "" {
		lines = append([]string{"commit " + s}, lines...)
	}
	if len(lines) == 0 {
		if doc.Detail != "" {
			return doc.Detail
		}
		return strings.TrimSpace(string(data))
	}
	return strings.Join(lines, "\n")
}

// tokenize splits a line on spaces, with double quotes around values holding spaces.
func tokenize(line string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inQuote, have := false, false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch {
		case ch == '"':
			inQuote, have = !inQuote, true
		case ch == '\\' && inQuote && i+1 < len(line):
			i++
			cur.WriteByte(line[i])
		case (ch == ' ' || ch == '\t') && !inQuote:
			if have {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteByte(ch)
			have = true
		}
	}
	if inQuote {
		return nil, errors.New("unclosed quote")
	}
	if have {
		out = append(out, cur.String())
	}
	return out, nil
}

func (c *client) interactive(in io.Reader) error {
	// One session for the whole conversation, since it can hold safe mode.
	if c.session == "" {
		status, data, err := c.do(http.MethodPost, "/rest/session", map[string]any{}, false)
		if err != nil {
			return err
		}
		if status >= 300 {
			return errors.New(problemText(data))
		}
		var s struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		c.session = s.ID
		// The conversation made it, so the conversation ends it.
		defer c.endSession()
	}
	sc := bufio.NewScanner(in)
	// A line can be long: an alias of 100,000 entries given as entries= is about 4 MB, where the
	// scanner's own limit, 64 KiB, stopped a script at about 3,000.
	sc.Buffer(make([]byte, 64<<10), maxScriptLine)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		words, err := tokenize(line)
		if err != nil {
			return fmt.Errorf("%s: %w", line, err)
		}
		if err := c.run(words); err != nil {
			return err
		}
	}
	return sc.Err()
}

// maxScriptLine is the longest line a script can hold.
const maxScriptLine = 64 << 20

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	socket := os.Getenv("FLINT_SOCKET")
	if socket == "" {
		socket = "/run/flintwall/api.sock"
	}
	jsonOnly := false
	command, haveCommand := "", false
	for len(args) > 0 {
		switch {
		case args[0] == "--socket" && len(args) > 1:
			socket = args[1]
			args = args[2:]
			continue
		case args[0] == "--json":
			jsonOnly = true
			args = args[1:]
			continue
		case args[0] == "-c" && len(args) > 1:
			// As a login shell: ssh <box> 'cmd' arrives as -c cmd (A-132).
			command, haveCommand = args[1], true
			args = args[2:]
			continue
		case args[0] == "--help" || args[0] == "-h":
			fmt.Fprint(stdout, usage)
			return 0
		}
		break
	}
	// The CLI of 05-cli, for a login, a /path command, -c, or a script of /path lines. M2's
	// commands, such as get or commit, stay for the tests and tools that use them.
	switch {
	case haveCommand:
		return runCLI(socket, jsonOnly, []string{command}, nil, stdout, stderr)
	case len(args) > 0 && strings.HasPrefix(args[0], "/"):
		words := make([]string, len(args))
		for i, a := range args {
			words[i] = schema.QuoteWord(a, false)
			if k, v, ok := strings.Cut(a, "="); ok && !strings.HasPrefix(a, "/") {
				words[i] = k + "=" + schema.QuoteWord(v, false)
			}
		}
		return runCLI(socket, jsonOnly, []string{strings.Join(words, " ")}, nil, stdout, stderr)
	case len(args) == 0:
		if f, ok := stdin.(*os.File); ok && cli.IsTerminal(f) {
			return runCLI(socket, jsonOnly, nil, nil, stdout, stderr)
		}
		br := bufio.NewReaderSize(stdin, 1<<17)
		if firstWord(br) == '/' {
			return runCLI(socket, jsonOnly, nil, br, stdout, stderr)
		}
		stdin = br
	}
	c := newClient(socket, stdout, stderr)
	c.jsonOnly = jsonOnly
	// Ending lets go of the guard, as the process exiting would. Staying in safe mode
	// past the end of the conversation is what the grace period is there to undo.
	defer func() {
		if c.attach != nil {
			c.attach()
		}
	}()
	var err error
	if len(args) == 0 {
		err = c.interactive(stdin)
	} else {
		err = c.run(args)
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func isWord(t typeMeta, text string) bool {
	for _, w := range t.Values {
		if w == text {
			return true
		}
	}
	return false
}

// passphraseArg takes passphrase-file=PATH out of args and returns the passphrase read from it, the
// first line, and the other arguments. A passphrase is never taken as an argument: it would be in
// the process list and the shell's history for every local user to read.
func passphraseArg(args []string) (pass string, left []string, err error) {
	for _, a := range args {
		path, ok := strings.CutPrefix(a, "passphrase-file=")
		if !ok {
			left = append(left, a)
			continue
		}
		if pass != "" {
			return "", nil, errors.New("one passphrase-file is enough")
		}
		f, err := os.Open(path)
		if err != nil {
			return "", nil, err
		}
		line, err := bufio.NewReader(f).ReadString('\n')
		f.Close()
		if err != nil && !errors.Is(err, io.EOF) {
			return "", nil, err
		}
		if pass = strings.TrimRight(line, "\r\n"); pass == "" {
			return "", nil, fmt.Errorf("%s holds no passphrase", path)
		}
	}
	return pass, left, nil
}

// endSession ends the session this client made. A failure is said, not hidden.
func (c *client) endSession() {
	if c.session == "" {
		return
	}
	status, data, err := c.do(http.MethodDelete, "/rest/session", nil, false)
	switch {
	case err != nil:
		fmt.Fprintln(c.stderr, "warning: the session was not ended:", err)
	case status >= 300:
		fmt.Fprintln(c.stderr, "warning: the session was not ended:", problemText(data))
	}
	c.session = ""
}
