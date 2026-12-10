package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/mcp/catalog"
	"flintwall.org/flintwall/internal/mcp/proto"
	"flintwall.org/flintwall/internal/schema"
)

// Each tool decodes its arguments strictly (a misspelt argument is refused, never ignored), names the
// REST request its catalogue entry lists, and returns the REST reply.

func (b *Backend) toolFuncs() map[string]toolFunc {
	return map[string]toolFunc{
		"fw_status":           b.status,
		"fw_alarms":           b.alarms,
		"fw_whoami":           b.whoami,
		"fw_schema":           b.schemaTool,
		"fw_get":              b.get,
		"fw_candidates":       b.candidates,
		"fw_candidate_create": b.candidateCreate,
		"fw_set":              b.set,
		"fw_add":              b.add,
		"fw_delete":           b.delete,
		"fw_move":             b.move,
		"fw_action":           b.action,
		"fw_job":              b.job,
		"fw_job_cancel":       b.jobCancel,
		"fw_discard":          b.discard,
		"fw_undo":             b.undo,
		"fw_rebase":           b.rebase,
		"fw_import":           b.importText,
		"fw_export":           b.export,
		"fw_diff":             b.diff,
		"fw_validate":         b.validate,
		"fw_commit":           b.commit,
		"fw_commit_confirm":   b.commitConfirm,
		"fw_rollback":         b.rollback,
		"fw_safe_mode":        b.safeMode,
		"fw_history":          b.history,
		"fw_audit":            b.audit,
		"fw_traffic":          b.traffic,
	}
}

// decodeArgs reads a tool's arguments into v, refusing a name the tool doesn't take and a value of the
// wrong type.
func decodeArgs(args json.RawMessage, v any) *proto.ToolResult {
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var r proto.ToolResult
		if strings.Contains(err.Error(), "unknown field") {
			r = invalid("E-UNKNOWN", "", "this tool does not take "+strings.TrimPrefix(err.Error(), "json: unknown field ")+"; its input schema lists what it takes")
		} else {
			r = invalid("E-TYPE", "", "the arguments do not match the tool's input schema: "+err.Error())
		}
		return &r
	}
	return nil
}

func required(field, value string) *proto.ToolResult {
	if value != "" {
		return nil
	}
	msg := field + " is required"
	if field == "candidate" {
		r := invalid("E-CANDIDATE", field, "this needs a candidate: start one with fw_candidate_create and pass its handle as candidate")
		return &r
	}
	r := invalid("E-REQUIRED", field, msg)
	return &r
}

var pathRE = regexp.MustCompile(`^/[a-z0-9-]+(/[a-z0-9-]+)*$`)

// object is the registry's object at path, or an error result that says where the paths are listed.
func (b *Backend) object(path string) (*schema.Object, *proto.ToolResult) {
	if r := required("path", path); r != nil {
		return nil, r
	}
	var o *schema.Object
	if pathRE.MatchString(path) {
		o = b.reg.Object(path)
	}
	if o == nil {
		r := invalid("E-PATH", "path", "no object "+path+": fw_schema lists every object path")
		return nil, &r
	}
	return o, nil
}

func (b *Backend) simple(method, path string) toolFunc {
	return func(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
		if r := decodeArgs(args, &struct{}{}); r != nil {
			return *r
		}
		return result(b.do(ctx, a, req{method: method, path: path}))
	}
}

func (b *Backend) status(ctx context.Context, a commit.Actor, args json.RawMessage, in *proto.InputState) proto.ToolResult {
	return b.simple("GET", "/status")(ctx, a, args, in)
}

func (b *Backend) alarms(ctx context.Context, a commit.Actor, args json.RawMessage, in *proto.InputState) proto.ToolResult {
	return b.simple("GET", "/alarm")(ctx, a, args, in)
}

func (b *Backend) whoami(ctx context.Context, a commit.Actor, args json.RawMessage, in *proto.InputState) proto.ToolResult {
	return b.simple("GET", "/session")(ctx, a, args, in)
}

func (b *Backend) commitConfirm(ctx context.Context, a commit.Actor, args json.RawMessage, in *proto.InputState) proto.ToolResult {
	return b.simple("POST", "/commit/confirm")(ctx, a, args, in)
}

// schemaTool is the schema: the index of objects, narrowed by search, or one object whole, with the
// hints each of its actions would carry as a tool.
func (b *Backend) schemaTool(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		Path   string `json:"path"`
		Search string `json:"search"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	if p.Path != "" {
		if _, r := b.object(p.Path); r != nil {
			return *r
		}
		rep := b.do(ctx, a, req{method: "GET", path: "/schema" + p.Path})
		if !rep.ok() {
			return result(rep)
		}
		doc := rep.object()
		if doc == nil {
			return result(rep)
		}
		addActionHints(doc)
		return proto.StructuredResult(doc)
	}
	rep := b.do(ctx, a, req{method: "GET", path: "/schema"})
	if !rep.ok() {
		return result(rep)
	}
	var full servedSchema
	if err := json.Unmarshal(rep.body, &full); err != nil {
		return proto.ErrorResult("the schema could not be read")
	}
	return proto.StructuredResult(schemaIndex(full.Version, full.Objects, p.Search))
}

// indexEntry is one object in fw_schema's index.
type indexEntry struct {
	Path    string `json:"path"`
	Title   string `json:"title"`
	Kind    string `json:"kind"`
	View    bool   `json:"view,omitempty"`
	Key     string `json:"key,omitempty"`
	Help    string `json:"help"`
	Actions int    `json:"actions,omitempty"`
}

// servedSchema is as much of /rest/schema as the index needs.
type servedSchema struct {
	Version json.RawMessage `json:"schema-version"`
	Objects []servedObject  `json:"objects"`
}

type servedObject struct {
	Path    string            `json:"path"`
	Title   string            `json:"title"`
	Help    string            `json:"help"`
	Kind    string            `json:"kind"`
	Key     string            `json:"key"`
	View    bool              `json:"view"`
	Actions []json.RawMessage `json:"actions"`
}

func schemaIndex(version json.RawMessage, metas []servedObject, search string) map[string]any {
	words := strings.Fields(strings.ToLower(search))
	out := []indexEntry{}
	for _, m := range metas {
		hay := strings.ToLower(m.Path + " " + m.Title + " " + m.Help)
		match := true
		for _, w := range words {
			if !strings.Contains(hay, w) {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		out = append(out, indexEntry{Path: m.Path, Title: m.Title, Kind: m.Kind, View: m.View, Key: m.Key, Help: firstSentence(m.Help), Actions: len(m.Actions)})
	}
	return map[string]any{"schema-version": version, "objects": out, "count": len(out),
		"next": "Call fw_schema with one path for its fields, status and actions."}
}

func firstSentence(s string) string {
	if i := strings.Index(s, ". "); i > 0 {
		return s[:i+1]
	}
	return s
}

// addActionHints puts beside each action of an object's schema the hints it would carry as a tool of its
// own, and whether running it asks the user first.
func addActionHints(doc map[string]any) {
	o, _ := doc["object"].(map[string]any)
	acts, _ := o["actions"].([]any)
	for _, raw := range acts {
		m, _ := raw.(map[string]any)
		if m == nil {
			continue
		}
		// Only what the hints are made from: the whole of an action's meta does not read back.
		ro, _ := m["read-only"].(bool)
		imp, _ := m["impact"].(string)
		am := schema.ActionMeta{ReadOnly: ro, Impact: imp}
		m["mcp-hints"] = catalog.ActionHints(am)
		m["asks-to-confirm"] = catalog.ActionNeedsConfirm(am)
	}
}

func (b *Backend) get(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		Path      string            `json:"path"`
		Selector  string            `json:"selector"`
		Candidate string            `json:"candidate"`
		View      string            `json:"view"`
		Limit     *int              `json:"limit"`
		After     string            `json:"after"`
		Sort      string            `json:"sort"`
		Fields    []string          `json:"fields"`
		Query     map[string]string `json:"query"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	o, r := b.object(p.Path)
	if r != nil {
		return *r
	}
	q := url.Values{}
	path := escapePath(o.Path)
	if p.Selector != "" {
		path = escapePath(o.Path, p.Selector)
	}
	switch p.View {
	case "", "config":
	case "status":
		// A row's or a singleton's status has its own route; a list's is a view of it.
		switch {
		case o.View:
			q.Set("view", "status")
		case p.Selector != "" || o.Kind == schema.Singleton:
			path += "/status"
		default:
			q.Set("view", "status")
		}
	case "effective", "kernel":
		q.Set("view", p.View)
	default:
		return invalid("E-TYPE", "view", "view must be config, effective, status or kernel")
	}
	if p.Limit != nil {
		q.Set("limit", strconv.Itoa(*p.Limit))
	}
	if p.After != "" {
		q.Set("after", p.After)
	}
	if p.Sort != "" {
		q.Set("sort", p.Sort)
	}
	if len(p.Fields) > 0 {
		q.Set("fields", strings.Join(p.Fields, ","))
	}
	for k, v := range p.Query {
		switch k {
		case "view", "limit", "after", "sort", "fields":
			return invalid("E-UNKNOWN", "query", k+" is an argument of its own, not a filter")
		}
		q.Set(k, v)
	}
	return result(b.do(ctx, a, req{method: "GET", path: path, query: q, candidate: p.Candidate}))
}

func (b *Backend) candidates(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		Candidate string `json:"candidate"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	if p.Candidate != "" {
		return result(b.do(ctx, a, req{method: "GET", path: escapePath("/candidate", p.Candidate)}))
	}
	return result(b.do(ctx, a, req{method: "GET", path: "/candidate"}))
}

func (b *Backend) candidateCreate(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	if r := decodeArgs(args, &struct{}{}); r != nil {
		return *r
	}
	rep := b.do(ctx, a, req{method: "POST", path: "/candidate"})
	res := result(rep)
	if m, ok := res.Structured.(map[string]any); ok && !res.IsError {
		m["next"] = "Pass id as candidate to fw_set, fw_add, fw_delete, fw_move, fw_diff, fw_validate and fw_commit."
	}
	return res
}

func (b *Backend) set(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		Candidate string         `json:"candidate"`
		Path      string         `json:"path"`
		Selector  string         `json:"selector"`
		Fields    map[string]any `json:"fields"`
		Replace   bool           `json:"replace"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	if r := required("candidate", p.Candidate); r != nil {
		return *r
	}
	o, r := b.object(p.Path)
	if r != nil {
		return *r
	}
	if p.Fields == nil {
		return invalid("E-REQUIRED", "fields", "fields is required: the field names and their new values")
	}
	path := escapePath(o.Path)
	if p.Selector != "" {
		path = escapePath(o.Path, p.Selector)
	}
	method := http.MethodPatch
	if p.Replace {
		method = http.MethodPut
	}
	return result(b.do(ctx, a, req{method: method, path: path, candidate: p.Candidate, body: p.Fields}))
}

func (b *Backend) add(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		Candidate string         `json:"candidate"`
		Path      string         `json:"path"`
		Fields    map[string]any `json:"fields"`
		Before    string         `json:"before"`
		After     string         `json:"after"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	if r := required("candidate", p.Candidate); r != nil {
		return *r
	}
	o, r := b.object(p.Path)
	if r != nil {
		return *r
	}
	if p.Fields == nil {
		p.Fields = map[string]any{}
	}
	q := url.Values{}
	if p.Before != "" {
		q.Set("before", p.Before)
	}
	if p.After != "" {
		q.Set("after", p.After)
	}
	return result(b.do(ctx, a, req{method: "POST", path: escapePath(o.Path), query: q, candidate: p.Candidate, body: p.Fields}))
}

func (b *Backend) move(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		Candidate string `json:"candidate"`
		Path      string `json:"path"`
		Selector  string `json:"selector"`
		Before    string `json:"before"`
		After     string `json:"after"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	if r := required("candidate", p.Candidate); r != nil {
		return *r
	}
	o, r := b.object(p.Path)
	if r != nil {
		return *r
	}
	if r := required("selector", p.Selector); r != nil {
		return *r
	}
	body := map[string]string{}
	if p.Before != "" {
		body["before"] = p.Before
	}
	if p.After != "" {
		body["after"] = p.After
	}
	return result(b.do(ctx, a, req{method: "POST", path: escapePath(o.Path, p.Selector, "move"), candidate: p.Candidate, body: body}))
}

func (b *Backend) job(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		ID string `json:"id"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	if p.ID != "" {
		return result(b.do(ctx, a, req{method: "GET", path: escapePath("/job", p.ID)}))
	}
	return result(b.do(ctx, a, req{method: "GET", path: "/job"}))
}

func (b *Backend) jobCancel(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		ID string `json:"id"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	if r := required("id", p.ID); r != nil {
		return *r
	}
	return result(b.do(ctx, a, req{method: "POST", path: escapePath("/job", p.ID, "cancel")}))
}

func (b *Backend) discard(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		Candidate string `json:"candidate"`
		Path      string `json:"path"`
		Selector  string `json:"selector"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	if r := required("candidate", p.Candidate); r != nil {
		return *r
	}
	if p.Path == "" {
		if p.Selector != "" {
			return invalid("E-REQUIRED", "path", "selector needs path: the object the row is in")
		}
		return result(b.do(ctx, a, req{method: "DELETE", path: escapePath("/candidate", p.Candidate)}))
	}
	o, r := b.object(p.Path)
	if r != nil {
		return *r
	}
	body := map[string]string{"path": o.Path}
	if p.Selector != "" {
		body["selector"] = p.Selector
	}
	return result(b.do(ctx, a, req{method: "POST", path: "/discard", candidate: p.Candidate, body: body}))
}

func (b *Backend) undo(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		Candidate string `json:"candidate"`
		Redo      bool   `json:"redo"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	if r := required("candidate", p.Candidate); r != nil {
		return *r
	}
	verb := "undo"
	if p.Redo {
		verb = "redo"
	}
	return result(b.do(ctx, a, req{method: "POST", path: escapePath("/candidate", p.Candidate, verb)}))
}

func (b *Backend) rebase(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		Candidate string `json:"candidate"`
		Resolve   string `json:"resolve"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	if r := required("candidate", p.Candidate); r != nil {
		return *r
	}
	body := map[string]string{}
	if p.Resolve != "" {
		body["resolve"] = p.Resolve
	}
	return result(b.do(ctx, a, req{method: "POST", path: escapePath("/candidate", p.Candidate, "rebase"), body: body}))
}

func (b *Backend) importText(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		Candidate string  `json:"candidate"`
		Text      *string `json:"text"`
		Mode      string  `json:"mode"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	if r := required("candidate", p.Candidate); r != nil {
		return *r
	}
	if p.Text == nil {
		return invalid("E-REQUIRED", "text", "text is required: the configuration, as CLI commands")
	}
	body := map[string]any{"text": *p.Text}
	if p.Mode != "" {
		body["mode"] = p.Mode
	}
	return result(b.do(ctx, a, req{method: "POST", path: "/import", candidate: p.Candidate, body: body}))
}

func (b *Backend) export(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		Path      string `json:"path"`
		Candidate string `json:"candidate"`
		Verbose   bool   `json:"verbose"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	q := url.Values{"format": {"cli"}}
	if p.Path != "" {
		q.Set("path", p.Path)
	}
	if p.Candidate != "" {
		q.Set("candidate", p.Candidate)
	}
	if p.Verbose {
		q.Set("verbose", "yes")
	}
	return result(b.do(ctx, a, req{method: "GET", path: "/export", query: q}))
}

func (b *Backend) diff(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		Candidate string `json:"candidate"`
		From      *int   `json:"from"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	q := url.Values{}
	if p.From != nil {
		q.Set("from", strconv.Itoa(*p.From))
	} else if r := required("candidate", p.Candidate); r != nil {
		return *r
	}
	return result(b.do(ctx, a, req{method: "GET", path: "/diff", query: q, candidate: p.Candidate}))
}

func (b *Backend) validate(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		Candidate string `json:"candidate"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	if r := required("candidate", p.Candidate); r != nil {
		return *r
	}
	return result(b.do(ctx, a, req{method: "GET", path: "/validate", candidate: p.Candidate}))
}

func (b *Backend) history(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		Rev     *int   `json:"rev"`
		From    *int   `json:"from"`
		To      *int   `json:"to"`
		Session string `json:"session"`
		Verify  bool   `json:"verify"`
		Limit   *int   `json:"limit"`
		After   *int   `json:"after"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	switch {
	case p.Verify:
		return result(b.do(ctx, a, req{method: "GET", path: "/history/verify"}))
	case p.Rev != nil:
		return result(b.do(ctx, a, req{method: "GET", path: "/history/" + strconv.Itoa(*p.Rev)}))
	case p.From != nil || p.To != nil:
		if p.From == nil || p.To == nil {
			return invalid("E-REQUIRED", "from, to", "from and to go together: the two revisions to compare")
		}
		return result(b.do(ctx, a, req{method: "GET", path: "/history/diff", query: url.Values{"from": {strconv.Itoa(*p.From)}, "to": {strconv.Itoa(*p.To)}}}))
	}
	q := url.Values{}
	if p.Limit != nil {
		q.Set("limit", strconv.Itoa(*p.Limit))
	}
	if p.After != nil {
		q.Set("after", strconv.Itoa(*p.After))
	}
	if p.Session != "" {
		q.Set("session", p.Session)
	}
	return result(b.do(ctx, a, req{method: "GET", path: "/history", query: q}))
}

func (b *Backend) audit(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		Verify bool   `json:"verify"`
		Limit  *int   `json:"limit"`
		After  *int64 `json:"after"`
		User   string `json:"user"`
		Event  string `json:"event"`
		Path   string `json:"path"`
		Result string `json:"result"`
		Via    string `json:"via"`
		From   string `json:"from"`
		To     string `json:"to"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	if p.Verify {
		return result(b.do(ctx, a, req{method: "GET", path: "/audit/verify"}))
	}
	q := url.Values{}
	if p.Limit != nil {
		q.Set("limit", strconv.Itoa(*p.Limit))
	}
	if p.After != nil {
		q.Set("after", strconv.FormatInt(*p.After, 10))
	}
	for k, v := range map[string]string{"user": p.User, "event": p.Event, "path": p.Path, "result": p.Result, "via": p.Via, "from": p.From, "to": p.To} {
		if v != "" {
			q.Set(k, v)
		}
	}
	return result(b.do(ctx, a, req{method: "GET", path: "/audit", query: q}))
}

func (b *Backend) traffic(ctx context.Context, a commit.Actor, args json.RawMessage, _ *proto.InputState) proto.ToolResult {
	var p struct {
		Path  string `json:"path"`
		Name  string `json:"name"`
		Range string `json:"range"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	for _, f := range [][2]string{{"path", p.Path}, {"name", p.Name}, {"range", p.Range}} {
		if r := required(f[0], f[1]); r != nil {
			return *r
		}
	}
	return result(b.do(ctx, a, req{method: "GET", path: "/metrics/traffic", query: url.Values{"path": {p.Path}, "name": {p.Name}, "range": {p.Range}}}))
}

// actionMeta finds an action an object declares.
func (b *Backend) actionMeta(o *schema.Object, name string) (schema.ActionMeta, bool) {
	am, ok := b.actions[o.Path+" "+name]
	return am, ok
}

func (b *Backend) action(ctx context.Context, a commit.Actor, args json.RawMessage, in *proto.InputState) proto.ToolResult {
	var p struct {
		Path     string         `json:"path"`
		Selector string         `json:"selector"`
		Action   string         `json:"action"`
		Args     map[string]any `json:"args"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	o, r := b.object(p.Path)
	if r != nil {
		return *r
	}
	if r := required("action", p.Action); r != nil {
		return *r
	}
	path := escapePath(o.Path, "action", p.Action)
	if p.Selector != "" {
		path = escapePath(o.Path, p.Selector, "action", p.Action)
	}
	run := func() proto.ToolResult {
		var body any
		if len(p.Args) > 0 {
			body = p.Args
		}
		return result(b.do(ctx, a, req{method: "POST", path: path, body: body}))
	}
	am, known := b.actionMeta(o, p.Action)
	if !known || !catalog.ActionNeedsConfirm(am) {
		// An action the object does not declare is the REST API's to refuse, with its own code.
		return run()
	}
	what := "disrupts traffic or a session"
	if am.Impact == schema.ImpactDestroys {
		what = "destroys data"
	}
	title := am.Title
	if title == "" {
		title = am.Name
	}
	target := o.Path
	if p.Selector != "" {
		target += " " + p.Selector
	}
	msg := fmt.Sprintf("Run %s on %s?\n\n%s\n\nThis action %s, and it acts at once: it is not staged.", title, target, am.Help, what)
	if len(p.Args) > 0 {
		data, _ := json.Marshal(p.Args)
		msg += "\n\nArguments: " + clip(string(data), 400)
	}
	return b.confirm(in, confirmation{
		message: msg,
		context: "action",
		run:     run,
		noElicitation: func() proto.ToolResult {
			return needsUser(fmt.Sprintf("%s on %s %s, so it needs the user's confirmation, and this client cannot ask for it. Nothing was run: ask the user to run it from the web UI or the CLI.", title, target, what), nil)
		},
	})
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
