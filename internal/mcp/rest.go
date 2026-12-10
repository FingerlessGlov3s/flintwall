package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/mcp/proto"
	"flintwall.org/flintwall/internal/schema"
)

// Every tool runs a REST request in the process, through api.Server.ServeAs, as the caller's own actor
// (A-5603). The REST handler is the one that decides: its permission checks, its audit records, its
// error codes and its replies are what a tool gives back, so the two cannot drift apart.

// maxReply is the most of a REST reply a tool passes on. A larger one is refused with a word on paging,
// rather than cut: a list cut short reads as the whole list.
const maxReply = 4 << 20

var errTooBig = errors.New("reply too large")

// recorder is the ResponseWriter a REST request is answered into.
type recorder struct {
	h      http.Header
	code   int
	buf    bytes.Buffer
	wrote  bool
	tooBig bool
}

func (r *recorder) Header() http.Header {
	if r.h == nil {
		r.h = http.Header{}
	}
	return r.h
}

func (r *recorder) WriteHeader(code int) {
	if !r.wrote {
		r.code, r.wrote = code, true
	}
}

func (r *recorder) Write(p []byte) (int, error) {
	if !r.wrote {
		r.WriteHeader(http.StatusOK)
	}
	if r.buf.Len()+len(p) > maxReply {
		r.tooBig = true
		return 0, errTooBig
	}
	return r.buf.Write(p)
}

// req is one REST request.
type req struct {
	method string
	// path is the escaped path under /rest, such as /firewall/filter/allow-ssh.
	path      string
	query     url.Values
	candidate string
	body      any
}

// reply is a REST reply.
type reply struct {
	status int
	ctype  string
	body   []byte
	tooBig bool
}

func (r reply) ok() bool { return r.status >= 200 && r.status < 300 }

// decode reads a JSON reply, numbers kept as written.
func (r reply) decode() (any, error) {
	dec := json.NewDecoder(bytes.NewReader(r.body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// object is a JSON reply that is an object, or nil.
func (r reply) object() map[string]any {
	v, err := r.decode()
	if err != nil {
		return nil
	}
	m, _ := v.(map[string]any)
	return m
}

// escapePath escapes each part of a path after /rest: an object path's own slashes stay, and a
// selector's slash is %2F, as REST takes it.
func escapePath(objectPath string, more ...string) string {
	var b strings.Builder
	b.WriteString(objectPath)
	for _, m := range more {
		b.WriteString("/")
		b.WriteString(url.PathEscape(m))
	}
	return b.String()
}

// do runs one REST request as a.
func (b *Backend) do(ctx context.Context, a commit.Actor, q req) reply {
	var body *bytes.Reader
	if q.body != nil {
		data, err := json.Marshal(q.body)
		if err != nil {
			return reply{status: http.StatusBadRequest, ctype: "application/problem+json", body: problemBody(schema.Problem{Severity: schema.SevError, Code: "E-BODY", Rule: "json", Message: "the arguments can't be encoded"})}
		}
		body = bytes.NewReader(data)
	}
	target := "http://core/rest" + q.path
	if len(q.query) > 0 {
		target += "?" + q.query.Encode()
	}
	var r *http.Request
	var err error
	if body != nil {
		r, err = http.NewRequestWithContext(ctx, q.method, target, body)
	} else {
		r, err = http.NewRequestWithContext(ctx, q.method, target, nil)
	}
	if err != nil {
		return reply{status: http.StatusBadRequest, ctype: "application/problem+json", body: problemBody(schema.Problem{Severity: schema.SevError, Code: "E-PATH", Rule: "path", Path: q.path, Message: "no such path"})}
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	} else {
		// As a server's request has: a body to read, empty.
		r.Body = http.NoBody
	}
	if q.candidate != "" {
		r.Header.Set(api.HeaderCandidate, q.candidate)
	}
	rec := &recorder{}
	b.srv.ServeAs(rec, r, a)
	if !rec.wrote {
		rec.code = http.StatusOK
	}
	return reply{status: rec.code, ctype: rec.Header().Get("Content-Type"), body: rec.buf.Bytes(), tooBig: rec.tooBig}
}

func problemBody(p schema.Problem) []byte {
	data, _ := json.Marshal(map[string]any{"problems": []schema.Problem{p}})
	return data
}

// result turns a REST reply into a tool result: a success as its JSON (or its text), a refusal as an
// error result that carries every problem with its code, severity, path, field and message.
func result(r reply) proto.ToolResult {
	if r.tooBig {
		return problemResult(http.StatusRequestEntityTooLarge, []schema.Problem{{Severity: schema.SevError, Code: "E-PAGE-1", Rule: "paging", Field: "limit",
			Message: fmt.Sprintf("the answer is more than %d MiB: ask for a page with limit, and follow next", maxReply>>20)}}, nil)
	}
	if !r.ok() {
		return failure(r)
	}
	if r.status == http.StatusNoContent || len(bytes.TrimSpace(r.body)) == 0 {
		return proto.StructuredResult(map[string]any{"ok": true})
	}
	if !strings.Contains(r.ctype, "json") {
		return proto.TextResult(string(r.body))
	}
	v, err := r.decode()
	if err != nil {
		return proto.ErrorResult("the box's answer could not be read")
	}
	if _, isObject := v.(map[string]any); !isObject {
		v = map[string]any{"value": v}
	}
	noteDownload(v.(map[string]any))
	return proto.StructuredResult(v)
}

// downloadRoute is where the REST API serves a file an action made.
const downloadRoute = "/rest/download/"

// noteDownload says, in an answer that points at a file to download (an action's, or a finished job's result),
// that the file can't be fetched over MCP, which carries no stream of bytes, and where it can be. The ticket's
// link is of no use to a tool, so it is left out, and the answer does not look as if the file were there for
// the taking (A-5718).
func noteDownload(m map[string]any) {
	for _, holder := range []map[string]any{m, asMap(m["result"])} {
		file := asMap(holder["file"])
		if href, _ := file["href"].(string); !strings.HasPrefix(href, downloadRoute) {
			continue
		}
		delete(file, "href")
		name, _ := file["name"].(string)
		if name == "" {
			name = "The file"
		}
		m["note"] = fmt.Sprintf("%s was made, but a file can't be fetched over MCP, which carries no downloads. Ask the user to fetch it in the web UI, or to run the same action in the CLI, which saves it.", name)
		return
	}
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// failure is a refused REST reply as an error result.
func failure(r reply) proto.ToolResult {
	m := r.object()
	var ps []schema.Problem
	if raw, ok := m["problems"]; ok {
		data, _ := json.Marshal(raw)
		_ = json.Unmarshal(data, &ps)
	}
	if len(ps) == 0 {
		// A refusal with no problem document (none of the REST routes a tool runs gives one): its words,
		// with no code made up for it.
		detail := http.StatusText(r.status)
		for _, k := range []string{"detail", "error"} {
			if s, _ := m[k].(string); s != "" {
				detail = s
			}
		}
		return proto.ToolResult{Content: []proto.Content{proto.Text("The box refused this: " + detail)},
			Structured: map[string]any{"refused": true, "http-status": r.status, "problems": []problemView{}, "detail": detail}, IsError: true}
	}
	// A commit's report is more than its problems: its rows and plan say what was refused.
	var report map[string]any
	if _, isReport := m["status"].(string); isReport {
		report = m
	}
	return problemResult(r.status, ps, report)
}

// problemView is a problem as a tool's error result carries it.
type problemView struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Path     string `json:"path,omitempty"`
	ID       string `json:"id,omitempty"`
	Field    string `json:"field,omitempty"`
	Rule     string `json:"rule,omitempty"`
	Message  string `json:"message"`
}

func problemResult(status int, ps []schema.Problem, report map[string]any) proto.ToolResult {
	views := make([]problemView, 0, len(ps))
	var lines []string
	needsAck := false
	for _, p := range ps {
		views = append(views, problemView{Code: p.Code, Severity: string(p.Severity), Path: p.Path, ID: p.ID, Field: p.Field, Rule: p.Rule, Message: p.Message})
		lines = append(lines, fmt.Sprintf("%s (%s) %s", p.Code, p.Severity, p.Error()))
		if p.Severity == schema.SevWarning && !p.Standing {
			needsAck = true
		}
	}
	st := map[string]any{"refused": true, "http-status": status, "problems": views}
	if report != nil {
		st["report"] = report
	}
	text := "The box refused this:\n" + strings.Join(lines, "\n")
	if s, _ := report["status"].(string); s == commit.StatusNeedsAck || needsAck && report != nil {
		text += "\nThese warnings must be accepted: tell the user what each says, and only with their agreement pass the codes in acknowledge."
	}
	for _, p := range ps {
		if p.Code == "E-CANDIDATE" {
			text += "\nStart a candidate with fw_candidate_create and pass its handle as candidate."
			break
		}
	}
	return proto.ToolResult{Content: []proto.Content{proto.Text(text)}, Structured: st, IsError: true}
}

// invalid is an error result for arguments the tool itself refuses, before any REST request.
func invalid(code, field, msg string) proto.ToolResult {
	return problemResult(http.StatusBadRequest, []schema.Problem{{Severity: schema.SevError, Code: code, Rule: "arguments", Field: field, Message: msg}}, nil)
}
