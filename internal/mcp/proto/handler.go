package proto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Options configures a Handler. The zero value is usable except that
// confirmations (NeedInput) need a Signer.
type Options struct {
	// MaxBodyBytes caps a request body (default 1 MiB).
	MaxBodyBytes int64
	// AllowOrigin decides whether a present Origin header is acceptable.
	// Default: the Origin's host (with port) must equal the request Host.
	AllowOrigin func(origin string) bool
	// Signer seals and opens requestState. Without one a tool asking for
	// input gets an error result instead.
	Signer *Signer
	// TTL is the ttlMs hint on discover and list results (default 30s).
	TTL time.Duration
	// Logf receives programming errors (an invalid tool definition that was
	// left out of tools/list, a recovered panic). May be nil.
	Logf func(format string, args ...any)
}

// Handler serves the MCP endpoint. It is an http.Handler for POST only.
type Handler struct {
	b    Backend
	o    Options
	info Implementation
}

type callerKey struct{}

// CallerFromContext returns the Caller Identify produced, inside Backend
// methods that only receive a context.
func CallerFromContext(ctx context.Context) (Caller, bool) {
	c := ctx.Value(callerKey{})
	return c, c != nil
}

// NewHandler returns a Handler over b.
func NewHandler(b Backend, o Options) *Handler {
	if o.MaxBodyBytes <= 0 {
		o.MaxBodyBytes = 1 << 20
	}
	if o.TTL <= 0 {
		o.TTL = 30 * time.Second
	}
	return &Handler{b: b, o: o, info: b.ServerInfo()}
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
	status  int
}

func (e *rpcError) Error() string { return e.Message }

func rpcErr(status, code int, format string, a ...any) *rpcError {
	return &rpcError{Code: code, Message: fmt.Sprintf(format, a...), status: status}
}

func (h *Handler) logf(f string, a ...any) {
	if h.o.Logf != nil {
		h.o.Logf(f, a...)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		status = http.StatusInternalServerError
		b = []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal error"}}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writeError(w http.ResponseWriter, id json.RawMessage, e *rpcError) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	writeJSON(w, e.status, map[string]any{"jsonrpc": "2.0", "id": id, "error": e})
}

func (h *Handler) originOK(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	if h.o.AllowOrigin != nil {
		return h.o.AllowOrigin(o)
	}
	u, err := url.Parse(o)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if p := recover(); p != nil {
			h.logf("mcp: panic: %v", p)
			writeError(w, nil, rpcErr(http.StatusInternalServerError, CodeInternalError, "internal error"))
		}
	}()
	if !h.originOK(r) {
		writeError(w, nil, rpcErr(http.StatusForbidden, CodeInvalidRequest, "origin not allowed"))
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, nil, rpcErr(http.StatusMethodNotAllowed, CodeInvalidRequest, "method not allowed; POST only"))
		return
	}
	caller, err := h.b.Identify(r)
	if err != nil {
		if errors.Is(err, ErrForbidden) {
			writeError(w, nil, rpcErr(http.StatusForbidden, CodeInvalidRequest, "forbidden"))
			return
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, nil, rpcErr(http.StatusUnauthorized, CodeInvalidRequest, "unauthorized"))
		return
	}
	if e := checkContentHeaders(r); e != nil {
		writeError(w, nil, e)
		return
	}
	ctx := context.WithValue(r.Context(), callerKey{}, caller)

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, h.o.MaxBodyBytes))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, nil, rpcErr(http.StatusRequestEntityTooLarge, CodeInvalidRequest, "request body too large (limit %d bytes)", mbe.Limit))
			return
		}
		writeError(w, nil, rpcErr(http.StatusBadRequest, CodeParseError, "cannot read body"))
		return
	}
	msg, e := parseMessage(body)
	if e != nil {
		writeError(w, nil, e)
		return
	}
	if msg.notification {
		// Header rules for notifications are not defined by this revision;
		// none are sent over this transport, so accept and ignore.
		w.WriteHeader(http.StatusAccepted)
		return
	}
	result, e := h.serve(ctx, r, caller, msg)
	if e != nil {
		writeError(w, msg.id, e)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": msg.id, "result": result})
}

// checkContentHeaders enforces what the transport says a POST carries: a JSON body, and an Accept
// header that lists application/json (the spec has the client list text/event-stream too; every reply
// here is a single JSON object, so only the first is needed to read it). The spec names no status for
// either, so these are the usual 415 and 406.
func checkContentHeaders(r *http.Request) *rpcError {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return rpcErr(http.StatusUnsupportedMediaType, CodeInvalidRequest, "Content-Type must be application/json")
	}
	for _, v := range r.Header.Values("Accept") {
		for _, part := range strings.Split(v, ",") {
			mt, params, err := mime.ParseMediaType(strings.TrimSpace(part))
			if err != nil || params["q"] == "0" {
				continue
			}
			if mt == "application/json" || mt == "application/*" || mt == "*/*" {
				return nil
			}
		}
	}
	return rpcErr(http.StatusNotAcceptable, CodeInvalidRequest, "Accept must list application/json and text/event-stream")
}

type message struct {
	id           json.RawMessage
	method       string
	params       map[string]json.RawMessage
	notification bool
}

func parseMessage(body []byte) (*message, *rpcError) {
	dec := json.NewDecoder(bytes.NewReader(body))
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return nil, rpcErr(http.StatusBadRequest, CodeParseError, "parse error")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, rpcErr(http.StatusBadRequest, CodeParseError, "body must be exactly one JSON-RPC message")
	}
	if t := bytes.TrimSpace(raw); len(t) == 0 || t[0] != '{' {
		return nil, rpcErr(http.StatusBadRequest, CodeInvalidRequest, "body must be a single JSON-RPC request or notification (batches are not supported)")
	}
	var f map[string]json.RawMessage
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, rpcErr(http.StatusBadRequest, CodeParseError, "parse error")
	}
	var ver string
	if json.Unmarshal(f["jsonrpc"], &ver) != nil || ver != "2.0" {
		return nil, rpcErr(http.StatusBadRequest, CodeInvalidRequest, `jsonrpc must be "2.0"`)
	}
	m := &message{}
	if json.Unmarshal(f["method"], &m.method) != nil || m.method == "" {
		return nil, rpcErr(http.StatusBadRequest, CodeInvalidRequest, "method must be a non-empty string")
	}
	if p, ok := f["params"]; ok && !bytes.Equal(bytes.TrimSpace(p), []byte("null")) {
		if json.Unmarshal(p, &m.params) != nil || m.params == nil {
			return nil, rpcErr(http.StatusBadRequest, CodeInvalidParams, "params must be an object")
		}
	}
	id, hasID := f["id"]
	if !hasID {
		m.notification = true
		return m, nil
	}
	if !validID(id) {
		return nil, rpcErr(http.StatusBadRequest, CodeInvalidRequest, "id must be a string or an integer, never null")
	}
	m.id = id
	return m, nil
}

func validID(id json.RawMessage) bool {
	t := bytes.TrimSpace(id)
	if len(t) == 0 {
		return false
	}
	if t[0] == '"' {
		var s string
		return json.Unmarshal(t, &s) == nil
	}
	if t[0] != '-' && (t[0] < '0' || t[0] > '9') {
		return false
	}
	var n json.Number
	if json.Unmarshal(t, &n) != nil {
		return false
	}
	return !strings.ContainsAny(string(n), ".eE")
}

// decodeHeaderValue decodes the =?base64?...?= sentinel.
func decodeHeaderValue(v string) (string, bool) {
	const pre, suf = "=?base64?", "?="
	if strings.HasPrefix(v, pre) && strings.HasSuffix(v, suf) && len(v) >= len(pre)+len(suf) {
		b, err := base64.StdEncoding.DecodeString(v[len(pre) : len(v)-len(suf)])
		if err != nil {
			return "", false
		}
		return string(b), true
	}
	return v, true
}

type reqMeta struct {
	version string
	caps    map[string]json.RawMessage
}

func (h *Handler) serve(ctx context.Context, r *http.Request, caller Caller, m *message) (map[string]any, *rpcError) {
	bad := func(f string, a ...any) *rpcError { return rpcErr(http.StatusBadRequest, CodeInvalidParams, f, a...) }
	var metaRaw map[string]json.RawMessage
	if mr, ok := m.params["_meta"]; ok {
		if json.Unmarshal(mr, &metaRaw) != nil {
			return nil, bad("params._meta must be an object")
		}
	}
	var rm reqMeta
	if json.Unmarshal(metaRaw[MetaProtocolVersion], &rm.version) != nil || rm.version == "" {
		return nil, bad("params._meta[%q] is required", MetaProtocolVersion)
	}
	if c, ok := metaRaw[MetaClientCapacities]; !ok || json.Unmarshal(c, &rm.caps) != nil || rm.caps == nil {
		return nil, bad("params._meta[%q] is required and must be an object", MetaClientCapacities)
	}

	mismatch := func(f string, a ...any) *rpcError {
		return rpcErr(http.StatusBadRequest, CodeHeaderMismatch, f, a...)
	}
	hv := r.Header.Get("MCP-Protocol-Version")
	if hv == "" {
		return nil, mismatch("Header mismatch: MCP-Protocol-Version header is missing")
	}
	if hv != rm.version {
		return nil, mismatch("Header mismatch: MCP-Protocol-Version header %q does not match body %q", hv, rm.version)
	}
	if rm.version != Version {
		return nil, &rpcError{Code: CodeUnsupportedVersion, Message: "Unsupported protocol version", status: http.StatusBadRequest,
			Data: map[string]any{"supported": []string{Version}, "requested": rm.version}}
	}
	mh := r.Header.Get("Mcp-Method")
	if mh == "" {
		return nil, mismatch("Header mismatch: Mcp-Method header is missing")
	}
	if mh != m.method {
		return nil, mismatch("Header mismatch: Mcp-Method header %q does not match body %q", mh, m.method)
	}

	var nameField string
	switch m.method {
	case "tools/call", "prompts/get":
		nameField = "name"
	case "resources/read":
		nameField = "uri"
	}
	var nameVal string
	if nameField != "" {
		if json.Unmarshal(m.params[nameField], &nameVal) != nil || nameVal == "" {
			// Body validity is reported after the headers are known good, but
			// the header can only be compared to a string.
			if r.Header.Get("Mcp-Name") == "" {
				return nil, mismatch("Header mismatch: Mcp-Name header is missing")
			}
			return nil, rpcErr(http.StatusOK, CodeInvalidParams, "params.%s must be a non-empty string", nameField)
		}
		raw := r.Header.Get("Mcp-Name")
		if raw == "" {
			return nil, mismatch("Header mismatch: Mcp-Name header is missing")
		}
		dec, ok := decodeHeaderValue(raw)
		if !ok {
			return nil, mismatch("Header mismatch: Mcp-Name header is not valid base64")
		}
		if dec != nameVal {
			return nil, mismatch("Header mismatch: Mcp-Name header does not match params.%s", nameField)
		}
	}

	switch m.method {
	case "server/discover":
		return h.discover(ctx), nil
	case "tools/list":
		return h.toolsList(ctx, caller), nil
	case "tools/call":
		return h.toolsCall(ctx, caller, m, nameVal, rm)
	case "resources/list":
		return h.listResult(map[string]any{"resources": nonNil(h.b.Resources(ctx, caller))}), nil
	case "resources/templates/list":
		return h.listResult(map[string]any{"resourceTemplates": nonNil(h.b.ResourceTemplates(ctx, caller))}), nil
	case "resources/read":
		return h.resourcesRead(ctx, caller, nameVal)
	case "prompts/list":
		return h.listResult(map[string]any{"prompts": nonNil(h.b.Prompts(ctx, caller))}), nil
	case "prompts/get":
		return h.promptsGet(ctx, caller, m, nameVal)
	}
	return nil, rpcErr(http.StatusNotFound, CodeMethodNotFound, "method not found: %s", m.method)
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func (h *Handler) base(typ string) map[string]any {
	return map[string]any{"resultType": typ, "_meta": map[string]any{MetaServerInfo: h.info}}
}

func (h *Handler) listResult(extra map[string]any) map[string]any {
	res := h.base(resultComplete)
	for k, v := range extra {
		res[k] = v
	}
	res["ttlMs"] = h.o.TTL.Milliseconds()
	res["cacheScope"] = cacheScopePrivate
	return res
}

func (h *Handler) discover(ctx context.Context) map[string]any {
	return h.listResult(map[string]any{
		"supportedVersions": []string{Version},
		"capabilities": map[string]any{
			"tools":     map[string]any{"listChanged": false},
			"resources": map[string]any{},
			"prompts":   map[string]any{"listChanged": false},
		},
		"serverInfo":   h.info,
		"instructions": h.b.Instructions(ctx),
	})
}

func (h *Handler) toolsList(ctx context.Context, c Caller) map[string]any {
	var out []Tool
	for _, t := range h.b.Tools(ctx, c) {
		if err := ValidateTool(t); err != nil {
			h.logf("mcp: tool left out of tools/list: %v", err)
			continue
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return h.listResult(map[string]any{"tools": nonNil(out)})
}

func (h *Handler) findTool(ctx context.Context, c Caller, name string) bool {
	for _, t := range h.b.Tools(ctx, c) {
		if t.Name == name && ValidateTool(t) == nil {
			return true
		}
	}
	return false
}

// canonicalDigest hashes arguments independent of key order and spacing.
func canonicalDigest(args json.RawMessage) (string, error) {
	var v any
	if len(bytes.TrimSpace(args)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(args))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			return "", err
		}
	}
	b, err := json.Marshal(v) // map keys are sorted
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func (h *Handler) toolsCall(ctx context.Context, c Caller, m *message, name string, rm reqMeta) (map[string]any, *rpcError) {
	invalid := func(f string, a ...any) *rpcError { return rpcErr(http.StatusOK, CodeInvalidParams, f, a...) }
	args := m.params["arguments"]
	if len(args) > 0 {
		t := bytes.TrimSpace(args)
		if t[0] != '{' {
			return nil, invalid("params.arguments must be an object")
		}
	}
	if !h.findTool(ctx, c, name) {
		return nil, invalid("unknown tool: %s", name)
	}
	digest, err := canonicalDigest(args)
	if err != nil {
		return nil, invalid("params.arguments is not valid JSON")
	}
	_, hasElicit := rm.caps[capabilityElicitation]
	in := &InputState{HasElicitation: hasElicit}
	principal := h.b.PrincipalID(c)

	if rsRaw, ok := m.params["requestState"]; ok {
		var rs string
		if json.Unmarshal(rsRaw, &rs) != nil || rs == "" {
			return nil, invalid("params.requestState must be a non-empty string")
		}
		if h.o.Signer == nil {
			return nil, invalid("requestState is not accepted by this server")
		}
		st, err := h.o.Signer.Open(rs, Binding{Principal: principal, Tool: name, ArgsDigest: digest})
		if err != nil {
			return nil, invalid("%s", err.Error())
		}
		in.State = &st
		if irRaw, ok := m.params["inputResponses"]; ok {
			var irs map[string]json.RawMessage
			if json.Unmarshal(irRaw, &irs) != nil {
				return nil, invalid("params.inputResponses must be an object")
			}
			if resp, ok := irs[inputKeyConfirm]; ok {
				var er struct {
					Action  string         `json:"action"`
					Content map[string]any `json:"content"`
				}
				if json.Unmarshal(resp, &er) != nil {
					return nil, invalid("params.inputResponses.%s is not an elicitation result", inputKeyConfirm)
				}
				switch er.Action {
				case "accept", "decline", "cancel":
					in.Action, in.Content, in.Accepted = er.Action, er.Content, er.Action == "accept"
				default:
					return nil, invalid("params.inputResponses.%s.action must be accept, decline or cancel", inputKeyConfirm)
				}
			}
		}
	}

	res := h.b.CallTool(ctx, c, name, args, in)
	if res.input != nil {
		return h.inputRequired(res.input, hasElicit, principal, name, digest)
	}
	return h.completeTool(res), nil
}

func (h *Handler) inputRequired(ir *inputRequest, hasElicit bool, principal, tool, digest string) (map[string]any, *rpcError) {
	if !hasElicit {
		return h.completeTool(ErrorResult("This action needs the user's confirmation, but the client did not declare the elicitation capability. Review and apply the change another way.")), nil
	}
	if h.o.Signer == nil {
		return h.completeTool(ErrorResult("This server cannot issue confirmations right now.")), nil
	}
	st := ir.state
	st.Principal, st.Tool, st.ArgsDigest = principal, tool, digest
	tok, err := h.o.Signer.Seal(st)
	if err != nil {
		return nil, rpcErr(http.StatusInternalServerError, CodeInternalError, "internal error")
	}
	schema := ir.schema
	if len(schema) == 0 {
		schema = json.RawMessage(`{"type":"object","properties":{"confirm":{"type":"boolean","title":"Confirm"}},"required":["confirm"]}`)
	}
	res := h.base(resultInputRequired)
	res["inputRequests"] = map[string]any{
		inputKeyConfirm: map[string]any{
			"method": elicitationMethod,
			"params": map[string]any{"mode": "form", "message": ir.message, "requestedSchema": schema},
		},
	}
	res["requestState"] = tok
	return res, nil
}

func (h *Handler) completeTool(tr ToolResult) map[string]any {
	res := h.base(resultComplete)
	content := tr.Content
	if tr.Structured != nil {
		res["structuredContent"] = tr.Structured
		if len(content) == 0 {
			b, err := json.Marshal(tr.Structured)
			if err != nil {
				return h.completeTool(ErrorResult("internal error: result could not be encoded"))
			}
			content = []Content{Text(string(b))}
		}
	}
	res["content"] = nonNil(content)
	res["isError"] = tr.IsError
	return res
}

func (h *Handler) resourcesRead(ctx context.Context, c Caller, uri string) (map[string]any, *rpcError) {
	cs, err := h.b.ReadResource(ctx, c, uri)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrInvalidParams) {
			return nil, rpcErr(http.StatusOK, CodeInvalidParams, "%s", err.Error())
		}
		return nil, rpcErr(http.StatusInternalServerError, CodeInternalError, "internal error")
	}
	res := h.base(resultComplete)
	res["contents"] = nonNil(cs)
	res["ttlMs"] = int64(0)
	res["cacheScope"] = cacheScopePrivate
	return res, nil
}

func (h *Handler) promptsGet(ctx context.Context, c Caller, m *message, name string) (map[string]any, *rpcError) {
	var args map[string]string
	if a, ok := m.params["arguments"]; ok {
		if json.Unmarshal(a, &args) != nil {
			return nil, rpcErr(http.StatusOK, CodeInvalidParams, "params.arguments must be an object of strings")
		}
	}
	pr, err := h.b.GetPrompt(ctx, c, name, args)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrInvalidParams) {
			return nil, rpcErr(http.StatusOK, CodeInvalidParams, "%s", err.Error())
		}
		return nil, rpcErr(http.StatusInternalServerError, CodeInternalError, "internal error")
	}
	res := h.base(resultComplete)
	if pr.Description != "" {
		res["description"] = pr.Description
	}
	res["messages"] = nonNil(pr.Messages)
	return res, nil
}
