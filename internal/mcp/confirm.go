package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/mcp/proto"
	"flintwall.org/flintwall/internal/schema"
)

// A change that reaches the box asks the user first (A-5605). The first call answers input_required, with
// what is about to happen in words: the rows, the impact, the warnings being accepted. The client asks
// the user, and calls again with the answer and the sealed state. The retry acts only when the state
// opened (the protocol layer checks its seal, expiry, principal, tool and arguments, and that it was not
// used before), the user accepted with confirm ticked, and what is being confirmed is still what was
// shown: the context bound into the state is a digest of it (the candidate's digest and the running
// revision for a commit), worked out again on the retry. The commit and the rollback the retry makes carry
// the digest and revision (expect-digest, expect-revision), and the engine compares them again inside the
// commit under its own locks, so a change landing between the retry's check and the apply is refused too
// (A-5720, MCP-6). The digest and revision are the preview report's own, which the engine reads in the
// same step as the preview. A client that cannot ask gets an error result
// and nothing is applied: the change stays staged for the user to review and commit in the web UI.

// confirmation is one confirmed act.
type confirmation struct {
	// message is shown to the user.
	message string
	// context is a digest of what is being confirmed, worked out the same way on the first call and
	// the retry.
	context string
	// run does it.
	run func() proto.ToolResult
	// noElicitation answers a client that cannot ask the user.
	noElicitation func() proto.ToolResult
}

func (b *Backend) confirm(in *proto.InputState, c confirmation) proto.ToolResult {
	if in == nil || in.State == nil {
		if in == nil || !in.HasElicitation {
			return c.noElicitation()
		}
		return proto.NeedInput(c.message, nil, proto.State{Context: c.context})
	}
	if !in.Accepted || in.Content["confirm"] != true {
		how := "declined"
		if in.Action == "cancel" {
			how = "cancelled"
		} else if in.Accepted {
			how = "accepted without ticking confirm"
		}
		return outcome("not-confirmed", "The user "+how+": nothing was done. Anything staged is still staged.")
	}
	if in.State.Context != c.context {
		return outcome("changed", "What was confirmed has changed since the user saw it (the candidate, or the running configuration, is not what it was): nothing was done. Call the tool again to show the user what it is now.")
	}
	if beforeRun != nil {
		beforeRun()
	}
	return c.run()
}

// beforeRun is a test's hook between the retry's check and the act, the window the engine's own
// comparison closes (A-5720). Nil outside tests.
var beforeRun func()

func outcome(what, text string) proto.ToolResult {
	return proto.ToolResult{Content: []proto.Content{proto.Text(text)}, Structured: map[string]any{"applied": false, "outcome": what}, IsError: true}
}

// needsUser is the answer to a client that cannot ask the user: nothing applied, and where to finish.
func needsUser(text string, extra map[string]any) proto.ToolResult {
	st := map[string]any{"applied": false, "outcome": "needs-user", "reason": "the client did not declare the elicitation capability"}
	for k, v := range extra {
		st[k] = v
	}
	return proto.ToolResult{Content: []proto.Content{proto.Text(text)}, Structured: st, IsError: true}
}

func digest(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s|", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// candidateDigest is the candidate's own digest, which changes when its staged changes do and only then.
func (b *Backend) candidateDigest(ctx context.Context, a commit.Actor, id string) (string, *proto.ToolResult) {
	rep := b.do(ctx, a, req{method: "GET", path: escapePath("/candidate", id)})
	if !rep.ok() {
		r := result(rep)
		return "", &r
	}
	d, _ := rep.object()["digest"].(string)
	return d, nil
}

// reportSummary is a commit report in words, for the user: every row it changes (the first fifty), the
// impact, and the warnings being accepted.
func reportSummary(rep map[string]any, ack []string) string {
	var b strings.Builder
	rows, _ := rep["rows"].([]any)
	fmt.Fprintf(&b, "%d row(s) change", len(rows))
	if imp, _ := rep["impact"].(map[string]any); imp != nil {
		fmt.Fprintf(&b, "; the most it disturbs is %v (live, peer, flap, restart, recreate, from least)", imp["max"])
	}
	b.WriteString(":\n")
	for i, raw := range rows {
		if i == 50 {
			fmt.Fprintf(&b, "... and %d more: see fw_diff\n", len(rows)-50)
			break
		}
		r, _ := raw.(map[string]any)
		name, _ := r["name"].(string)
		if name == "" {
			name, _ = r["id"].(string)
		}
		fmt.Fprintf(&b, "- %v %v %s (%v)", r["op"], r["path"], name, r["impact"])
		if w, _ := r["withheld"].(bool); w {
			b.WriteString(", not readable by this token")
		}
		b.WriteString("\n")
		fields, _ := r["fields"].([]any)
		for j, fr := range fields {
			if j == 8 {
				fmt.Fprintf(&b, "    ... %d more fields\n", len(fields)-8)
				break
			}
			f, _ := fr.(map[string]any)
			fmt.Fprintf(&b, "    %v: %s -> %s\n", f["name"], shown(f["old"]), shown(f["new"]))
		}
	}
	if w, ok := rep["withheld"]; ok {
		fmt.Fprintf(&b, "%v more change(s) this token may not read.\n", w)
	}
	var warns []string
	probs, _ := rep["problems"].([]any)
	for _, raw := range probs {
		p, _ := raw.(map[string]any)
		if p["severity"] != string(schema.SevWarning) {
			continue
		}
		if s, _ := p["standing"].(bool); s {
			continue
		}
		warns = append(warns, fmt.Sprintf("- %v %v: %v", p["code"], p["path"], p["message"]))
	}
	if len(warns) > 0 {
		b.WriteString("\nWarnings this accepts:\n" + strings.Join(warns, "\n") + "\n")
	} else if len(ack) > 0 {
		b.WriteString("\nAcknowledging: " + strings.Join(ack, ", ") + "\n")
	}
	return b.String()
}

func shown(v any) string {
	if v == nil {
		return "(unset)"
	}
	data, err := json.Marshal(v)
	if err != nil {
		return "?"
	}
	return clip(string(data), 80)
}

func (b *Backend) delete(ctx context.Context, a commit.Actor, args json.RawMessage, in *proto.InputState) proto.ToolResult {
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
	o, r := b.object(p.Path)
	if r != nil {
		return *r
	}
	if r := required("selector", p.Selector); r != nil {
		return *r
	}
	run := func() proto.ToolResult {
		return result(b.do(ctx, a, req{method: "DELETE", path: escapePath(o.Path, p.Selector), candidate: p.Candidate}))
	}
	if in == nil || !in.HasElicitation {
		// Removing a row only stages it: nothing reaches the box until a commit, and that is where a
		// client that cannot ask stops.
		return run()
	}
	d, fail := b.candidateDigest(ctx, a, p.Candidate)
	if fail != nil {
		return *fail
	}
	return b.confirm(in, confirmation{
		message: fmt.Sprintf("Stage removing %s %s (%s) in candidate %s? Nothing changes on the box until the candidate is committed.", o.Path, p.Selector, o.Title, p.Candidate),
		context: digest("delete", d),
		run:     run,
	})
}

// commitArgs are fw_commit's arguments, as REST's commit takes them.
type commitArgs struct {
	Candidate   string   `json:"candidate"`
	Message     string   `json:"message,omitempty"`
	Acknowledge []string `json:"acknowledge,omitempty"`
	DryRun      bool     `json:"dry-run,omitempty"`
	MaxImpact   string   `json:"max-impact,omitempty"`
	Confirm     string   `json:"confirm,omitempty"`
}

// expect is what the user was shown, which the engine compares again inside the commit (A-5720).
type expect struct {
	digest   string
	revision int
}

func (c commitArgs) body(dryRun bool, x *expect) map[string]any {
	m := map[string]any{}
	if x != nil {
		m["expect-digest"] = x.digest
		m["expect-revision"] = x.revision
	}
	if c.Message != "" {
		m["message"] = c.Message
	}
	if len(c.Acknowledge) > 0 {
		m["acknowledge"] = c.Acknowledge
	}
	if c.MaxImpact != "" {
		m["max-impact"] = c.MaxImpact
	}
	if dryRun {
		m["dry-run"] = true
	} else if c.Confirm != "" {
		m["confirm"] = c.Confirm
	}
	return m
}

// expectOf is the candidate digest and running revision a commit's report was made from.
func expectOf(rep map[string]any) (expect, bool) {
	latest, ok := revisionOf(rep)
	d, _ := rep["digest"].(string)
	return expect{digest: d, revision: latest}, ok && d != ""
}

// revisionOf is the running revision a report was made from.
func revisionOf(rep map[string]any) (int, bool) {
	n, _ := rep["latest"].(json.Number)
	latest, err := n.Int64()
	return int(latest), err == nil
}

func (b *Backend) commit(ctx context.Context, a commit.Actor, args json.RawMessage, in *proto.InputState) proto.ToolResult {
	var p commitArgs
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	if r := required("candidate", p.Candidate); r != nil {
		return *r
	}
	send := func(dry bool, x *expect) reply {
		return b.do(ctx, a, req{method: "POST", path: "/commit", candidate: p.Candidate, body: p.body(dry, x)})
	}
	if p.DryRun {
		return result(send(true, nil))
	}
	// The preview is the commit pipeline itself, stopped before it applies: what the user is shown is
	// what the box would do.
	preview := send(true, nil)
	if !preview.ok() {
		return result(preview)
	}
	rep := preview.object()
	if s, _ := rep["status"].(string); s != commit.StatusOK {
		// Nothing to commit (no-change) is an answer, not something to confirm.
		return result(preview)
	}
	// The digest and the revision the preview was made from, read by the engine in the same step as the
	// preview itself, so they describe exactly what the user is shown (A-5720).
	x, ok := expectOf(rep)
	if !ok {
		return outcome("changed", "The preview did not say which candidate and revision it was made from: nothing was done. Call the tool again.")
	}
	d := x.digest
	ack := append([]string(nil), p.Acknowledge...)
	sort.Strings(ack)
	msg := fmt.Sprintf("Commit candidate %s to the box?\n\n%s", p.Candidate, reportSummary(rep, ack))
	if p.Message != "" {
		msg += "\nMessage: " + p.Message
	}
	if p.Confirm != "" {
		msg += fmt.Sprintf("\nIt rolls back by itself after %s unless the commit is confirmed.", p.Confirm)
	}
	return b.confirm(in, confirmation{
		message: msg,
		context: digest("commit", d, fmt.Sprint(x.revision)),
		// The retry's preview matched what was confirmed (the context above), and the commit carries it,
		// so a change landing after that check is refused by the engine inside the commit (A-5720).
		run: func() proto.ToolResult { return result(send(false, &x)) },
		noElicitation: func() proto.ToolResult {
			return needsUser(fmt.Sprintf("Committing needs the user's confirmation, and this client cannot ask for it. Nothing was committed: the change stays staged in candidate %s. Ask the user to review the pending changes and commit them in the web UI.", p.Candidate),
				map[string]any{"candidate": p.Candidate, "preview": rep})
		},
	})
}

func (b *Backend) rollback(ctx context.Context, a commit.Actor, args json.RawMessage, in *proto.InputState) proto.ToolResult {
	var p struct {
		To          *int     `json:"to,omitempty"`
		Session     string   `json:"session,omitempty"`
		Message     string   `json:"message,omitempty"`
		Acknowledge []string `json:"acknowledge,omitempty"`
		DryRun      bool     `json:"dry-run,omitempty"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	send := func(dry bool, expectRev *int) reply {
		body := map[string]any{}
		if expectRev != nil {
			body["expect-revision"] = *expectRev
		}
		if p.To != nil {
			body["to"] = *p.To
		}
		if p.Session != "" {
			body["session"] = p.Session
		}
		if p.Message != "" {
			body["message"] = p.Message
		}
		if len(p.Acknowledge) > 0 {
			body["acknowledge"] = p.Acknowledge
		}
		if dry {
			body["dry-run"] = true
		}
		return b.do(ctx, a, req{method: "POST", path: "/rollback", body: body})
	}
	if p.DryRun {
		return result(send(true, nil))
	}
	preview := send(true, nil)
	if !preview.ok() {
		return result(preview)
	}
	rep := preview.object()
	if s, _ := rep["status"].(string); s != commit.StatusOK {
		return result(preview)
	}
	latest, ok := revisionOf(rep)
	if !ok {
		return outcome("changed", "The preview did not say which revision it was made from: nothing was done. Call the tool again.")
	}
	target := "what ran before session " + p.Session
	if p.To != nil {
		target = fmt.Sprintf("revision %d", *p.To)
	}
	return b.confirm(in, confirmation{
		message: fmt.Sprintf("Roll the box back to %s? This is a new commit.\n\n%s", target, reportSummary(rep, p.Acknowledge)),
		context: digest("rollback", fmt.Sprint(latest)),
		// The rollback carries the revision confirmed, which the engine compares under the commit lock (A-5720).
		run: func() proto.ToolResult { return result(send(false, &latest)) },
		noElicitation: func() proto.ToolResult {
			return needsUser("A rollback needs the user's confirmation, and this client cannot ask for it. Nothing was rolled back: ask the user to roll back from the web UI or the CLI.", map[string]any{"preview": rep})
		},
	})
}

func (b *Backend) safeMode(ctx context.Context, a commit.Actor, args json.RawMessage, in *proto.InputState) proto.ToolResult {
	var p struct {
		Action  string `json:"action"`
		Timeout string `json:"timeout"`
	}
	if r := decodeArgs(args, &p); r != nil {
		return *r
	}
	if r := required("action", p.Action); r != nil {
		return *r
	}
	if p.Action == "heartbeat" {
		return result(b.do(ctx, a, req{method: "POST", path: "/safe-mode/heartbeat"}))
	}
	body := map[string]any{"action": p.Action}
	if p.Timeout != "" {
		body["timeout"] = p.Timeout
	}
	run := func() proto.ToolResult {
		return result(b.do(ctx, a, req{method: "POST", path: "/safe-mode", body: body}))
	}
	words := map[string]string{
		"on":       "Turn safe mode on? Every commit made while it is on is rolled back unless it is kept alive and then turned off.",
		"off":      "Turn safe mode off, keeping everything committed while it was on?",
		"discard":  "Discard safe mode? Every commit made while it was on is rolled back now.",
		"takeover": "Take over safe mode from whoever holds it? It is then kept alive by this caller.",
	}
	msg, known := words[p.Action]
	if !known {
		// The REST API refuses a word it does not know, with its own code.
		return run()
	}
	if p.Timeout != "" {
		msg += " Timeout: " + p.Timeout + "."
	}
	// What is being confirmed includes who holds safe mode now and since when.
	// The deadline moves as the guard is kept alive, so only who holds it and what it holds are bound.
	st := b.do(ctx, a, req{method: http.MethodGet, path: "/safe-mode"})
	holder := "none"
	if g, _ := st.object()["safe-mode"].(map[string]any); g != nil {
		holder = fmt.Sprint(g["owner"], "|", g["session"], "|", g["since"], "|", g["checkpoint"], "|", g["commits"])
	}
	return b.confirm(in, confirmation{
		message: msg,
		context: digest("safe-mode", holder),
		run:     run,
		noElicitation: func() proto.ToolResult {
			return needsUser("Safe mode changes need the user's confirmation, and this client cannot ask for it. Nothing was changed: ask the user to do it in the web UI.", nil)
		},
	})
}
