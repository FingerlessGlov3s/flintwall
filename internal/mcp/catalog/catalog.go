// Package catalog is the MCP endpoint's tool set, as data: every tool's definition, the permission
// that shows it, whether it asks the user to confirm, and the REST routes it is served by. It holds no
// copy of the API. Tool definitions are built from the live schema registry, and each tool runs the
// REST route it names, in the process, so a new object, field or action reaches MCP with no change
// here (A-5603). A REST route no tool serves is on Excluded with its reason, and a test holds every
// route in the OpenAPI document to one or the other (A-5604).
//
// It knows nothing of the engine or HTTP, so the docs generator can read it too.
package catalog

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/mcp/proto"
	"flintwall.org/flintwall/internal/schema"
)

// Permission words a tool needs to be listed (the core's own permission names).
const (
	PermRead     = "read"
	PermWrite    = "write"
	PermCommit   = "commit"
	PermRollback = "rollback"
	PermSafeMode = "safe-mode"
)

// When a tool asks the user to confirm before it acts.
const (
	ConfirmNever = ""
	// ConfirmAlways: every call that would act asks (fw_delete).
	ConfirmAlways = "always"
	// ConfirmUnlessDryRun: a dry run runs at once, anything else asks (fw_commit, fw_rollback).
	ConfirmUnlessDryRun = "unless-dry-run"
	// ConfirmByAction: asks for the actions that disrupt or destroy, from each action's declared impact.
	ConfirmByAction = "by-action"
	// ConfirmChanging: asks for anything but a heartbeat (fw_safe_mode).
	ConfirmChanging = "changing"
)

// Route is one REST operation: a method and the path as the OpenAPI document writes it. Object routes
// are written with {object} for any object path.
type Route struct {
	Method string
	Path   string
}

func (r Route) String() string { return r.Method + " " + r.Path }

// Spec is one tool.
type Spec struct {
	Tool    proto.Tool
	Perm    string
	Confirm string
	Routes  []Route
}

// The generic object routes, as Routes write them.
const (
	ObjBase      = "/rest/{object}"
	ObjRow       = "/rest/{object}/{selector}"
	ObjStatus    = "/rest/{object}/status"
	ObjRowStatus = "/rest/{object}/{selector}/status"
	ObjMove      = "/rest/{object}/{selector}/move"
	ObjAction    = "/rest/{object}/action/{action}"
	ObjRowAction = "/rest/{object}/{selector}/action/{action}"
)

func obj(m string, p string) Route { return Route{m, p} }

// ---- schema pieces ----

type js = map[string]any

func str(desc string) js     { return js{"type": "string", "description": desc} }
func integer(desc string) js { return js{"type": "integer", "description": desc} }
func boolean(desc string) js { return js{"type": "boolean", "description": desc} }
func strList(desc string) js {
	return js{"type": "array", "items": js{"type": "string"}, "description": desc}
}
func enum(desc string, v ...string) js {
	return js{"type": "string", "enum": v, "description": desc}
}

var (
	candidateProp = str("The candidate handle fw_candidate_create returned. Every change is staged in a candidate, and nothing reaches the box until fw_commit.")
	pathProp      = js{"type": "string", "pattern": "^/[a-z0-9/-]+$", "description": "An object path, such as /firewall/filter. fw_schema lists them, with each one's fields, kinds and actions."}
	selectorProp  = str("A row: its permanent id, or the value of the object's key field (fw_schema names it). Leave out for a singleton.")
)

func object(props js, required ...string) json.RawMessage {
	d := js{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		d["required"] = required
	}
	b, err := json.Marshal(d)
	if err != nil {
		panic(err)
	}
	return b
}

// anyObject is the output schema of a tool that answers with a REST reply: an object, whose shape is the
// route's own in the OpenAPI document.
var anyObject = json.RawMessage(`{"type":"object"}`)

func hints(ro, destructive, idempotent bool) *proto.Annotations {
	a := &proto.Annotations{ReadOnlyHint: proto.Bool(ro), IdempotentHint: proto.Bool(idempotent), OpenWorldHint: proto.Bool(false)}
	if !ro {
		a.DestructiveHint = proto.Bool(destructive)
	}
	return a
}

// ActionStats are the registry's actions, counted for fw_action's definition.
type ActionStats struct {
	Objects, Actions, Disrupt, Destroy, ReadOnly int
}

// Actions counts the registry's actions.
func Actions(reg *schema.Registry) ActionStats {
	var s ActionStats
	for _, m := range reg.Meta() {
		if len(m.Actions) > 0 {
			s.Objects++
		}
		for _, a := range m.Actions {
			s.Actions++
			switch a.Impact {
			case schema.ImpactDisrupts:
				s.Disrupt++
			case schema.ImpactDestroys:
				s.Destroy++
			}
			if a.ReadOnly {
				s.ReadOnly++
			}
		}
	}
	return s
}

// ActionHints are the hints one action would carry as a tool of its own: fw_schema shows them beside each
// action, as fw_action is one tool for all of them.
func ActionHints(a schema.ActionMeta) proto.Annotations {
	destructive := a.Impact == schema.ImpactDisrupts || a.Impact == schema.ImpactDestroys
	return *hints(a.ReadOnly, destructive, a.ReadOnly)
}

// ActionNeedsConfirm says whether running an action asks the user first: one that disrupts traffic or a
// session, or destroys data.
func ActionNeedsConfirm(a schema.ActionMeta) bool {
	return a.Impact == schema.ImpactDisrupts || a.Impact == schema.ImpactDestroys
}

// Tools is every tool, in name order, built from reg.
func Tools(reg *schema.Registry) []Spec {
	st := Actions(reg)
	objects := len(reg.Meta())
	pagingProps := func(p js) js {
		p["limit"] = js{"type": "integer", "minimum": 1, "description": "The most rows in the answer. With it the answer is a page: send its next as after for the page that follows."}
		p["after"] = str("The next cursor of the page before.")
		return p
	}
	specs := []Spec{
		{
			Tool: proto.Tool{Name: "fw_status", Title: "Box status",
				Description: "The running revision, safe mode and a pending confirm timer, the alarms and notices, and the build and core instance. Never waits on a commit in progress.",
				InputSchema: object(js{}), OutputSchema: anyObject, Annotations: hints(true, false, true)},
			Perm: PermRead, Routes: []Route{{"GET", "/rest/status"}},
		},
		{
			Tool: proto.Tool{Name: "fw_alarms", Title: "Alarms",
				Description: "Problems that need an operator, newest first, and their counts by severity.",
				InputSchema: object(js{}), OutputSchema: anyObject, Annotations: hints(true, false, true)},
			Perm: PermRead, Routes: []Route{{"GET", "/rest/alarm"}},
		},
		{
			Tool: proto.Tool{Name: "fw_whoami", Title: "Who am I",
				Description: "This caller's own facts: the user, the API token's name, the channel and source address, and what the token may do.",
				InputSchema: object(js{}), OutputSchema: anyObject, Annotations: hints(true, false, true)},
			Perm: PermRead, Routes: []Route{{"GET", "/rest/session"}},
		},
		{
			Tool: proto.Tool{Name: "fw_schema", Title: "Schema",
				Description:  fmt.Sprintf("The live schema: with no path, the %d object paths with their titles, kinds and one line of help (search narrows them); with a path, that object's fields (type, range, default, impact class, help), status fields and actions (arguments, permissions, impact, and the hints each would carry). Read it before any change: every other tool takes the paths and field names it gives.", objects),
				InputSchema:  object(js{"path": pathProp, "search": str("Words to look for in object paths, titles and help, when no path is given.")}),
				OutputSchema: anyObject, Annotations: hints(true, false, true)},
			Perm: PermRead, Routes: []Route{{"GET", "/rest/schema"}, {"GET", "/rest/schema/{path}"}},
		},
		{
			Tool: proto.Tool{Name: "fw_get", Title: "Read configuration or status",
				Description: "Read an object: a list (paged), one row, or a singleton; from the running config, or a candidate's view with candidate. view effective adds managed and computed values with where each came from, status gives live status from the kernel and daemons, and kernel the kernel's own table where the object has one. A read-only view (fw_schema says view) lists its rows, and query filters it with the view's own words.",
				InputSchema: object(pagingProps(js{
					"path": pathProp, "selector": selectorProp, "candidate": str("Read this candidate's view instead of the running config."),
					"view":   enum("config (default), effective, status or kernel.", "config", "effective", "status", "kernel"),
					"sort":   str("A field to order by, with a leading - for the other way."),
					"fields": strList("The columns to send; the row's key is always sent."),
					"query":  js{"type": "object", "additionalProperties": js{"type": "string"}, "description": "A read-only view's filters, by name, as fw_schema lists them under query."},
				}), "path"),
				OutputSchema: anyObject, Annotations: hints(true, false, true)},
			Perm:   PermRead,
			Routes: []Route{obj("GET", ObjBase), obj("GET", ObjRow), obj("GET", ObjStatus), obj("GET", ObjRowStatus)},
		},
		{
			Tool: proto.Tool{Name: "fw_candidates", Title: "Candidates",
				Description:  "This caller's candidates, or one by its handle: its base revision, how many rows it changes, undo depth and digest.",
				InputSchema:  object(js{"candidate": str("One candidate's handle. Leave out to list them all.")}),
				OutputSchema: anyObject, Annotations: hints(true, false, true)},
			Perm: PermWrite, Routes: []Route{{"GET", "/rest/candidate"}, {"GET", "/rest/candidate/{id}"}},
		},
		{
			Tool: proto.Tool{Name: "fw_candidate_create", Title: "Start a candidate",
				Description: "Start a candidate and return its handle. Pass the handle as candidate to every tool that stages, checks or commits a change. There are no sessions: the handle is the only thing that ties the calls together.",
				InputSchema: object(js{}), OutputSchema: anyObject, Annotations: hints(false, false, false)},
			Perm: PermWrite, Routes: []Route{{"POST", "/rest/candidate"}},
		},
		{
			Tool: proto.Tool{Name: "fw_set", Title: "Stage a change",
				Description: "Stage changes to one row, or to a singleton, in a candidate: only the fields given change. replace true is a whole-form save, where fields left out go back to their defaults. Field names, types and ranges are in fw_schema; a value that breaks a rule is refused with the field and the rule.",
				InputSchema: object(js{"candidate": candidateProp, "path": pathProp, "selector": selectorProp,
					"fields":  js{"type": "object", "description": "Field names to their new values, as fw_schema types them."},
					"replace": boolean("A whole-form save: fields left out go back to their defaults.")}, "candidate", "path", "fields"),
				OutputSchema: anyObject, Annotations: hints(false, false, true)},
			Perm: PermWrite, Routes: []Route{obj("PATCH", ObjBase), obj("PUT", ObjBase), obj("PATCH", ObjRow), obj("PUT", ObjRow)},
		},
		{
			Tool: proto.Tool{Name: "fw_add", Title: "Stage a new row",
				Description: "Stage a new row in a list, in a candidate. Required fields are in fw_schema. For an ordered list (a rule list), before or after places it next to another row; by default it goes at the end.",
				InputSchema: object(js{"candidate": candidateProp, "path": pathProp,
					"fields": js{"type": "object", "description": "The new row's fields."},
					"before": str("Place it before this row (ordered lists)."), "after": str("Place it after this row (ordered lists).")}, "candidate", "path", "fields"),
				OutputSchema: anyObject, Annotations: hints(false, false, false)},
			Perm: PermWrite, Routes: []Route{obj("POST", ObjBase)},
		},
		{
			Tool: proto.Tool{Name: "fw_delete", Title: "Stage removing a row",
				Description:  "Stage removing one row, in a candidate. Refused while something refers to it. Asks the user to confirm first when the client can ask.",
				InputSchema:  object(js{"candidate": candidateProp, "path": pathProp, "selector": selectorProp}, "candidate", "path", "selector"),
				OutputSchema: anyObject, Annotations: hints(false, true, true)},
			Perm: PermWrite, Confirm: ConfirmAlways, Routes: []Route{obj("DELETE", ObjRow)},
		},
		{
			Tool: proto.Tool{Name: "fw_move", Title: "Stage a new position",
				Description: "Stage moving one row of an ordered list (a rule list) before or after another, in a candidate. Order decides which rule matches first.",
				InputSchema: object(js{"candidate": candidateProp, "path": pathProp, "selector": selectorProp,
					"before": str("Move it before this row."), "after": str("Move it after this row.")}, "candidate", "path", "selector"),
				OutputSchema: anyObject, Annotations: hints(false, false, true)},
			Perm: PermWrite, Routes: []Route{obj("POST", ObjMove)},
		},
		{
			Tool: proto.Tool{Name: "fw_action", Title: "Run an action",
				Description: fmt.Sprintf("Run an action an object declares, on a row or on the whole path: %d actions on %d objects, %d of them read-only. They are not staged: an action acts when it runs. fw_schema lists each object's actions with their help, arguments and impact; %d disrupt traffic or a session and %d destroy data, and those ask the user to confirm first. A long action answers with a job, which fw_job reads. An action that makes a file (a backup, a capture, a list) cannot hand it over here, because MCP carries no downloads: its answer says so in a note, and the user fetches the file in the web UI or the CLI.", st.Actions, st.Objects, st.ReadOnly, st.Disrupt, st.Destroy),
				InputSchema: object(js{"path": pathProp, "selector": str("The row it runs on, for an action on a row. Leave out for an action on the whole path."),
					"action": str("The action's name, as fw_schema lists it."),
					"args":   js{"type": "object", "description": "The action's arguments, by name."}}, "path", "action"),
				OutputSchema: anyObject, Annotations: hints(st.ReadOnly == st.Actions, st.Disrupt+st.Destroy > 0, false)},
			Perm: PermRead, Confirm: ConfirmByAction, Routes: []Route{obj("POST", ObjAction), obj("POST", ObjRowAction)},
		},
		{
			Tool: proto.Tool{Name: "fw_job", Title: "Jobs",
				Description: "This caller's long actions, newest first, or one by id: its state, progress, last lines and, once done, its result.",
				InputSchema: object(js{"id": str("One job's id. Leave out to list them.")}), OutputSchema: anyObject, Annotations: hints(true, false, true)},
			Perm: PermRead, Routes: []Route{{"GET", "/rest/job"}, {"GET", "/rest/job/{id}"}},
		},
		{
			Tool: proto.Tool{Name: "fw_job_cancel", Title: "Cancel a job",
				Description: "Ask a running job to stop. Only a job that says cancellable can be.",
				InputSchema: object(js{"id": str("The job's id.")}, "id"), OutputSchema: anyObject, Annotations: hints(false, true, true)},
			Perm: PermRead, Routes: []Route{{"POST", "/rest/job/{id}/cancel"}},
		},
		{
			Tool: proto.Tool{Name: "fw_discard", Title: "Discard staged changes",
				Description:  "Drop a candidate's staged changes: with no path the whole candidate goes; with a path only the changes under it, or to one row with selector.",
				InputSchema:  object(js{"candidate": candidateProp, "path": pathProp, "selector": str("With path, one row.")}, "candidate"),
				OutputSchema: anyObject, Annotations: hints(false, true, true)},
			Perm: PermWrite, Routes: []Route{{"POST", "/rest/discard"}, {"DELETE", "/rest/candidate/{id}"}},
		},
		{
			Tool: proto.Tool{Name: "fw_undo", Title: "Undo a staged change",
				Description:  "Take back the last staged change in a candidate, or with redo put back the change an undo took back. Only staged changes: after a commit, use fw_rollback.",
				InputSchema:  object(js{"candidate": candidateProp, "redo": boolean("Redo instead of undo.")}, "candidate"),
				OutputSchema: anyObject, Annotations: hints(false, false, false)},
			Perm: PermWrite, Routes: []Route{{"POST", "/rest/candidate/{id}/undo"}, {"POST", "/rest/candidate/{id}/redo"}},
		},
		{
			Tool: proto.Tool{Name: "fw_rebase", Title: "Rebase a candidate",
				Description:  "Move a candidate onto the running revision after someone else committed. Where both changed the same field, resolve says whose wins: ours (the candidate's) or theirs (the running config's).",
				InputSchema:  object(js{"candidate": candidateProp, "resolve": enum("Whose change wins a conflict.", "ours", "theirs")}, "candidate"),
				OutputSchema: anyObject, Annotations: hints(false, true, false)},
			Perm: PermWrite, Routes: []Route{{"POST", "/rest/candidate/{id}/rebase"}},
		},
		{
			Tool: proto.Tool{Name: "fw_import", Title: "Load configuration text",
				Description:  "Load configuration text, in the form fw_export gives, into a candidate. merge adds to what the candidate holds; replace (the default) makes the candidate exactly the text. Nothing is applied: review with fw_diff and commit as any change.",
				InputSchema:  object(js{"candidate": candidateProp, "text": str("The configuration, as CLI commands."), "mode": enum("replace (default) or merge.", "replace", "merge")}, "candidate", "text"),
				OutputSchema: anyObject, Annotations: hints(false, true, true)},
			Perm: PermWrite, Routes: []Route{{"POST", "/rest/import"}},
		},
		{
			Tool: proto.Tool{Name: "fw_export", Title: "Export configuration",
				Description: "The configuration as CLI commands, secrets left out: the running config, or a candidate's view, or only what is under a path.",
				InputSchema: object(js{"path": pathProp, "candidate": str("Export this candidate's view instead of the running config."), "verbose": boolean("Show every field, defaults too.")}),
				Annotations: hints(true, false, true)},
			Perm: PermRead, Routes: []Route{{"GET", "/rest/export"}},
		},
		{
			Tool: proto.Tool{Name: "fw_diff", Title: "Pending changes",
				Description:  "What committing a candidate would change: each row added, changed or removed, its fields' old and new values and the impact class of each, and any conflict with a commit made since. With from, the difference between that revision and the candidate (or the running config).",
				InputSchema:  object(js{"candidate": candidateProp, "from": integer("A revision to compare against instead of the running config.")}),
				OutputSchema: anyObject, Annotations: hints(true, false, true)},
			Perm: PermWrite, Routes: []Route{{"GET", "/rest/diff"}},
		},
		{
			Tool: proto.Tool{Name: "fw_validate", Title: "Check a candidate",
				Description: "Check a candidate as a whole, as a commit would, and apply nothing: required fields, the rules between fields and objects, and the plan with its impact. Warnings listed here must be acknowledged, after asking the user, for a commit to go ahead.",
				InputSchema: object(js{"candidate": candidateProp}, "candidate"), OutputSchema: anyObject, Annotations: hints(true, false, true)},
			Perm: PermCommit, Routes: []Route{{"GET", "/rest/validate"}},
		},
		{
			Tool: proto.Tool{Name: "fw_commit", Title: "Commit a candidate",
				Description: "Validate, apply and verify a candidate. dry-run stops before apply and is the way to preview. A real commit always asks the user to confirm, showing the changes, their impact and the warnings being acknowledged; a client that cannot ask leaves the change staged for the user to review and commit in the web UI. max-impact refuses a commit that would disturb more than a class (live, peer, flap, restart, recreate), and confirm starts a timer after which the box rolls back unless fw_commit_confirm is called.",
				InputSchema: object(js{"candidate": candidateProp, "message": str("What the change is for, kept in the history."),
					"acknowledge": strList("The codes of warnings the user has accepted, such as W-FW-01."),
					"dry-run":     boolean("Check and plan only; apply nothing."),
					"max-impact":  enum("Refuse a commit that would disturb more than this.", "live", "peer", "flap", "restart", "recreate"),
					"confirm":     str("A confirm timer, such as 5m: the box rolls back unless fw_commit_confirm is called in time.")}, "candidate"),
				OutputSchema: anyObject, Annotations: hints(false, true, false)},
			Perm: PermCommit, Confirm: ConfirmUnlessDryRun, Routes: []Route{{"POST", "/rest/commit"}},
		},
		{
			Tool: proto.Tool{Name: "fw_commit_confirm", Title: "Keep a timed commit",
				Description: "Accept a commit made with a confirm timer, so it is not rolled back. Only once the box has been checked and still answers.",
				InputSchema: object(js{}), OutputSchema: anyObject, Annotations: hints(false, false, true)},
			Perm: PermCommit, Routes: []Route{{"POST", "/rest/commit/confirm"}},
		},
		{
			Tool: proto.Tool{Name: "fw_rollback", Title: "Roll back",
				Description: "A new commit with an earlier revision's content (to), or with what ran before a session's first commit (session). dry-run previews it. A real rollback always asks the user to confirm.",
				InputSchema: object(js{"to": integer("The revision to go back to."), "session": str("Undo every commit this session made."),
					"message": str("Why, kept in the history."), "acknowledge": strList("The codes of warnings the user has accepted."),
					"dry-run": boolean("Preview only.")}),
				OutputSchema: anyObject, Annotations: hints(false, true, false)},
			Perm: PermRollback, Confirm: ConfirmUnlessDryRun, Routes: []Route{{"POST", "/rest/rollback"}},
		},
		{
			Tool: proto.Tool{Name: "fw_safe_mode", Title: "Safe mode",
				Description:  "Safe mode holds every commit made while it is on, and rolls them all back unless the holder keeps it alive. on starts it (with a timeout), off keeps what was committed, discard rolls it all back, takeover moves it to this caller, heartbeat keeps it alive. Everything but heartbeat asks the user to confirm first. fw_status shows who holds it.",
				InputSchema:  object(js{"action": enum("What to do.", "on", "off", "discard", "takeover", "heartbeat"), "timeout": str("With on: how long without a heartbeat before it rolls back, such as 5m.")}, "action"),
				OutputSchema: anyObject, Annotations: hints(false, true, false)},
			Perm: PermSafeMode, Confirm: ConfirmChanging, Routes: []Route{{"POST", "/rest/safe-mode"}, {"POST", "/rest/safe-mode/heartbeat"}},
		},
		{
			Tool: proto.Tool{Name: "fw_history", Title: "Commit history",
				Description: "The commits, newest first (paged; session narrows to one session's), or one revision with its diff (rev), or the difference between two revisions (from and to), or a check of the hash chains (verify).",
				InputSchema: object(js{"rev": integer("One revision."), "from": integer("With to: compare two revisions."), "to": integer("With from: compare two revisions."),
					"session": str("Only this session's commits."), "verify": boolean("Check the commit and audit hash chains."),
					"limit": js{"type": "integer", "minimum": 1, "description": "The most commits in the answer."}, "after": integer("The revision the last page ended at.")}),
				OutputSchema: anyObject, Annotations: hints(true, false, true)},
			Perm: PermRead, Routes: []Route{{"GET", "/rest/history"}, {"GET", "/rest/history/{rev}"}, {"GET", "/rest/history/diff"}, {"GET", "/rest/history/verify"}},
		},
		{
			Tool: proto.Tool{Name: "fw_audit", Title: "Audit log",
				Description: "The audit log: who did what, from where, by which channel and token, filtered and paged; or verify, a check of its hash chain.",
				InputSchema: object(js{"verify": boolean("Check the audit chain."),
					"limit": js{"type": "integer", "minimum": 1, "description": "The most entries in the answer."}, "after": integer("The sequence number the last page ended at."),
					"user": str("Only this user's."), "event": str("Only this event."), "path": str("Only under this object path."),
					"result": str("Only this result, such as success or refused."), "via": str("Only this channel: console, cli, web, api or system."),
					"from": str("From this time (RFC 3339)."), "to": str("Up to this time (RFC 3339).")}),
				OutputSchema: anyObject, Annotations: hints(true, false, true)},
			Perm: PermRead, Routes: []Route{{"GET", "/rest/audit"}, {"GET", "/rest/audit/verify"}},
		},
		{
			Tool: proto.Tool{Name: "fw_traffic", Title: "Traffic history",
				Description:  "One interface's traffic over time, from the box's own store: average and peak bit/s each way. The row must be in the running config under path.",
				InputSchema:  object(js{"path": pathProp, "name": str("The interface's name."), "range": enum("How far back.", "1h", "24h", "7d", "30d")}, "path", "name", "range"),
				OutputSchema: anyObject, Annotations: hints(true, false, true)},
			Perm: PermRead, Routes: []Route{{"GET", "/rest/metrics/traffic"}},
		},
	}
	sort.Slice(specs, func(i, j int) bool { return specs[i].Tool.Name < specs[j].Tool.Name })
	return specs
}

// Excluded are the REST operations no tool serves, each with the reason. Every operation in the OpenAPI
// document is served by a tool or is here, and nothing here is missing from the document (A-5604).
var Excluded = map[string]string{
	"GET /rest/openapi.json":             "The REST API's own description for REST clients; tools/list and fw_schema describe this endpoint.",
	"GET /rest/codes":                    "Served as the flintwall://docs/codes resource.",
	"GET /rest/safe-mode":                "fw_status carries the same facts: who holds safe mode, and a pending confirm timer.",
	"GET /rest/events":                   "A WebSocket of pushed events; this endpoint is stateless and holds nothing open. Poll fw_status and fw_alarms.",
	"GET /rest/terminal":                 "A terminal over a WebSocket, for a web session only.",
	"POST /rest/system/shell/open":       "A root shell takes over the connection, and the shell permission is never given to a token.",
	"POST /rest/session":                 "A token makes no sessions: each request stands alone.",
	"DELETE /rest/session":               "A token makes no sessions: each request stands alone.",
	"PATCH /rest/session":                "A session's own commit mode; a token has no session, and every change here is staged.",
	"POST /rest/session/second-factor":   "A second factor belongs to a person's login, not a token.",
	"GET /rest/session/watch":            "Held open until a session ends; a token has no session.",
	"GET /rest/session/attach":           "Holds safe mode alive while a connection stays open; this endpoint holds nothing open. Use fw_safe_mode heartbeat.",
	"DELETE /rest/job/{id}":              "Housekeeping of a finished job, which expires by itself.",
	"GET /rest/job/{id}/watch":           "Held open until a job ends; poll fw_job instead.",
	"POST /rest/stream/{name}/interrupt": "Stops a streamed run; this endpoint does not stream.",
	"GET /rest/download/{ticket}":        "A file, streamed as bytes to the session that asked for it.",
	"POST /rest/export":                  "An export with secrets sealed under a passphrase: a backup for a person to keep, not for an assistant.",
	"PATCH /rest/managed/{path}":         "The managed layer is written by its owner, an addon or a subsystem, not by an operator's token.",
	"POST /rest/managed/{path}":          "The managed layer is written by its owner, an addon or a subsystem, not by an operator's token.",
	"DELETE /rest/managed/{path}":        "The managed layer is written by its owner, an addon or a subsystem, not by an operator's token.",
}

// ToolForRoute names the tool that serves a REST operation from the OpenAPI document, or the reason it is
// excluded. Both empty means neither: a route that has been added with no tool and no reason.
func ToolForRoute(reg *schema.Registry, specs []Spec, method, path string) (tool, reason string) {
	key := method + " " + path
	if r, ok := Excluded[key]; ok {
		return "", r
	}
	want := Route{method, path}
	if g, ok := GenericRoute(reg, method, path); ok {
		want = g
	}
	for _, s := range specs {
		for _, r := range s.Routes {
			if r == want {
				return s.Tool.Name, ""
			}
		}
	}
	return "", ""
}

// GenericRoute writes an object's route in the generic form the tools name, such as
// /rest/firewall/filter/{selector} as /rest/{object}/{selector}.
func GenericRoute(reg *schema.Registry, method, path string) (Route, bool) {
	rest, ok := strings.CutPrefix(path, "/rest/")
	if !ok {
		return Route{}, false
	}
	o, tail := reg.Match(strings.Split(rest, "/"))
	if o == nil {
		return Route{}, false
	}
	var g string
	switch t := strings.Join(tail, "/"); {
	case t == "":
		g = ObjBase
	case t == "{selector}":
		g = ObjRow
	case t == "status":
		g = ObjStatus
	case t == "{selector}/status":
		g = ObjRowStatus
	case t == "{selector}/move":
		g = ObjMove
	case len(tail) == 2 && tail[0] == "action":
		g = ObjAction
	case len(tail) == 3 && tail[0] == "{selector}" && tail[1] == "action":
		g = ObjRowAction
	default:
		return Route{}, false
	}
	return Route{method, g}, true
}

// Visible is the tools a caller holding perms may ever use, in name order: a tool whose permission the
// caller lacks is not listed at all.
func Visible(specs []Spec, can func(perm string) bool) []Spec {
	var out []Spec
	for _, s := range specs {
		if can(s.Perm) {
			out = append(out, s)
		}
	}
	return out
}

func unmarshal(raw json.RawMessage, v any) error { return json.Unmarshal(raw, v) }
