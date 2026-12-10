package api

import (
	"fmt"
	"strings"

	"flintwall.org/flintwall/internal/paging"
	"flintwall.org/flintwall/internal/schema"
)

type doc = map[string]any

// BuildOpenAPI generates the OpenAPI 3.1 document from the schema, served at
// /rest/openapi.json. Being generated, it can't disagree with the binary (R-43).
// Each operation that changes something carries an example, and T-SCHEMA-4 runs those
// examples against the box.
func BuildOpenAPI(reg *schema.Registry) doc { return BuildOpenAPIFor(reg, "") }

// BuildOpenAPIFor is BuildOpenAPI for a build: the document's version is the image's, so a client that
// cached the document knows it is out of date when the box is updated.
func BuildOpenAPIFor(reg *schema.Registry, build string) doc {
	if build == "" {
		build = "1"
	}
	paths := doc{}
	schemas := doc{
		"Problem": doc{"type": "object", "description": "RFC 9457 problem details, with the path, field and rule.",
			"properties": doc{
				"type": doc{"type": "string"}, "title": doc{"type": "string"}, "status": doc{"type": "integer"}, "detail": doc{"type": "string"},
				"path": doc{"type": "string"}, "field": doc{"type": "string"}, "rule": doc{"type": "string"},
				"problems": doc{"type": "array", "items": doc{"type": "object"}},
			}},
		"Report": doc{"type": "object", "description": "The result of the commit pipeline. A dry run and a commit return the same fields.",
			"properties": doc{
				"status":  doc{"type": "string", "description": "applied, rejected, needs-ack, no-change, failed, reverted or revert-failed."},
				"dry-run": doc{"type": "boolean"}, "latest": doc{"type": "integer"}, "rev": doc{"type": "integer"},
				"digest":   doc{"type": "string", "description": "The candidate's digest the report was made from: send it back as expect-digest."},
				"rows":     doc{"type": "array", "items": doc{"type": "object"}, "description": "Each row the commit changes, with its fields and their impact."},
				"problems": doc{"type": "array", "items": refTo("Problem")},
				"plan":     doc{"type": "array", "items": doc{"type": "object"}},
				"impact":   doc{"type": "object"},
			}},
		"SessionInfo": doc{"type": "object", "description": "A session: who, from where, since when.", "properties": doc{
			"id": doc{"type": "string"}, "user": doc{"type": "string"}, "group": doc{"type": "string"}, "via": doc{"type": "string", "description": "console, cli, web, api or system."},
			"source": doc{"type": "string", "description": "The address it came from."}, "started": doc{"type": "string", "format": "date-time"},
			"last-active": doc{"type": "string", "format": "date-time"}, "interactive": doc{"type": "boolean"},
			"commit-mode": doc{"type": "string", "enum": []string{"staged", "auto"}}, "second-factor": doc{"type": "string"}}},
		"CandidateInfo": doc{"type": "object", "description": "A candidate: a set of staged changes.", "properties": doc{
			"id": doc{"type": "string"}, "owner": doc{"type": "string"}, "base": doc{"type": "integer", "description": "The revision it was made on."},
			"created": doc{"type": "string", "format": "date-time"}, "touched": doc{"type": "string", "format": "date-time"},
			"pending": doc{"type": "integer", "description": "How many rows it changes."}, "undo": doc{"type": "integer"}, "redo": doc{"type": "integer"},
			"digest": doc{"type": "string", "description": "Changes when the staged changes do, and only then."}}},
		"DiffInfo": doc{"type": "object", "description": "What committing a candidate would change.", "properties": doc{
			"candidate": doc{"type": "string"}, "base": doc{"type": "integer"}, "latest": doc{"type": "integer"}, "pending": doc{"type": "integer"},
			"rows": doc{"type": "array", "items": doc{"type": "object"}}, "conflicts": doc{"type": "array", "items": doc{"type": "object"}}}},
		"AlarmInfo": doc{"type": "object", "description": "A problem that needs an operator.", "properties": doc{
			"kind": doc{"type": "string"}, "time": doc{"type": "string", "format": "date-time"}, "changed": doc{"type": "string", "format": "date-time"},
			"detail": doc{"type": "string"}, "severity": doc{"type": "string", "enum": []string{"info", "warning", "error", "critical"}}}},
		"StatusInfo": doc{"type": "object", "description": "The running revision, the guards, the alarms and what build and core this is.", "properties": doc{
			"running": doc{"type": "integer"}, "head": doc{"type": "integer"}, "in-flight": doc{"type": "integer"},
			"safe-mode": doc{"type": "object"}, "confirm": doc{"type": "object"}, "alarms": doc{"type": "array", "items": refTo("AlarmInfo")},
			"notices":  doc{"type": "array", "items": doc{"type": "object"}},
			"build":    doc{"type": "string", "description": "The image's version."},
			"instance": doc{"type": "string", "description": "Made when the core starts: a different one means it restarted, and nothing kept from the old one is true."}}},
		"Page": doc{"type": "object", "description": "A list's answer. A list that is whole says more false; one cut into pages says more true and gives next, the cursor to send as after to read the page that follows. total is how many rows the list has when it is known.", "properties": doc{
			"rows": doc{"type": "array", "items": doc{"type": "object"}}, "more": doc{"type": "boolean"},
			"next": doc{"type": "string", "description": "Send as after to get the next page. Only when more is true."},
			"total": doc{"type": "integer", "description": "How many rows match, when the list knows."},
			"withheld": doc{"type": "integer", "description": "How many rows the caller may not read were left out."}}, "required": []string{"rows", "more"}},
		"Job": doc{"type": "object", "description": "A long action: its state, how far it is and, once done, its result. A result that is a secret is given once.", "properties": doc{
			"id": doc{"type": "string"}, "path": doc{"type": "string"}, "selector": doc{"type": "string"}, "action": doc{"type": "string"},
			"user": doc{"type": "string"}, "session": doc{"type": "string"}, "via": doc{"type": "string"},
			"state": doc{"type": "string", "enum": []string{"running", "done", "failed", "cancelled"}},
			"started": doc{"type": "string", "format": "date-time"}, "ended": doc{"type": "string", "format": "date-time"},
			"progress": doc{"type": "object", "properties": doc{"done": doc{"type": "integer"}, "total": doc{"type": "integer"}, "unit": doc{"type": "string"}, "text": doc{"type": "string"}}},
			"lines": doc{"type": "array", "items": doc{"type": "string"}, "description": "The last lines the job said."}, "lines-total": doc{"type": "integer"},
			"result": doc{"type": "object"}, "problems": doc{"type": "array", "items": refTo("Problem")}, "cancellable": doc{"type": "boolean"}}, "required": []string{"id", "state"}},
		"FileResult": doc{"type": "object", "description": "What an action that makes a file answers: where to fetch it, once, for ten minutes, as the session that asked.", "properties": doc{
			"file": doc{"type": "object", "properties": doc{"name": doc{"type": "string"}, "size": doc{"type": "integer"}, "sha256": doc{"type": "string"},
				"content-type": doc{"type": "string"}, "href": doc{"type": "string", "description": "GET this path for the file."}, "expires": doc{"type": "string", "format": "date-time"}}}}},
		"JobAccepted": doc{"type": "object", "description": "A long action answers 202 with its job, which carries on and is read at /rest/job/{id}.", "properties": doc{"job": refTo("Job")}},
		"EventMessage": doc{"type": "object", "description": "One message of the event socket, a JSON text frame. type is hello, alarm, commit, candidate, safe-mode, session, job, notice, event, ping or gap; every one but hello, ping and gap has a seq, one counter for the core's life, which a client keeps to resume.",
			"properties": doc{"type": doc{"type": "string"}, "seq": doc{"type": "integer"}}, "additionalProperties": true},
	}
	for _, m := range reg.Meta() {
		o := reg.Object(m.Path)
		name := schemaName(m.Path)
		schemas[name] = objectSchema(m)
		schemas[name+"Patch"] = patchSchema(schemas[name].(doc))
		addObjectPaths(paths, m, o, name)
	}
	addControlPaths(paths)
	// Every route that changes anything takes the web session's anti-forgery token, as a path-level
	// parameter, so a client generated from this document sends it.
	for p, item := range paths {
		if p == "/rest/schema" || p == "/rest/schema/{path}" || p == "/rest/openapi.json" || p == "/rest/codes" {
			continue
		}
		it := item.(doc)
		it["parameters"] = append(pathParams(it), doc{"$ref": "#/components/parameters/CSRF"})
	}
	return doc{
		"openapi": "3.1.0",
		"info": doc{
			"title":       "Flintwall API",
			"version":     build,
			"description": "Generated from the schema registry. Writes are always staged in a candidate, named by the " + HeaderCandidate + " header.",
		},
		"paths": paths,
		"components": doc{"schemas": schemas, "parameters": doc{
			"Limit": doc{"name": "limit", "in": "query", "required": false, "schema": doc{"type": "integer", "minimum": 1, "maximum": paging.MaxLimit},
				"description": "The most rows in the answer. With it the answer is a page: follow next, as after, to the end."},
			"After": doc{"name": "after", "in": "query", "required": false, "schema": doc{"type": "string"},
				"description": "The cursor a page gave as next: the page that follows it. It holds the last row's place, not the row, so a row that went in between loses no other."},
			"Fields": doc{"name": "fields", "in": "query", "required": false, "schema": doc{"type": "string"},
				"description": "Comma-separated columns to send; the row's key is always sent."},
			"CSRF": doc{"name": HeaderCSRF, "in": "header", "required": false, "schema": doc{"type": "string"},
				"description": "A web session's anti-forgery token, which the web UI sends with every request that changes anything. The session's login gives it."},
			"Background": doc{"name": HeaderBackground, "in": "header", "required": false, "schema": doc{"type": "string", "enum": []string{"1"}},
				"description": "1 marks a request the user did not make, such as a poll, which does not count as activity and so does not reset the session's idle timer."},
		}},
	}
}

// pageOf is a list's answer, whose rows are of the given schema.
func pageOf(item doc) doc {
	return doc{"allOf": []doc{refTo("Page"), {"type": "object", "properties": doc{"rows": doc{"type": "array", "items": item}}}}}
}

// pagingParams are the words every list takes. sort names the orders the list offers, with a leading - for the
// other way; none declared means any field of the rows.
func pagingParams(sort []string) []doc {
	sortSchema := doc{"type": "string"}
	desc := "A field of the rows, or its name with a leading - for the other way. Pages follow this order."
	if len(sort) > 0 {
		var all []string
		for _, f := range sort {
			all = append(all, f, "-"+f)
		}
		sortSchema["enum"] = all
		desc += " This list offers " + strings.Join(sort, ", ") + "."
	}
	return []doc{{"$ref": "#/components/parameters/Limit"}, {"$ref": "#/components/parameters/After"},
		{"name": "sort", "in": "query", "required": false, "schema": sortSchema, "description": desc}, {"$ref": "#/components/parameters/Fields"}}
}

// queryParams are a view's own filters as query parameters.
func queryParams(fields []schema.FieldMeta) []doc {
	var out []doc
	for _, f := range fields {
		out = append(out, doc{"name": f.Name, "in": "query", "required": false, "schema": typeSchema(f.Type), "description": f.Help})
	}
	return out
}

func schemaName(path string) string {
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '-' })
	for i, p := range parts {
		parts[i] = strings.ToUpper(p[:1]) + p[1:]
	}
	return strings.Join(parts, "")
}

func typeSchema(t schema.TypeMeta) doc {
	d := doc{"x-flintwall-kind": t.Kind}
	switch t.Kind {
	case "int", "size", "rate":
		d["type"] = "integer"
		if t.Min != nil {
			d["minimum"] = *t.Min
		}
		if t.Max != nil {
			d["maximum"] = *t.Max
		}
		if t.Unit != "" {
			d["x-flintwall-unit"] = t.Unit
		}
	case "or":
		d["oneOf"] = []any{typeSchema(*t.Elem), doc{"type": "string", "enum": t.Values}}
	case "bool":
		d["type"] = "boolean"
	case "enum":
		d["type"] = "string"
		d["enum"] = t.Values
	case "duration":
		d["type"] = "string"
		d["x-flintwall-min"] = t.MinText
		d["x-flintwall-max"] = t.MaxText
	case "list":
		d["type"] = "array"
		d["items"] = typeSchema(*t.Elem)
		if t.MinLen > 0 {
			d["minItems"] = t.MinLen
		}
		if t.MaxLen > 0 {
			d["maxItems"] = t.MaxLen
		}
		if t.Unique {
			d["uniqueItems"] = true
		}
	case "secret":
		d["description"] = "Write a value as a string. Reads return is-set and never the value."
		d["writeOnly"] = true
		d["type"] = "string"
	case "ref":
		d["type"] = "string"
		d["x-flintwall-ref"] = t.Ref
	default:
		d["type"] = "string"
		if t.MaxLen > 0 {
			d["maxLength"] = t.MaxLen
		}
		if t.MinLen > 0 {
			d["minLength"] = t.MinLen
		}
		if t.Pattern != "" {
			d["pattern"] = t.Pattern
		}
		if t.Family != "" {
			d["x-flintwall-family"] = t.Family
		}
		if t.AllowZone {
			d["x-flintwall-allow-zone"] = true
		}
	}
	return d
}

func objectSchema(m schema.ObjectMeta) doc {
	props := doc{}
	var required []string
	for _, f := range m.Fields {
		p := typeSchema(f.Type)
		p["description"] = f.Help
		p["x-flintwall-impact"] = f.Impact.String()
		if f.Group != "" {
			p["x-flintwall-group"] = f.Group
		}
		if f.Default != nil {
			p["default"] = *f.Default
		}
		if f.Immutable {
			p["x-flintwall-immutable"] = true
		}
		if f.NodeSpecific {
			p["x-flintwall-node-specific"] = true
		}
		if len(f.When) > 0 {
			p["x-flintwall-when"] = f.When
		}
		props[f.Name] = p
		if f.Required {
			required = append(required, f.Name)
		}
	}
	// Reads return these beside the fields, and a row sent back unchanged may too.
	props["id"] = doc{"type": "string", "description": "Permanent row id."}
	if m.Kind == schema.Ordered {
		props["pos"] = doc{"type": "string", "description": "Position key. Use move to change it."}
	}
	d := doc{"type": "object", "description": m.Help, "properties": props, "additionalProperties": false, "x-flintwall-kind": m.Kind.String()}
	if m.Key != "" {
		d["x-flintwall-key"] = m.Key
	}
	if required != nil {
		d["required"] = required
	}
	return d
}

// patchSchema is an object's schema as a PATCH takes it: the same fields, none of them required, as a
// patch names only what it changes.
func patchSchema(full doc) doc {
	d := doc{}
	for k, v := range full {
		if k != "required" {
			d[k] = v
		}
	}
	d["description"] = fmt.Sprint(full["description"]) + " As a PATCH takes it: only the fields to change."
	return d
}

func refTo(name string) doc { return doc{"$ref": "#/components/schemas/" + name} }

func jsonContent(schemaDoc doc) doc {
	return doc{"application/json": doc{"schema": schemaDoc}}
}

func exampleBody(schemaDoc doc, example doc) doc {
	return doc{"required": true, "content": doc{"application/json": doc{"schema": schemaDoc, "example": example}}}
}

func responses(ok string, okSchema doc) doc {
	r := doc{
		ok:        doc{"description": "Success", "content": jsonContent(okSchema)},
		"default": doc{"description": "Error", "content": doc{"application/problem+json": doc{"schema": refTo("Problem")}}},
	}
	return r
}

func candidateHeader() doc {
	return doc{"name": HeaderCandidate, "in": "header", "required": true, "schema": doc{"type": "string"},
		"description": "The candidate this change is staged in."}
}

func selectorParam() doc {
	return doc{"name": "selector", "in": "path", "required": true, "schema": doc{"type": "string"},
		"description": "A permanent row id, or the row's key. Percent-encode any slash, as in 2001:db8::%2F32."}
}

func exampleFields(o *schema.Object) doc {
	out := doc{}
	vals := schema.ExampleRow(o, func(string) (string, bool) {
		return schema.Ref("").Example().Str(), true
	})
	for k, v := range vals {
		out[k] = v
	}
	return out
}

func addObjectPaths(paths doc, m schema.ObjectMeta, o *schema.Object, name string) {
	base := "/rest" + m.Path
	// Actions, on a row or a whole path. Their arguments are in the schema.
	for _, act := range m.Actions {
		p := base + "/{selector}/action/" + act.Name
		params := []doc{{"name": "selector", "in": "path", "required": true, "schema": doc{"type": "string"}}}
		if m.Kind == schema.Singleton || m.View && m.Path == "/system/drift" {
			p, params = base+"/action/"+act.Name, nil
		}
		// Any action can be watched as it runs (A-520), which is what a tool's run is for.
		params = append(params, doc{"name": "stream", "in": "query", "required": false, "schema": doc{"type": "string", "enum": []string{"1"}},
			"description": "1 sends the output as it's made, as application/x-ndjson: {\"text\": ...} for each line, then {\"result\": ...} or {\"error\": ...}. The run ends when the caller goes."})
		resp := responses("200", doc{"type": "object"})
		switch {
		case act.Run == "job":
			// A long action answers 202 with its job (Location: /rest/job/{id}), and the result is the job's.
			resp = responses("202", refTo("JobAccepted"))
		case act.Result == "file":
			resp = responses("200", refTo("FileResult"))
		}
		paths[p] = doc{"post": doc{"operationId": act.Name + schemaName(m.Path), "summary": act.Help, "parameters": params, "responses": resp}}
	}
	generic := doc{"type": "object"}
	viewParam := doc{"name": "view", "in": "query", "required": false,
		"schema": doc{"type": "string", "enum": []string{"effective"}}, "description": "effective includes managed and dynamic values, with provenance."}
	readCandidate := doc{"name": HeaderCandidate, "in": "header", "required": false, "schema": doc{"type": "string"},
		"description": "Read this candidate's view instead of the running config."}
	patchExample := doc{}
	if f, v, ok := schema.ExampleChange(o); ok {
		patchExample[f.Name] = v
	}
	statusProps := doc{}
	for _, st := range m.Status {
		p := typeSchema(st.Type)
		p["description"] = st.Help
		if st.Watchable {
			p["x-flintwall-watchable"] = true
		}
		statusProps[st.Name] = p
	}
	statusSchema := doc{"type": "object", "properties": statusProps}

	if m.Kind == schema.Singleton {
		paths[base] = doc{
			"get": doc{"operationId": "get" + name, "summary": "Read " + m.Title, "parameters": []doc{viewParam, readCandidate},
				"responses": responses("200", refTo(name))},
			"patch": doc{"operationId": "patch" + name, "summary": "Stage changes to " + m.Title, "parameters": []doc{candidateHeader()},
				"requestBody": exampleBody(refTo(name+"Patch"), patchExample), "responses": responses("200", generic)},
			"put": doc{"operationId": "put" + name, "summary": "Stage a whole-form save of " + m.Title + ". Fields left out go back to their defaults.", "parameters": []doc{candidateHeader()},
				"requestBody": exampleBody(refTo(name), patchExample), "responses": responses("200", generic)},
		}
		paths[base+"/status"] = doc{"get": doc{"operationId": "status" + name, "summary": "Live status of " + m.Title,
			"responses": responses("200", statusSchema)}}
		return
	}
	if m.View {
		// A view's rows come from the kernel or the core, so there's nothing to write.
		// A view's own filters are its query (as /rest/schema has them), and it pages as every list does.
		params := append(queryParams(m.Query), pagingParams(m.Sort)...)
		summary := "List " + m.Title
		if m.ViewKey != "" {
			summary += ". A row is named by " + m.ViewKey + "."
		}
		paths[base] = doc{"get": doc{"operationId": "list" + name, "summary": summary, "parameters": params,
			"responses": responses("200", pageOf(statusSchema))}}
		paths[base+"/{selector}"] = doc{"get": doc{"operationId": "get" + name, "summary": "Read one " + m.Title,
			"parameters": []doc{selectorParam()}, "responses": responses("200", statusSchema)}}
		return
	}
	addParams := []doc{candidateHeader()}
	if m.Kind == schema.Ordered {
		addParams = append(addParams,
			doc{"name": "before", "in": "query", "required": false, "schema": doc{"type": "string"}},
			doc{"name": "after", "in": "query", "required": false, "schema": doc{"type": "string"}})
	}
	// A listing can carry every running row's status instead, in one request (A-2930).
	listView := doc{"name": "view", "in": "query", "required": false,
		"schema":      doc{"type": "string", "enum": []string{"effective", "status"}},
		"description": "effective includes managed and dynamic values, with provenance. status lists every running row's id and live status instead, with problems in place of status for a row that can't be read; a candidate can't be named with it."}
	statusRow := doc{"type": "object", "properties": doc{"id": doc{"type": "string"}, "status": statusSchema,
		"problems": doc{"type": "array", "items": doc{"type": "object"}}}}
	paths[base] = doc{
		"get": doc{"operationId": "list" + name, "summary": "List " + m.Title, "parameters": append([]doc{listView, readCandidate}, pagingParams(m.Sort)...),
			"responses": responses("200", pageOf(doc{"anyOf": []doc{refTo(name), statusRow}}))},
		"post": doc{"operationId": "add" + name, "summary": "Stage a new " + m.Title, "parameters": addParams,
			"requestBody": exampleBody(refTo(name), exampleFields(o)), "responses": responses("201", generic)},
	}
	rowParams := []doc{selectorParam()}
	writeParams := []doc{selectorParam(), candidateHeader()}
	paths[base+"/{selector}"] = doc{
		"get": doc{"operationId": "get" + name, "summary": "Read one " + m.Title, "parameters": append(rowParams, viewParam, readCandidate),
			"responses": responses("200", refTo(name))},
		"patch": doc{"operationId": "patch" + name, "summary": "Stage changes to one " + m.Title, "parameters": writeParams,
			"requestBody": exampleBody(refTo(name+"Patch"), patchExample), "responses": responses("200", generic)},
		"put": doc{"operationId": "put" + name, "summary": "Stage a whole-form save of one " + m.Title + ". Fields left out go back to their defaults.", "parameters": writeParams,
			"requestBody": exampleBody(refTo(name), exampleFields(o)), "responses": responses("200", generic)},
		"delete": doc{"operationId": "remove" + name, "summary": "Stage removing one " + m.Title + ". Fails if something refers to it.", "parameters": writeParams,
			"responses": responses("200", generic)},
	}
	paths[base+"/{selector}/status"] = doc{"get": doc{"operationId": "status" + name, "summary": "Live status of one " + m.Title,
		"parameters": rowParams, "responses": responses("200", statusSchema)}}
	if m.Kind == schema.Ordered {
		paths[base+"/{selector}/move"] = doc{"post": doc{"operationId": "move" + name, "summary": "Stage a new position",
			"parameters":  writeParams,
			"requestBody": exampleBody(doc{"type": "object", "additionalProperties": false, "properties": doc{"before": doc{"type": "string"}, "after": doc{"type": "string"}}}, doc{}),
			"responses":   responses("200", generic)}}
	}
}

func addControlPaths(paths doc) {
	generic := doc{"type": "object"}
	report := refTo("Report")
	op := func(id, summary string, resp doc) doc {
		return doc{"operationId": id, "summary": summary, "responses": resp}
	}
	withBody := func(o doc, props doc, example doc, params ...doc) doc {
		o["requestBody"] = exampleBody(doc{"type": "object", "additionalProperties": false, "properties": props}, example)
		if len(params) > 0 {
			o["parameters"] = params
		}
		return o
	}
	str := doc{"type": "string"}
	boolean := doc{"type": "boolean"}
	strs := doc{"type": "array", "items": str}

	paths["/rest/codes"] = doc{"get": op("codes", "Every error and warning code, with its severity, what it says and where it is explained", responses("200", generic))}
	paths["/rest/schema"] = doc{"get": op("schema", "The schema registry: every path, field, type, default, range and impact", responses("200", generic))}
	paths["/rest/schema/{path}"] = doc{"get": doc{"operationId": "schemaOf", "summary": "One object's schema, as /rest/schema holds it: fields, types, defaults, ranges, impact, actions and status",
		"parameters": []doc{{"name": "path", "in": "path", "required": true, "schema": str, "description": "An object path without the leading slash, as in interface/wireguard."}},
		"responses":  responses("200", generic)}}
	paths["/rest/openapi.json"] = doc{"get": op("openapi", "This document", responses("200", generic))}
	background := doc{"$ref": "#/components/parameters/Background"}
	paths["/rest/status"] = doc{"get": doc{"operationId": "status", "summary": "Running revision, guards and alarms, and the build and core this is. Never waits on an apply",
		"parameters": []doc{background}, "responses": responses("200", refTo("StatusInfo"))}}
	paths["/rest/alarm"] = doc{"get": doc{"operationId": "alarms", "summary": "Problems that need an operator, and their counts", "parameters": []doc{background},
		"responses": responses("200", doc{"type": "object", "properties": doc{"alarms": doc{"type": "array", "items": refTo("AlarmInfo")}, "counts": doc{"type": "object"}}})}}
	paths["/rest/events"] = doc{"get": doc{"operationId": "events", "summary": "The event socket: a WebSocket upgrade. The core sends hello first (seq, instance, build, schema-version), then alarm, commit, candidate, safe-mode, session, job, notice and event messages, numbered, and a ping every 10 seconds, which the client answers with a pong. A client that reconnects sends {\"type\":\"resume\",\"instance\":...,\"after\":seq} as its first message and gets what it missed, or a gap message saying to read the state again; it drops a seq it already has. While the session holds safe mode the open socket keeps the guard alive, and one that stops answering two pings in a row lets it go. At most 4 sockets a session and 128 on the box (429, with Retry-After); opening one is not the user being active; an API token is refused (403). Live reads are pushed on it too: hello's push lists what (status, and log where the box has logd); the client sends {\"type\":\"subscribe\",\"subs\":[{\"id\",\"kind\":\"status\"|\"log\",\"path\",\"query\",\"every\"}]}, unsubscribe {ids} and resync {ids}; the core sends status frames {id, n, gen, at, full|patch|error, ended}, the REST GET of the path computed with the session's rights and only what changed (patch: set, del, rows put/del/order), and log frames {id, n, live|rows, skipped, withheld|error}, a follow of the log for the filter. A read that cannot be pushed is refused with E-EVENTS-4, a cap past (64 a socket, 128 a session) with E-EVENTS-3; the REST reads stay for every other client",
		"responses": doc{"101": doc{"description": "Switching to the event socket", "content": jsonContent(refTo("EventMessage"))},
			"default": doc{"description": "Error", "content": doc{"application/problem+json": doc{"schema": refTo("Problem")}}}}}}
	paths["/rest/system/shell/open"] = doc{"post": op("shellOpen", "A root shell for the caller's session, which needs the shell permission. The connection is taken over and relays the terminal both ways, until the shell ends or the session does; rows, cols and term are query parameters", responses("200", generic))}
	paths["/rest/session"] = doc{
		"get":    op("sessionSelf", "The caller's own facts: who, by which channel, from which address, the session's start, its idle limit and when it ends, and for a token its name. The same for a web session, a CLI session and a token", responses("200", generic)),
		"post":   op("sessionStart", "Start a session", responses("201", refTo("SessionInfo"))),
		"delete": op("sessionEnd", "End a session", responses("200", generic)),
		"patch": withBody(op("sessionCommitMode", "Set this session's own commit mode, staged or auto", responses("200", refTo("SessionInfo"))),
			doc{"commit-mode": doc{"type": "string", "enum": []string{"staged", "auto"}}}, doc{"commit-mode": "staged"}),
	}
	paths["/rest/terminal"] = doc{"get": doc{"operationId": "terminal", "summary": "A terminal that runs the CLI as the user: a WebSocket, for a web session only. Binary frames from the page are keys and text frames are control messages such as {\"type\":\"resize\",\"rows\":40,\"cols\":120}; from the core binary frames are output and the last text frame is {\"type\":\"exit\",\"code\":0}; the core sends {\"type\":\"ping\"} every 10 seconds and the page answers {\"type\":\"pong\"}, and two unanswered pings end the program",
		"parameters": []doc{
			{"name": "rows", "in": "query", "required": false, "schema": doc{"type": "integer"}},
			{"name": "cols", "in": "query", "required": false, "schema": doc{"type": "integer"}},
			{"name": "term", "in": "query", "required": false, "schema": str},
			{"name": "candidate", "in": "query", "required": false, "schema": str, "description": "The candidate the CLI starts on."},
		}, "responses": doc{"101": doc{"description": "Switching to the terminal"},
			"default": doc{"description": "Error", "content": doc{"application/problem+json": doc{"schema": refTo("Problem")}}}}}}
	paths["/rest/session/second-factor"] = doc{"post": withBody(op("sessionSecondFactor", "Give this session's TOTP or recovery code, which a password login of a user with TOTP needs before anything else", responses("200", generic)),
		doc{"code": str}, doc{"code": "123456"})}
	paths["/rest/job"] = doc{"get": op("jobs", "The caller's jobs, newest first: the long actions that were started and their state, progress and result", responses("200", doc{"type": "object", "properties": doc{"jobs": doc{"type": "array", "items": refTo("Job")}}}))}
	paths["/rest/job/{id}"] = doc{
		"parameters": []doc{{"name": "id", "in": "path", "required": true, "schema": str}},
		"get":        op("jobGet", "One job: its state, progress and, once done, its result, which a secret result gives only once", responses("200", refTo("Job"))),
		"delete":     op("jobRemove", "Remove a finished job", responses("200", generic)),
	}
	paths["/rest/job/{id}/watch"] = doc{"parameters": []doc{{"name": "id", "in": "path", "required": true, "schema": str}}, "get": op("jobWatch", "Held open until the job ends, so a client learns its end after a reconnect", responses("200", generic))}
	paths["/rest/job/{id}/cancel"] = doc{"parameters": []doc{{"name": "id", "in": "path", "required": true, "schema": str}}, "post": op("jobCancel", "Ask a running job to stop", responses("200", generic))}
	paths["/rest/stream/{name}/interrupt"] = doc{"parameters": []doc{{"name": "name", "in": "path", "required": true, "schema": str}}, "post": op("streamInterrupt", "Ctrl-C for one streamed run: the run that this caller started with ?stream=1 and named in the X-Flintwall-Run header stops and sends what it has, its summary and its result, on its own stream. Only the same user, session and token can; any other gets 404", responses("200", generic))}
	paths["/rest/download/{ticket}"] = doc{"parameters": []doc{{"name": "ticket", "in": "path", "required": true, "schema": str}}, "get": doc{"operationId": "download", "summary": "A file an action made, streamed. The ticket belongs to the session that asked, lasts ten minutes and three starts, and is audited; another session gets 404", "responses": doc{"200": doc{"description": "The file, with its name and sha256 in headers"}, "404": doc{"description": "No such download"}}}}
	paths["/rest/metrics/traffic"] = doc{"get": doc{"operationId": "metricsTraffic", "summary": "One interface's traffic history from the on-box store, 1 minute for 48 hours and 5 minutes for 30 days, as columns of bit/s: average and peak each way, with null for an interval with nothing recorded. The row must be in the running configuration under path, which the caller must be able to read", "parameters": []doc{{"name": "path", "in": "query", "required": true, "schema": str}, {"name": "name", "in": "query", "required": true, "schema": str}, {"name": "range", "in": "query", "required": true, "schema": doc{"type": "string", "enum": []string{"1h", "24h", "7d", "30d"}}}}, "responses": responses("200", generic)}}
	paths["/rest/session/watch"] = doc{"get": op("sessionWatch", "Held open: ends when the session does, so a client learns it was ended", responses("200", generic))}
	paths["/rest/session/attach"] = doc{"get": op("sessionAttach", "Hold safe mode alive for as long as this connection is open", responses("200", generic))}
	paths["/rest/candidate"] = doc{
		"get":  op("candidates", "Your candidates, which you can reattach to", responses("200", doc{"type": "object", "properties": doc{"candidates": doc{"type": "array", "items": refTo("CandidateInfo")}}})),
		"post": op("candidateNew", "Start a candidate", responses("201", refTo("CandidateInfo"))),
	}
	idParam := doc{"name": "id", "in": "path", "required": true, "schema": str}
	paths["/rest/candidate/{id}"] = doc{
		"get":    doc{"operationId": "candidateGet", "summary": "One candidate", "parameters": []doc{idParam}, "responses": responses("200", refTo("CandidateInfo"))},
		"delete": doc{"operationId": "candidateDiscard", "summary": "Discard a candidate", "parameters": []doc{idParam}, "responses": responses("200", generic)},
	}
	paths["/rest/candidate/{id}/rebase"] = doc{"post": withBody(op("candidateRebase", "Move a candidate onto the running revision", responses("200", generic)),
		doc{"resolve": doc{"type": "string", "enum": []string{"ours", "theirs"}}}, doc{}, idParam)}
	paths["/rest/candidate/{id}/undo"] = doc{"post": doc{"operationId": "candidateUndo", "summary": "Take back the last staged change. Only staged changes: after a commit it is a rollback, which is a new commit",
		"parameters": []doc{idParam}, "responses": responses("200", refTo("CandidateInfo"))}}
	paths["/rest/candidate/{id}/redo"] = doc{"post": doc{"operationId": "candidateRedo", "summary": "Put back the change an undo took back",
		"parameters": []doc{idParam}, "responses": responses("200", refTo("CandidateInfo"))}}
	paths["/rest/diff"] = doc{"get": doc{"operationId": "diff", "summary": "A candidate's pending changes, with impact", "parameters": []doc{candidateHeader()}, "responses": responses("200", refTo("DiffInfo"))}}
	paths["/rest/discard"] = doc{"post": withBody(op("discard", "Drop a candidate's changes: all of them, or those under a path, or one row", responses("200", generic)),
		doc{"path": doc{"type": "string", "description": "An object path: drop only the changes under it."}, "selector": doc{"type": "string", "description": "With path, one row."}},
		doc{}, candidateHeader())}
	paths["/rest/validate"] = doc{"get": doc{"operationId": "validate", "summary": "Check a candidate as a whole, as a commit would, and apply nothing: a missing required field and the rules between fields are found here and not while staging. The same report as a dry-run commit, and 422 when it finds a problem", "parameters": []doc{candidateHeader()}, "responses": responses("200", report)}}
	paths["/rest/commit"] = doc{"post": withBody(op("commit", "Validate, apply, verify. With dry-run, stop before apply", responses("200", report)),
		doc{"message": str, "acknowledge": strs, "confirm": str, "dry-run": boolean, "max-impact": str, "current-password": str,
			"expect-digest":   doc{"type": "string", "description": "The candidate's digest the client looked at (a dry run's digest): a different one refuses the commit, E-COMMIT-2, with nothing applied."},
			"expect-revision": doc{"type": "integer", "description": "The running revision the client looked at (a dry run's latest): a different one refuses the commit, E-COMMIT-3, with nothing applied."}},
		doc{"dry-run": true, "message": "example"}, candidateHeader())}
	paths["/rest/commit/confirm"] = doc{"post": op("commitConfirm", "Accept a commit made with a confirm timer", responses("200", generic))}

	paths["/rest/rollback"] = doc{"post": withBody(op("rollback", "A new commit with an old revision's content, or, with session, with what ran before that session's first commit", responses("200", report)),
		doc{"to": doc{"type": "integer"}, "session": str, "message": str, "acknowledge": strs, "dry-run": boolean,
			"expect-revision": doc{"type": "integer", "description": "The running revision the client looked at (a dry run's latest): a different one refuses the rollback, E-COMMIT-3, with nothing applied."}},
		doc{"to": 0, "dry-run": true})}
	limitParam := doc{"$ref": "#/components/parameters/Limit"}
	afterRev := doc{"name": "after", "in": "query", "required": false, "schema": doc{"type": "integer"}, "description": "The revision the last page ended at: the commits older than it."}
	revParam := doc{"name": "rev", "in": "path", "required": true, "schema": doc{"type": "integer"}}
	paths["/rest/history"] = doc{"get": doc{"operationId": "history", "summary": "Commits, newest first, or one session's with session=. With more true, next is the after for the page that follows.", "parameters": []doc{limitParam, afterRev, {"name": "session", "in": "query", "required": false, "schema": str}}, "responses": responses("200", generic)}}
	paths["/rest/history/{rev}"] = doc{"get": doc{"operationId": "historyAt", "summary": "One commit, with its diff", "parameters": []doc{revParam}, "responses": responses("200", generic)}}
	paths["/rest/history/diff"] = doc{"get": doc{"operationId": "historyDiff", "summary": "Compare two revisions",
		"parameters": []doc{
			{"name": "from", "in": "query", "required": true, "schema": doc{"type": "integer"}},
			{"name": "to", "in": "query", "required": true, "schema": doc{"type": "integer"}},
		}, "responses": responses("200", generic)}}
	paths["/rest/history/verify"] = doc{"get": op("historyVerify", "Check the hash chains", responses("200", generic))}
	paths["/rest/safe-mode"] = doc{
		"get":  op("safeModeStatus", "Who holds the guard, since when", responses("200", generic)),
		"post": withBody(op("safeMode", "Turn safe mode on or off, discard, or take over", responses("200", generic)), doc{"action": doc{"type": "string", "enum": []string{"on", "off", "discard", "takeover"}}, "timeout": str}, doc{"action": "on"}),
	}
	paths["/rest/safe-mode/heartbeat"] = doc{"post": op("safeModeHeartbeat", "Keep the guard alive. Counts only from the owner's session", responses("200", generic))}
	paths["/rest/export"] = doc{
		"get":  doc{"operationId": "export", "summary": "The running config, as CLI commands or canonical JSON, with secrets left out", "parameters": []doc{{"name": "format", "in": "query", "required": false, "schema": doc{"type": "string", "enum": []string{"cli", "json"}}}}, "responses": responses("200", generic)},
		"post": withBody(op("exportSecrets", "Export with secrets encrypted under a passphrase", responses("200", generic)), doc{"format": str, "passphrase": str}, doc{"format": "json"}),
	}
	paths["/rest/import"] = doc{"post": withBody(op("import", "Load a config into a candidate. Nothing is applied", responses("200", generic)),
		doc{"doc": generic, "passphrase": str, "keep-node-specific": boolean}, doc{}, candidateHeader())}
	paths["/rest/audit"] = doc{"get": doc{"operationId": "audit", "summary": "The audit log", "parameters": []doc{
		{"name": "after", "in": "query", "required": false, "schema": doc{"type": "integer"}}, limitParam}, "responses": responses("200", generic)}}
	paths["/rest/audit/verify"] = doc{"get": op("auditVerify", "Check the audit chain", responses("200", generic))}
	paths["/rest/managed/{path}"] = doc{"parameters": []doc{{"name": "path", "in": "path", "required": true, "schema": str, "description": "An object path and row, as in interface/wireguard/vpn0."}},
		"patch": doc{"operationId": "managedWrite", "summary": "Set claimed fields, as their owner. No candidate and no commit",
			"parameters": []doc{{"name": "if-revision", "in": "query", "required": false, "schema": doc{"type": "integer"},
				"description": "The managed revision the owner read the row at: the write is refused if the row has changed since, so a stale write cannot overwrite what came after."}},
			"responses": responses("200", generic)},
		"post":   op("managedPublish", "Publish a row, as its owner", responses("200", generic)),
		"delete": op("managedWithdraw", "Withdraw a published row", responses("200", generic)),
	}
}

// pathParams is the parameters an item already has at the path level.
func pathParams(item doc) []doc {
	if ps, ok := item["parameters"].([]doc); ok {
		return ps
	}
	return nil
}
