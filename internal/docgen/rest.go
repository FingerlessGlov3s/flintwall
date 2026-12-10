package docgen

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// RESTDir is the REST API section, relative to the site's content directory. Every file under it is
// generated, and Write replaces the whole directory.
const RESTDir = "reference/rest"

// restPage is one page of the section, with its place in the sidebar.
type restPage struct {
	file, title, desc string
	weight            int
	body              func(reg *schema.Registry, metas []schema.ObjectMeta) string
}

func restPages() []restPage {
	return []restPage{
		{"_index.md", "REST API", "How to call the REST API: reaching it, signing in, the form of a request and a reply, and errors.", 1, func(*schema.Registry, []schema.ObjectMeta) string { return overviewBody() }},
		{"changes.md", "Making a change", "A change from start to finish: a candidate, staged rows, a dry run, a commit with a confirm timer, and discarding.", 2, func(*schema.Registry, []schema.ObjectMeta) string { return changesBody() }},
		{"objects.md", "Objects", "How an object is read and written, and an index of every object's REST section.", 3, objectsBody},
		{"candidates.md", "Candidates and diffs", "Starting, listing, undoing, rebasing and discarding candidates, and reading a diff.", 4, func(*schema.Registry, []schema.ObjectMeta) string { return candidatesBody() }},
		{"commit.md", "Commit, confirm and rollback", "Committing a candidate, the replies it gives, the confirm timer, and rolling back.", 5, func(*schema.Registry, []schema.ObjectMeta) string { return commitBody() }},
		{"status.md", "Status, alarms, history and audit", "What is running, what needs attention, who changed what, and checking the records.", 6, func(*schema.Registry, []schema.ObjectMeta) string { return statusBody() }},
		{"config.md", "Export, import and schema", "Saving the configuration, loading one into a candidate, and the machine-readable schema and OpenAPI document.", 7, func(*schema.Registry, []schema.ObjectMeta) string { return configBody() }},
		{"sessions.md", "Sessions and safe mode", "Sessions, an account's commit mode and safe mode, which belong to interactive clients.", 8, func(*schema.Registry, []schema.ObjectMeta) string { return sessionsBody() }},
		{"managed.md", "Managed state", "How an addon publishes and withdraws rows it owns.", 9, func(*schema.Registry, []schema.ObjectMeta) string { return managedBody() }},
	}
}

// restFiles returns the REST section's pages, by path under the content directory.
func restFiles(reg *schema.Registry) map[string]string {
	metas := reg.Meta()
	sort.Slice(metas, func(i, j int) bool { return metas[i].Path < metas[j].Path })
	out := map[string]string{}
	for _, p := range restPages() {
		var b strings.Builder
		fmt.Fprintf(&b, "---\ntitle: %s\ndescription: %s\ngenerated: true\nweight: %d\n", jsonStr(p.title), jsonStr(p.desc), p.weight)
		if p.file == "_index.md" {
			b.WriteString("hidechildren: true\nordered: true\n")
		}
		b.WriteString("---\n\n")
		b.WriteString(p.body(reg, metas))
		from := "/" + RESTDir + "/"
		if p.file != "_index.md" {
			from += strings.TrimSuffix(p.file, ".md") + "/"
		}
		out[RESTDir+"/"+p.file] = relativize(b.String(), from)
	}
	return out
}

// find returns a step of a scenario by name, and stops the generator if there is none: a page may not
// show an example that does not exist.
func find(scenario, name string) step {
	for _, s := range scenarios()[scenario] {
		if s.Name == name && !s.Hidden {
			return s
		}
	}
	panic("docgen: no example " + scenario + "/" + name)
}

// example is a step as a page shows it: the request as a curl command, then the reply.
func example(scenario, name string) string {
	return exampleOf(find(scenario, name))
}

func exampleOf(s step) string {
	var b strings.Builder
	b.WriteString("```sh\n" + s.curlText() + "\n```\n\n")
	if s.Resp == "" {
		fmt.Fprintf(&b, "Reply: `%s`.\n\n", statusLine(s.Status))
		return b.String()
	}
	lang := "json"
	if s.Text {
		lang = "text"
	}
	fmt.Fprintf(&b, "Reply, `%s`:\n\n```%s\n%s\n```\n\n", statusLine(s.Status), lang, strings.TrimSpace(s.Resp))
	return b.String()
}

// params is a table of parameters: name, where it goes, what it does.
func params(rows ...[3]string) string {
	var b strings.Builder
	b.WriteString("| Name | Where | What it does |\n|---|---|---|\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "| `%s` | %s | %s |\n", r[0], r[1], cell(r[2]))
	}
	b.WriteString("\n")
	return b.String()
}

// endpointTable is a table of an area's endpoints.
func endpointTable(rows ...endpoint) string {
	var b strings.Builder
	b.WriteString("| Method | Path | What it does |\n|---|---|---|\n")
	for _, e := range rows {
		fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n", e.Method, e.Path, cell(e.What))
	}
	b.WriteString("\n")
	return b.String()
}

func overviewBody() string {
	var b strings.Builder
	b.WriteString(`Everything the web interface and the command line do goes through this API, and every object in the [settings reference](/reference/objects/) is served by the same set of endpoints, made from the same schema, so an object cannot be in the interface and missing here. A running box also serves a machine-readable description of itself: the OpenAPI document at ` + "`/rest/openapi.json`" + ` and the schema, with every field, type, range and default, at ` + "`/rest/schema`" + `. These pages are the readable version.

This page is what you need before the first request. [Making a change](changes/) then walks one change from start to finish, and each object's page in the settings reference ends with a REST API section: its endpoints, how to select a row, and example bodies.

## Reaching the API

On the box itself, the command line, the console and addons use this API on a local socket, where the kernel says who is asking and no token is needed. From the network it is served over HTTPS by the API service, which is off until you turn it on:

1. Make an API token, below. The service refuses to start with no token to check requests against.
2. Name ` + "`api`" + ` in the ` + "`management`" + ` list of the firewall zone your clients are in, so the zone lets them reach it. See [zones](/reference/objects/firewall/zone/).
3. Turn on [` + "`/system/service/api`" + `](/reference/objects/system/service/api/). Its ` + "`port`" + ` defaults to 443, and it shares the port with the web interface when both use the same one. ` + "`listen-address`" + `, ` + "`allowed-from`" + `, the TLS version and the certificate are set there too.

A request goes to ` + "`https://ADDRESS:PORT/rest/...`" + `. An IPv6 address goes in square brackets: ` + "`https://[2001:db8::1]:8443/rest/status`" + `. The name or address in the URL must be one the box answers to, its host name or one of its own addresses; any other gets ` + "`421`" + `. The default certificate is the one the box's own certificate authority signed, so give curl that authority's certificate with ` + "`--cacert`" + ` (the examples on these pages use ` + "`flintwall-ca.pem`" + `) rather than turning checks off. Only HTTPS is served: there is no plain HTTP API.

The examples on these pages assume two shell variables:

` + "```sh\nFW=https://192.0.2.1:8443    # or https://[2001:db8::1]:8443\nTOKEN=fwt_EXAMPLE0000000000_replace-with-your-token\n```" + `

## Tokens

A request proves who it is with an API token in the ` + "`Authorization`" + ` header:

` + "```\nAuthorization: Bearer fwt_ID_SECRET\n```" + `

A token in a query string or a cookie is refused, and counted as a bad attempt, because URLs end up in logs. A token that is wrong, expired, revoked or used from outside its ` + "`allowed-from`" + ` gets ` + "`401`" + ` with no word on which; repeated bad tokens from one source are locked out, and past the API service's ` + "`login-rate`" + ` a source gets ` + "`429`" + `.

Tokens are rows of [` + "`/system/user/api-token`" + `](/reference/objects/system/user/api-token/). A token acts as one Flintwall user, and its rights are the *intersection* of what it is given and what that user's group allows, never more:

- ` + "`scope`" + ` is a list of ` + "`PATH-PREFIX:VERBS`" + ` rules, such as ` + "`/ip:read,write`" + `. A token has no default scope, so an unscoped token cannot exist. A prefix names a tree, and IPv6 has its own: ` + "`/ip`" + ` does not cover ` + "`/ipv6/address`" + `, so a token for both families lists both, ` + "`/ip:read,write`" + ` and ` + "`/ipv6:read,write`" + `.
- ` + "`permissions`" + ` are the permissions beyond reading and writing: ` + "`commit`" + ` to commit, and so on. A token that cannot commit can still stage changes and read the diff, but cannot validate them or run a dry commit either: both are a commit that does not apply, and are refused with 403 and E-PERM.
- ` + "`allowed-from`" + ` is the source prefixes the token works from, within the user's ` + "`allowed-address`" + `.
- ` + "`expires`" + ` is a date or a duration, 90 days by default. ` + "`rotate`" + ` and ` + "`revoke`" + ` are actions on the row.

The user's group must allow the ` + "`api`" + ` channel. Adding a token makes its secret and shows it once, in the reply to the request that stages it. Nothing can read it back later, so save it then. This makes a group, a user and a token, as an administrator on the local socket:

`)
	b.WriteString(example("token", "group"))
	b.WriteString(example("token", "user"))
	b.WriteString("The token's reply carries the secret under `revealed`. The value here is a made-up example. The rows are staged, as every change is, and take effect when the candidate is [committed](changes/).\n\n")
	b.WriteString(example("token", "token"))

	b.WriteString(`## Requests

| Header | Use |
|---|---|
| ` + "`Authorization`" + ` | ` + "`Bearer`" + ` and the token. Needed on every request from the network. |
| ` + "`X-Flintwall-Candidate`" + ` | The candidate a change is staged in. Every write needs it. On a read it shows the candidate's version instead of the running configuration. |
| ` + "`Content-Type`" + ` | ` + "`application/json`" + ` for a body. Bodies are JSON objects, at most 16 MiB; an empty body is an empty object. |

A field the object does not have, or a key a control request does not take, is an error and never ignored, so a misspelt name cannot pass for no change. Changes are always staged in a candidate and never applied directly: [Making a change](changes/) shows how. A request that only reads needs the ` + "`read`" + ` right on the path.

Object lists come back whole, as ` + "`rows`" + `: there is no paging and no filtering, apart from views, which take filters of their own, and the history and audit lists, which take ` + "`limit`" + ` and ` + "`after`" + ` (up to 10000 a request). A few requests are held open: an action with ` + "`?stream=1`" + ` sends its output line by line, as ` + "`application/x-ndjson`" + `, each line ` + "`{\"text\": ...}`" + ` and at the end ` + "`{\"result\": ...}`" + ` or ` + "`{\"error\": ...}`" + `. A caller that names the run in the ` + "`X-Flintwall-Run`" + ` header (16 to 64 letters, digits, - or _) stops it as Ctrl-C does with ` + "`POST /rest/stream/<name>/interrupt`" + `: the run sends its summary and its result on its own stream. Only the same session can.

## Replies and errors

A reply is JSON, with a status code that says what happened. An error reply is a problem document ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)) with the type ` + "`application/problem+json`" + `:

| Field | Meaning |
|---|---|
| ` + "`type`" + ` | ` + "`urn:flintwall:problem:`" + ` and the code of the first problem, such as ` + "`E-TYPE`" + `. |
| ` + "`title`" + `, ` + "`status`" + ` | The HTTP status, as text and as a number. |
| ` + "`detail`" + ` | The first problem, as a sentence. |
| ` + "`path`" + `, ` + "`field`" + `, ` + "`rule`" + ` | Where it is: the object, the field and the rule that was broken. Present when they apply. |
| ` + "`problems`" + ` | Every problem. Each has ` + "`severity`" + ` (` + "`error`, `warning` or `notice`" + `), ` + "`code`" + `, ` + "`message`" + ` and, when they apply, ` + "`path`, `id`, `field`" + ` and ` + "`rule`" + `. |

Codes starting ` + "`E-`" + ` are errors that stop a change, and ` + "`W-`" + ` are warnings that a commit holds until they are acknowledged (see [Commit](commit/)). Each object's page lists the codes its rules can raise.

`)
	b.WriteString(example("errors", "type"))
	b.WriteString("An error that is not about one field comes without them:\n\n")
	b.WriteString(example("errors", "nocand"))
	b.WriteString(`| Status | Usual meaning |
|---|---|
| ` + "`200`, `201`" + ` | Done. ` + "`201`" + ` is a new candidate or a newly staged row. |
| ` + "`400`" + ` | The request is wrong: a value of the wrong type or range, an unknown field, a missing candidate header, invalid JSON. |
| ` + "`401`" + ` | No token, or one that was not accepted. |
| ` + "`403`" + ` | The token is known, and its rights do not reach this path or action. |
| ` + "`404`" + ` | No such path, row or candidate. |
| ` + "`405`" + ` | This path does not take this method. |
| ` + "`409`" + ` | Held: a commit waiting for warnings to be acknowledged, or a guard such as a pending confirm. |
| ` + "`422`" + ` | A commit validated the candidate and found errors. Nothing was applied. |
| ` + "`429`" + ` | Too many bad tokens from this source. |
| ` + "`500`" + ` | A step failed on the box, or something unexpected. The reply says only that it did. |

More examples:

`)
	b.WriteString(example("errors", "unknown"))
	b.WriteString(example("errors", "norow"))
	b.WriteString(example("errors", "method"))

	b.WriteString("## In this section\n\n")
	for _, p := range restPages()[1:] {
		fmt.Fprintf(&b, "- [%s](%s): %s\n", p.title, strings.TrimSuffix(p.file, ".md")+"/", p.desc)
	}
	return b.String()
}

func changesBody() string {
	var b strings.Builder
	b.WriteString(`Nothing you send changes the box directly. A change is staged in a *candidate*, checked, and then committed, and a commit can take itself back unless you confirm it. This page follows one change end to end. It is the same flow the web interface and the command line use.

1. **Start a candidate.** It is your own scratch copy of the configuration, and nothing in it is live.
2. **Stage changes** into it, naming it in the ` + "`X-Flintwall-Candidate`" + ` header. Any number of rows, of any objects.
3. **Look and validate.** The diff shows what is staged. ` + "`GET /rest/validate`" + ` (or a dry run commit) checks the whole candidate as a commit would, without applying, and says what would go wrong. Both need the commit permission.
4. **Commit**, optionally with a confirm timer, and acknowledging the warnings you accept.
5. **Confirm**, if you set a timer, from a client that still reaches the box. Or **discard** the candidate instead.

The examples need the variables from the [overview](../), and a token that may write ` + "`/ip`" + ` and commit. The replies are shortened: a field that is not needed is left out and a long list is cut, and the ids, times and revision numbers will differ on your box. Everything shown here is run against the real API by the product's own tests.

`)
	for i, s := range walkSteps {
		if s.Note != "" {
			n := 0
			for _, t := range walkSteps[:i+1] {
				if t.Note != "" {
					n++
				}
			}
			fmt.Fprintf(&b, "## %d. %s\n\n", n, s.Note)
		}
		b.WriteString(exampleOf(s))
		if s.Aside != "" {
			b.WriteString(s.Aside + "\n\n")
		}
	}
	b.WriteString(`## Things to know

- **Staging is not validation.** A staged value is checked for its type and range, and an unknown field is refused at once, but rules between fields and between objects, and a field left out that must be set, are checked by ` + "`GET /rest/validate`" + `, a dry run or a commit. Validate before you commit.
- **Warnings are acknowledged by code.** ` + "`acknowledge`" + ` lists the ` + "`W-`" + ` codes you accept. Only warnings that the commit itself introduces need it, and notices never do. A commit that changes how the box itself is reached, such as the management port, is refused unless it carries a ` + "`confirm`" + ` timer.
- **A commit may merge.** If the running configuration moved on after the candidate started, a commit merges the two field by field. Where both changed the same field the commit is ` + "`rejected`" + ` with ` + "`conflicts`" + `, and [rebase](../candidates/) settles them.
- **A candidate is yours.** ` + "`GET /rest/candidate`" + ` lists your own, so a client that lost its id can find it again.
- **Rolling back is a commit.** [Rollback](../commit/) makes a new revision with an old one's content. It does not rewrite history.
- **Rows are named by id.** Each object's page says whether a row can also be selected by a key.
`)
	return b.String()
}

func candidatesBody() string {
	var b strings.Builder
	b.WriteString("A candidate is a private copy of the configuration that changes are staged in. See [Making a change](../changes/) for how it is used. The `id` of a candidate goes in the `X-Flintwall-Candidate` header.\n\n")
	b.WriteString(endpointTable(
		endpoint{"POST", "/rest/candidate", "Start a candidate."},
		endpoint{"GET", "/rest/candidate", "List your candidates."},
		endpoint{"GET", "/rest/candidate/{id}", "Read one candidate."},
		endpoint{"DELETE", "/rest/candidate/{id}", "Discard a candidate."},
		endpoint{"POST", "/rest/candidate/{id}/undo", "Take back the last staged change."},
		endpoint{"POST", "/rest/candidate/{id}/redo", "Put back what undo took."},
		endpoint{"POST", "/rest/candidate/{id}/rebase", "Move the candidate onto the running revision."},
		endpoint{"GET", "/rest/diff", "What the candidate would change."},
		endpoint{"POST", "/rest/discard", "Discard a candidate, or only the changes to one object or row."},
	))
	b.WriteString("## Start, list and read\n\n`POST /rest/candidate` takes no body (or `{}`) and returns the candidate. `base` is the revision it started from, `pending` the number of staged changes, and `undo` and `redo` how many steps can be taken either way. `digest` changes whenever the staged content does.\n\n")
	b.WriteString(example("candidates", "new"))
	b.WriteString("The list is your own candidates, so a client that lost an id can find it again.\n\n")
	b.WriteString(example("candidates", "list"))
	b.WriteString("## Diff\n\n`GET /rest/diff` with the candidate header lists what the candidate would change, row by row and field by field, with the old and the new value and what changing each disturbs (`live`, `flap`, `restart` and so on). `?from=REV` compares against any past revision instead of the running one.\n\n")
	b.WriteString(example("candidates", "diff"))
	b.WriteString("## Undo and redo\n\nStaging is an undo history, one step to a change. Both return the candidate.\n\n")
	b.WriteString(example("candidates", "undo"))
	b.WriteString("## Rebase\n\nIf the running configuration has moved on since the candidate started, rebase moves the candidate's base to the running revision, so the next commit starts from what is running. Where a field changed both in the candidate and in the running configuration, rebase is refused and lists the conflicts, unless the body says who wins: `{\"resolve\": \"ours\"}` keeps the candidate's value and `{\"resolve\": \"theirs\"}` the running one.\n\n")
	b.WriteString(example("candidates", "rebase"))
	b.WriteString("## Discard\n\n`DELETE /rest/candidate/{id}` drops a candidate and everything staged in it. `POST /rest/discard` does the same for the candidate in the header; with `path`, and optionally `selector` (a row), in the body it drops only the changes under that object or to that row and leaves the rest, and returns the candidate.\n\n")
	b.WriteString(params(
		[3]string{"path", "body", "An object path, such as /ip/address. Only changes under it are dropped."},
		[3]string{"selector", "body", "With path: one row of it."},
	))
	b.WriteString(example("candidates", "discard-row"))
	b.WriteString(example("candidates", "delete"))
	return b.String()
}

func commitBody() string {
	var b strings.Builder
	b.WriteString("A commit checks a candidate, applies it and verifies the result, in that order, and records the new revision. The same request with `dry-run` stops before applying, so it is how you validate. `GET /rest/validate` is the same check with no body to send.\n\n")
	b.WriteString(endpointTable(
		endpoint{"GET", "/rest/validate", "Check a candidate as a whole and apply nothing; the same report as a dry run."},
		endpoint{"POST", "/rest/commit", "Validate and, unless it is a dry run, apply a candidate."},
		endpoint{"POST", "/rest/commit/confirm", "Accept a commit made with a confirm timer."},
		endpoint{"POST", "/rest/rollback", "A new commit with an old revision's content."},
	))
	b.WriteString("## Commit\n\n`POST /rest/commit` with the candidate header.\n\n")
	b.WriteString(params(
		[3]string{"message", "body", "Text kept with the revision in the history."},
		[3]string{"acknowledge", "body", "A list of W- codes the caller accepts. A warning the commit introduces and that is not listed holds the commit."},
		[3]string{"confirm", "body", "A duration, such as 30s or 5m. The commit is taken back by itself unless it is confirmed within it. A commit that changes how the box is reached must have one."},
		[3]string{"dry-run", "body", "true goes through every step except applying, and changes nothing. It is the only difference."},
		[3]string{"current-password", "body", "The password of the session's own user, given again. A web session must send it when its commit changes its own user's SSH keys or adds a way for that user to log in by key; any other commit ignores it."},
	))
	b.WriteString("The reply is the same report for a dry run and a commit:\n\n")
	b.WriteString(`| Field | Meaning |
|---|---|
| ` + "`status`" + ` | ` + "`applied`" + ` (a commit went through), ` + "`ok`" + ` (a dry run found nothing wrong), ` + "`no-change`" + `, ` + "`needs-ack`" + `, ` + "`refused`" + ` or ` + "`rejected`" + `. |
| ` + "`rows`" + ` | The diff: what the commit changes, row by row. |
| ` + "`problems`" + ` | Errors, warnings and notices, each with its code. |
| ` + "`plan`" + `, ` + "`impact`" + ` | What would be done to the system, and the largest disturbance in it. |
| ` + "`rev`" + ` | The new revision. A commit that applied only. |
| ` + "`conflicts`" + ` | Fields changed both in the candidate and since it began. Present when the commit is ` + "`rejected`" + ` for them. |
| ` + "`failed`" + ` | The step that stopped it, when the cause is not a list of problems. |

The status code follows the status, so a client that looks at nothing else cannot mistake a failure for a success:

| ` + "`status`" + ` | HTTP | Meaning |
|---|---|---|
| ` + "`applied`, `ok`, `no-change`" + ` | 200 | Done, or nothing to do. |
| ` + "`needs-ack`" + ` | 409 | Warnings need acknowledging. Add their codes to ` + "`acknowledge`" + ` and send it again. |
| ` + "`refused`" + ` | 403, 404 or 409 | Stopped before checking anything: no right, no such candidate, or a guard. |
| ` + "`rejected`" + ` | 422 | Validation found errors, or conflicts, or a step failed. |

`)
	b.WriteString(example("commit", "dry-run"))
	b.WriteString("Acknowledge the two warnings, and ask for a confirm timer:\n\n")
	b.WriteString(example("commit", "commit"))
	b.WriteString("A commit that validation stops answers `422` and applies nothing. This one staged a row with no `address`:\n\n")
	b.WriteString(example("commit", "rejected"))
	b.WriteString("## Confirm\n\nA commit with `confirm` is on trial. Until it is confirmed the box holds the way back, and `GET /rest/safe-mode` shows what is waiting and until when (`confirm.deadline`). `POST /rest/commit/confirm` accepts it, and sending nothing lets the box go back to the revision before when the time is up. With nothing waiting, confirm is refused with `409`.\n\n")
	b.WriteString(example("commit", "waiting"))
	b.WriteString(example("commit", "confirm"))
	b.WriteString("## Rollback\n\n`POST /rest/rollback` makes a new commit with the content of an old revision, so history is kept and the rollback can itself be rolled back. It takes `message`, `acknowledge` and `dry-run` as a commit does, and exactly one of:\n\n")
	b.WriteString(params(
		[3]string{"to", "body", "The revision to restore."},
		[3]string{"session", "body", "A session id: undo every commit that session made, in one rollback."},
	))
	b.WriteString("Revision `0` is the empty configuration. This dry run shows the row the first commit added being removed:\n\n")
	b.WriteString(example("commit", "rollback"))
	b.WriteString("\nA rollback leaves every existing user's password, SSH keys, second factor and API tokens as they are now, and the same for the administrator's keys and `root-login`: it never brings back a credential that was removed. A user it brings back has the old row, and a user it removes is removed. The report says what was kept, in a notice, so a client should show the notices.\n")
	return b.String()
}

func statusBody() string {
	var b strings.Builder
	b.WriteString("Read-only requests for what the box is doing and what was done to it. They need the `read` right.\n\n")
	b.WriteString(endpointTable(
		endpoint{"GET", "/rest/status", "The running revision, the newest revision and the alarms. It never waits for a commit to finish."},
		endpoint{"GET", "/rest/alarm", "Problems that need an operator."},
		endpoint{"GET", "/rest/history", "Commits, newest first."},
		endpoint{"GET", "/rest/history/{rev}", "One commit, with its diff."},
		endpoint{"GET", "/rest/history/diff", "Compare two revisions."},
		endpoint{"GET", "/rest/history/verify", "Check the history's hash chain."},
		endpoint{"GET", "/rest/audit", "The audit log."},
		endpoint{"GET", "/rest/audit/verify", "Check the audit log's hash chain."},
	))
	b.WriteString("## Status and alarms\n\n`running` is the revision in force and `head` the newest recorded; they differ while a commit waits for confirmation. `alarms` is the open ones, and `/rest/alarm` adds a count by severity. Alarms are acknowledged with an action on [`/system/health`](/reference/objects/system/health/).\n\n")
	b.WriteString(example("status", "status"))
	b.WriteString(example("status", "alarm"))
	b.WriteString("## History\n\nEvery commit is a revision. `GET /rest/history` lists them newest first.\n\n")
	b.WriteString(params(
		[3]string{"limit", "query", "The most to return. 0 or none is all of them, up to 10000."},
		[3]string{"session", "query", "Only the commits one session made."},
	))
	b.WriteString(example("status", "history"))
	b.WriteString("`GET /rest/history/{rev}` adds the commit's `diff`, and `GET /rest/history/diff?from=A&to=B` compares any two revisions.\n\n")
	b.WriteString(example("status", "history-one"))
	b.WriteString(example("status", "history-diff"))
	b.WriteString("Each commit records the hash of the one before it, so a change made to the record afterwards shows. `verify` checks the whole chain, and `ok` says whether it holds.\n\n")
	b.WriteString(example("status", "history-verify"))
	b.WriteString("## Audit\n\nThe audit log records who did what: logins, staged changes, commits, refusals. `GET /rest/audit` lists it, oldest first, narrowed by any of these query parameters.\n\n")
	b.WriteString(params(
		[3]string{"user", "query", "Only this user's entries."},
		[3]string{"event", "query", "Only this event, or events starting with it: commit matches commit.start and commit.record."},
		[3]string{"path", "query", "Only entries about this object path."},
		[3]string{"result", "query", "Only this result, such as success or refused."},
		[3]string{"via", "query", "Only this channel, such as api or cli."},
		[3]string{"from", "query", "Only entries from this time on."},
		[3]string{"to", "query", "Only entries before this time."},
		[3]string{"after", "query", "Only entries after this sequence number, to read the next page."},
		[3]string{"limit", "query", "The most to return, up to 10000."},
	))
	b.WriteString(example("status", "audit"))
	b.WriteString("The log is a hash chain too, and `GET /rest/audit/verify` checks it. `break` says where it fails, and is `null` when it holds.\n\n")
	b.WriteString(example("status", "audit-verify"))
	return b.String()
}

func configBody() string {
	var b strings.Builder
	b.WriteString("Export reads the running configuration out, import loads one into a candidate, and the schema and OpenAPI document describe the API itself.\n\n")
	b.WriteString(endpointTable(
		endpoint{"GET", "/rest/export", "The running configuration, as CLI commands or canonical JSON. Secrets are left out."},
		endpoint{"POST", "/rest/export", "The JSON form with secrets in it, encrypted under a passphrase."},
		endpoint{"POST", "/rest/import", "Load a configuration into a candidate. Nothing is applied."},
		endpoint{"GET", "/rest/schema", "Every object, field, type, default, range and impact."},
		endpoint{"GET", "/rest/schema/{path}", "One object's part of the schema: the same fields, for the one object."},
		endpoint{"GET", "/rest/openapi.json", "The OpenAPI 3.1 document."},
	))
	b.WriteString("## Export\n\n`GET /rest/export` answers with the configuration. The default and `format=cli` is text, one command to a line, that `import` takes back. `format=json` is the canonical JSON form.\n\n")
	b.WriteString(params(
		[3]string{"format", "query", "cli (the default) or json."},
		[3]string{"path", "query", "cli only: just this object and what is under it. Importing the result replaces only that."},
		[3]string{"candidate", "query", "cli only: export this candidate instead of the running configuration."},
		[3]string{"verbose", "query", "cli only: yes writes every field, defaults included."},
		[3]string{"show-secrets", "query", "cli only: yes writes secrets in clear text. Needs the right to see them."},
	))
	b.WriteString(example("config", "export-cli"))
	b.WriteString(example("config", "export-json"))
	b.WriteString("Neither form carries secrets by default. To move a configuration with its secrets, `POST /rest/export` with `{\"format\": \"json\", \"passphrase\": \"...\"}` encrypts them under the passphrase, which is sent in the body so it is never in a URL or a log.\n\n")
	b.WriteString("## Import\n\n`POST /rest/import` with the candidate header loads a configuration into the candidate, so it can be looked at with a diff and committed like any other change. It sends one of:\n\n")
	b.WriteString(params(
		[3]string{"text", "body", "A CLI export, as text."},
		[3]string{"mode", "body", "With text: merge adds to the configuration and replace (the default) makes the candidate match the text."},
		[3]string{"doc", "body", "A JSON export, as the object it is."},
		[3]string{"passphrase", "body", "With doc: the passphrase its secrets are encrypted under."},
		[3]string{"keep-node-specific", "body", "With doc: keep this box's own settings, such as its addresses, instead of taking the file's."},
	))
	b.WriteString(example("config", "import"))
	b.WriteString("## Schema and OpenAPI\n\n`GET /rest/schema` and `GET /rest/openapi.json` need no token. They describe the version of the box that serves them: the schema as `{\"schema-version\": N, \"objects\": [...]}`, one entry for every object, and the OpenAPI document with the same objects as paths and schemas. They are large, so they are not shown here.\n")
	return b.String()
}

func sessionsBody() string {
	var b strings.Builder
	b.WriteString("A session is a login that belongs to an interactive client, such as the command line or the console. It is what safe mode and an account's commit mode attach to. A request with a bearer token needs none, and its session headers are ignored: a token's requests are the token's own.\n\n")
	b.WriteString(endpointTable(
		endpoint{"POST", "/rest/session", "Start a session. Send its `id` as the X-Flintwall-Session header from then on."},
		endpoint{"DELETE", "/rest/session", "End the session in the header."},
		endpoint{"PATCH", "/rest/session", "Set the session's commit mode, staged or auto."},
		endpoint{"POST", "/rest/session/second-factor", "Give the one-time or recovery code a second-factor login needs first."},
		endpoint{"GET", "/rest/session/watch", "Held open until the session ends."},
		endpoint{"GET", "/rest/session/attach", "Held open: while it is, safe mode is kept alive."},
		endpoint{"GET", "/rest/safe-mode", "Who holds safe mode, and any commit waiting to be confirmed."},
		endpoint{"POST", "/rest/safe-mode", "Turn safe mode on or off, discard what it holds, or take it over."},
		endpoint{"POST", "/rest/safe-mode/heartbeat", "Keep safe mode alive. Counts only from the session that holds it."},
	))
	b.WriteString("## Sessions\n\n`POST /rest/session` takes optional `via`, `source`, `interactive` and `pid`, which a client uses to describe itself. What channel the session really came by is not the client's word: the box decides it.\n\n")
	b.WriteString(example("session", "start"))
	b.WriteString("`commit-mode` is `staged` (the default) or `auto`. In `auto` the client commits for itself after each change, and the commits are grouped so one `rollback` with `session` undoes them all.\n\n")
	b.WriteString(example("session", "mode"))
	b.WriteString("`GET /rest/session/watch` and `GET /rest/session/attach` answer at once with `{\"watching\": true}` or `{\"attached\": true}` and then keep the connection open. `watch` ends with `{\"ended\": true}` when the session is killed, and the session ends when the client closes it. When an `attach` connection closes, the grace period of safe mode starts.\n\n")
	b.WriteString("If the account's login needs a second factor, nothing works in the session except `POST /rest/session/second-factor` with `{\"code\": \"123456\"}`, ending the session, and watching it.\n\n")
	b.WriteString("## Safe mode\n\nSafe mode is how a box recovers from a change that cut its operator off: while it is on, the changes made in the session are held, and if the session is lost for longer than its grace period they are taken back. It needs a session that says it is interactive, because a script's session would end with the script and revert every time. `POST /rest/safe-mode` takes an `action`:\n\n")
	b.WriteString(params(
		[3]string{"action", "body", "on, off, discard (take back what safe mode holds) or takeover (take it over from another session)."},
		[3]string{"timeout", "body", "With on: how long it may last, such as 5m."},
	))
	b.WriteString(example("session", "safe-on"))
	b.WriteString("`GET /rest/safe-mode` shows who holds it, and, as `confirm`, a commit that is waiting to be confirmed.\n\n")
	b.WriteString(example("session", "safe-get"))
	b.WriteString(example("session", "safe-off"))
	b.WriteString(example("session", "end"))
	return b.String()
}

func managedBody() string {
	return "Managed state is how an addon keeps rows of its own in the configuration without staging them: it publishes a row it owns, sets the fields it has claimed, and withdraws the row, each at once. There is no candidate and no commit, and an operator's own settings are never overwritten. Only an addon acts through these paths, within what it was approved to reach.\n\n" +
		endpointTable(
			endpoint{"PATCH", "/rest/managed/{path}/{selector}", "Set the fields the caller has claimed on a row."},
			endpoint{"PATCH", "/rest/managed/{path}", "The same, on a singleton."},
			endpoint{"POST", "/rest/managed/{path}", "Publish a row the caller will own."},
			endpoint{"DELETE", "/rest/managed/{path}/{selector}", "Withdraw a published row."},
		) +
		"`{path}` is an object path, such as `interface/wireguard`, followed by the row. `PATCH` takes `if-revision=N` in the query to write only if the row is still at that revision. These paths take a JSON body of fields, as an object's `POST` does, and answer with what was written. They are not part of the interface a token is given.\n"
}

func objectsBody(reg *schema.Registry, metas []schema.ObjectMeta) string {
	var b strings.Builder
	b.WriteString(`Every object in the [settings reference](/reference/objects/) is served the same way, generated from its schema. Its page ends with a REST API section that lists its endpoints, says how a row is selected, and gives example request bodies.

| Kind | Endpoints |
|---|---|
| A table of rows | List and create at ` + "`/rest/PATH`" + `, read, change, replace and remove at ` + "`/rest/PATH/{selector}`" + `. |
| An ordered table | The same, and a row also has a position: ` + "`before`" + ` or ` + "`after`" + ` on a create, and ` + "`POST /rest/PATH/{selector}/move`" + `. Order matters, as in a firewall rule list. |
| One row that always exists | Read, change and replace at ` + "`/rest/PATH`" + `. It cannot be created or removed. |
| A view | Read only: what the system reports. |
| A personal object | Your own row, written at once with no candidate. |

Wherever there is a status, it is read at ` + "`/rest/PATH/status`" + ` or ` + "`/rest/PATH/{selector}/status`" + `, and an action is a ` + "`POST`" + ` to ` + "`.../action/NAME`" + `. Every object's list and read also take ` + "`view=effective`" + `, which adds what managed state and dynamic sources contribute, with where each value came from.

A row is selected by ` + "`{selector}`" + `: its id, which never changes, or, where the object has a key, that. A key with a slash in it is sent with the slash as ` + "`%2F`" + `. Reading a list gives only the fields that differ from their defaults, and a secret as whether it is set, never as its value.

A body names fields exactly as the Fields table of the object's page does, and a field that is not there is an error. ` + "`PATCH`" + ` changes the fields it names. ` + "`PUT`" + ` replaces the row, so a field left out goes back to its default. A row that was read can be sent back as it is: its ` + "`id`" + ` and ` + "`pos`" + ` are accepted when they are unchanged.

## Every object

| Object | Kind | What it is |
|---|---|---|
`)
	for _, m := range metas {
		kind := "table"
		switch {
		case m.Personal:
			kind = "personal"
		case m.View:
			kind = "view"
		case m.Kind == schema.Singleton:
			kind = "one row"
		case m.Kind == schema.Ordered:
			kind = "ordered table"
		}
		fmt.Fprintf(&b, "| [`%s`](%s#rest-api) | %s | %s |\n", m.Path, URL(m.Path), kind, cell(firstSentence(m.Help)))
	}
	b.WriteString("\n")
	return b.String()
}

var absLinkRE = regexp.MustCompile(`\]\((/[^)\s]*)\)`)

// relativize turns the site-absolute links of a page into links relative to the page, so the site
// works under any prefix its host serves it from. from is the page's own address, ending in a slash.
func relativize(md, from string) string {
	return absLinkRE.ReplaceAllStringFunc(md, func(m string) string {
		target := absLinkRE.FindStringSubmatch(m)[1]
		path, frag, hasFrag := strings.Cut(target, "#")
		if hasFrag {
			frag = "#" + frag
		}
		return "](" + relPath(from, path) + frag + ")"
	})
}

// relPath is the path from the directory from to the one to, both site-absolute and ending in a slash.
func relPath(from, to string) string {
	f := strings.Split(strings.Trim(from, "/"), "/")
	t := strings.Split(strings.Trim(to, "/"), "/")
	if f[0] == "" {
		f = nil
	}
	if t[0] == "" {
		t = nil
	}
	i := 0
	for i < len(f) && i < len(t) && f[i] == t[i] {
		i++
	}
	rel := strings.Repeat("../", len(f)-i) + strings.Join(t[i:], "/")
	if len(t) > i {
		rel += "/"
	}
	if rel == "" {
		return "./"
	}
	return rel
}
