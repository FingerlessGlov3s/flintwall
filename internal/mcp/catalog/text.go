package catalog

import (
	"fmt"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/mcp/proto"
	"flintwall.org/flintwall/internal/schema"
)

// Instructions is what server/discover tells a client about using this server.
const Instructions = `This server manages a Flintwall firewall. Every tool runs the box's own REST API as your token, so you can do exactly what the token may, and every change is audited under its name. Only the tools your token can use are listed: if a tool named below is missing from your list, your token cannot do that, so tell the user rather than working around it.

- Read the schema first. fw_schema with no path lists the object paths; with a path it gives the fields (type, range, default, impact class), status and actions. Every other tool takes those paths and names. Do not guess field names.
- Changes are staged in a candidate, which you name on every call: start one with fw_candidate_create and pass its handle as candidate. There are no sessions; nothing reaches the box until fw_commit.
- Before committing, check: fw_diff shows the changes, fw_validate (or fw_commit with dry-run) runs every check and shows the plan and its impact.
- A commit, a rollback, a change to safe mode, an action that disrupts or destroys, and removing a row ask the user to confirm through your client, with a summary of what will happen. Never try to get around that. If your client cannot ask, nothing is applied: the change stays staged and the user reviews and commits it in the web UI.
- Warnings (codes starting W-) block a commit until acknowledged. Explain each to the user and pass its code in acknowledge only with their agreement.
- A result with isError true is a refusal or a problem: its problems name a code (E- refuses, W- warns), the object path, the field and the reason. Fix what it names and try again; nothing was changed by the refused call.
- The flintwall://docs/ resources explain the workflow, the impact classes and every code.`

// Prompts are the task starters this server offers.
var Prompts = []proto.Prompt{
	{Name: "review-pending-changes", Title: "Review pending changes",
		Description: "Explain what a candidate would change, check it, and say whether it is safe to commit.",
		Arguments:   []proto.PromptArgument{{Name: "candidate", Description: "The candidate's handle.", Required: true}}},
	{Name: "diagnose-connectivity", Title: "Diagnose connectivity",
		Description: "Work out why traffic between two places does not flow, from status, rules, routes and logs, without changing anything.",
		Arguments: []proto.PromptArgument{{Name: "source", Description: "Where the traffic comes from: an address, a network or an interface.", Required: true},
			{Name: "destination", Description: "Where it goes: an address and, if it matters, a port and protocol.", Required: true}}},
	{Name: "add-firewall-rule", Title: "Add a firewall rule",
		Description: "Stage a firewall rule from a plain description, check it, and commit it with the user's confirmation.",
		Arguments:   []proto.PromptArgument{{Name: "description", Description: "What the rule should allow or block, in words.", Required: true}}},
}

// PromptText is a prompt's message, with its arguments filled in. ok is false for an unknown prompt or a
// missing required argument.
func PromptText(name string, args map[string]string) (string, bool) {
	for _, p := range Prompts {
		if p.Name != name {
			continue
		}
		for _, a := range p.Arguments {
			if a.Required && strings.TrimSpace(args[a.Name]) == "" {
				return "", false
			}
		}
		switch name {
		case "review-pending-changes":
			return fmt.Sprintf("Review candidate %s on this Flintwall box. Call fw_diff with it to see every change, and fw_schema on each object path it touches to understand the fields and their impact classes. Then call fw_validate with it. Explain to me, plainly, what would change, what it would disturb (the impact classes), every warning and what accepting it means, and any problem that would refuse the commit. Do not commit anything.", args["candidate"]), true
		case "diagnose-connectivity":
			return fmt.Sprintf("Traffic from %s to %s is not getting through this Flintwall box. Find out why without changing anything: read fw_status and fw_alarms, use fw_schema to find the interface, routing, firewall and NAT objects, read their config and status with fw_get (view status, and kernel where the object has it), and use read-only actions (fw_schema shows which are read-only) such as lookups or traces. Explain what you found, and if a change would fix it, describe it but do not stage or commit it until I ask.", args["source"], args["destination"]), true
		case "add-firewall-rule":
			return fmt.Sprintf("Add a firewall rule to this Flintwall box: %s. First read fw_schema for the firewall rule objects to learn their fields, then read the existing rules with fw_get so the new one goes in the right place (order matters: the first match wins). Start a candidate with fw_candidate_create, stage the rule with fw_add (and fw_move if it must sit elsewhere), then run fw_validate and fw_commit with dry-run, and show me the diff and the impact. Only then call fw_commit without dry-run, which asks me to confirm.", args["description"]), true
		}
	}
	return "", false
}

// DocTopics are the flintwall://docs/{topic} resources, by topic, with a title. codes is the box's own
// list of codes, served by the REST API.
var DocTopics = map[string]string{
	"workflow": "How a change is made through this server",
	"impact":   "What the impact classes mean",
	"codes":    "Every error, warning and notice code",
	"tools":    "Every tool this server has, and the REST routes it does not serve",
}

// Doc is a docs topic's text, other than codes, which comes from the REST API.
func Doc(reg *schema.Registry, topic string) (string, bool) {
	switch topic {
	case "workflow":
		return "# Making a change\n\n" + Instructions + "\n\nA typical change:\n\n1. fw_schema to find the object and its fields.\n2. fw_get to read what is there now.\n3. fw_candidate_create; keep the handle.\n4. fw_set, fw_add, fw_delete or fw_move, each with the handle.\n5. fw_diff and fw_validate (or fw_commit with dry-run).\n6. fw_commit, which asks the user to confirm. Give a message; give confirm (such as 5m) for a change that could cut off access, then fw_commit_confirm once the box still answers.\n7. If something is wrong afterwards: fw_history, then fw_rollback.\n", true
	case "impact":
		return "# Impact classes\n\nEvery field and every planned step has an impact class, from least to most disturbing:\n\n- live: nothing is disturbed.\n- peer: one peer or session is reset.\n- flap: the object goes down briefly.\n- restart: a daemon restarts.\n- recreate: the interface is destroyed and made again.\n\nA commit's report gives the largest; fw_commit's max-impact refuses a commit above a class. Actions have their own words: one that disrupts drops traffic or a session, one that destroys loses data. Both ask the user to confirm.\n", true
	case "tools":
		return Reference(reg), true
	}
	return "", false
}

// Reference is the tool reference in Markdown, from the same data tools/list serves: the docs generator
// writes it as a page, and flintwall://docs/tools serves it.
func Reference(reg *schema.Registry) string {
	specs := Tools(reg)
	var b strings.Builder
	b.WriteString("The MCP endpoint is at `/mcp` on the API service, when the service's `mcp` setting is on. It speaks MCP protocol revision " + proto.Version + ", statelessly: every request carries an API token as a bearer token, and every tool runs the REST API as that token. A tool the token can never use is not listed.\n\n")
	b.WriteString("Tools that apply a change ask the user to confirm through the client first. A client that cannot ask gets an error result, and nothing is applied.\n\n")
	// A-1565, A-5711: the API service's own limits hold /mcp as they hold REST.
	b.WriteString("Requests are held to the API service's own limits, as REST requests are: `login-rate` for bad tokens from one source, and `token-request-rate` and `token-request-burst` for each valid token, REST and MCP counted together. Over either, the answer is HTTP 429 with `Retry-After`, before any tool runs.\n\n")
	b.WriteString("| Tool | What it does | Needs | Hints | Asks to confirm |\n|---|---|---|---|---|\n")
	for _, s := range specs {
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s |\n", s.Tool.Name, s.Tool.Title, s.Perm, hintWords(s.Tool.Annotations), confirmWords(s.Confirm))
	}
	for _, s := range specs {
		fmt.Fprintf(&b, "\n## %s\n\n%s\n\n", s.Tool.Name, s.Tool.Description)
		b.WriteString(argTable(s))
		var routes []string
		for _, r := range s.Routes {
			routes = append(routes, "`"+r.String()+"`")
		}
		fmt.Fprintf(&b, "\nREST: %s.\n", strings.Join(routes, ", "))
	}
	b.WriteString("\n## REST routes with no tool\n\n| Route | Why |\n|---|---|\n")
	keys := make([]string, 0, len(Excluded))
	for k := range Excluded {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "| `%s` | %s |\n", k, Excluded[k])
	}
	return b.String()
}

func hintWords(a *proto.Annotations) string {
	if a == nil {
		return ""
	}
	var w []string
	if a.ReadOnlyHint != nil && *a.ReadOnlyHint {
		w = append(w, "read-only")
	}
	if a.DestructiveHint != nil && *a.DestructiveHint {
		w = append(w, "destructive")
	}
	if a.IdempotentHint != nil && *a.IdempotentHint {
		w = append(w, "idempotent")
	}
	return strings.Join(w, ", ")
}

func confirmWords(c string) string {
	switch c {
	case ConfirmAlways:
		return "yes"
	case ConfirmUnlessDryRun:
		return "unless dry-run"
	case ConfirmByAction:
		return "for actions that disrupt or destroy"
	case ConfirmChanging:
		return "all but heartbeat"
	}
	return "no"
}

// argTable is a tool's arguments, from its input schema.
func argTable(s Spec) string {
	var sch struct {
		Properties map[string]map[string]any `json:"properties"`
		Required   []string                  `json:"required"`
	}
	if err := unmarshal(s.Tool.InputSchema, &sch); err != nil || len(sch.Properties) == 0 {
		return "No arguments.\n"
	}
	req := map[string]bool{}
	for _, r := range sch.Required {
		req[r] = true
	}
	names := make([]string, 0, len(sch.Properties))
	for n := range sch.Properties {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("| Argument | Type | Required | What it is |\n|---|---|---|---|\n")
	for _, n := range names {
		p := sch.Properties[n]
		typ := fmt.Sprint(p["type"])
		if e, ok := p["enum"].([]any); ok {
			var vs []string
			for _, v := range e {
				vs = append(vs, fmt.Sprint(v))
			}
			typ = strings.Join(vs, ", ")
		}
		r := ""
		if req[n] {
			r = "yes"
		}
		desc, _ := p["description"].(string)
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", n, typ, r, strings.ReplaceAll(desc, "|", "\\|"))
	}
	return b.String()
}
