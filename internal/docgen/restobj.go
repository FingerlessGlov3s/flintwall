package docgen

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// exRefID is shown for a reference to an object that has no key to name its rows by: the id of a row
// of that object, which a list or a create returns.
const exRefID = "01JD3GA2K4M6P8R0T2V4X6Z8BC"

// bodyField is one field of an example request body.
type bodyField struct {
	Name string
	JSON string // the value, as JSON
	// Ref is the object path of the row the value names, when it is a reference. A reference is
	// written as the row's key where the target has one, and as its id where it does not (KeyedRef
	// is false then).
	Ref      string
	KeyedRef bool
}

// refPath is the object a type refers to, looking through a list and an alternative.
func refPath(t schema.Type) (string, bool) {
	switch v := t.(type) {
	case schema.RefType:
		return v.Path, true
	case schema.ListType:
		return refPath(v.Elem)
	case schema.OrType:
		return refPath(v.Elem)
	}
	return "", false
}

// exampleOverrides are values for fields whose type's own example is not one the field accepts, or is
// not plausible: the type does not know the rule the field's object adds. Each is run by the tests.
var exampleOverrides = map[string]string{
	"/interface/bridge/vlan vlan-ids":      `["10", "20-29"]`,
	"/interface/wireguard/peer public-key": `"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`,
	"/routing/bgp/peer remote-address":     `"192.0.2.1"`,
	"/routing/community-list communities":  `["65001:100"]`,
	"/routing/ospf/area area-id":           `"0.0.0.1"`,
	"/routing/ospf/instance area":          `"0.0.0.1"`,
	"/routing/prefix-list prefixes":        `["192.0.2.0/24"]`,
	"/system/clock time":                   `"2026-01-02T15:04:05Z"`,
	"/system/disk scrub-schedule":          `"sun 03:00"`,
	"/system/disk new":                     `"serial:EXAMPLE0001"`,
	"/system/disk old":                     `"serial:EXAMPLE0002"`,
	"/system/disk disk":                    `"serial:EXAMPLE0001"`,
	"/system/disk/smart disk":              `"serial:EXAMPLE0001"`,
	"/system/disk/device disk":             `"serial:EXAMPLE0001"`,
	"/system/trigger/action object":        `"/interface/pppoe-client/wan0"`,
	"/system/trigger/condition object":     `"/interface/pppoe-client/wan0"`,
	"/system/addon file":                   `"example.fwa"`,
	"/system/ha fingerprint":               `"00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff"`,
	"/system/update be":                    `"fw-1.1.0"`,
	"/system/update id":                    `"0123456789abcdef"`,
	"/firewall/service-list dst-port":      `["443"]`,
}

// createExtras are fields a create body needs besides the required ones: the object's own rules ask
// for them in a working row (a source NAT needs the address to translate to). The tests stage each and
// check the dry run finds nothing wrong with the row.
var createExtras = map[string][][2]string{
	"/firewall/nat":          {{"to-addresses", `"203.0.113.1"`}},
	"/firewall/mangle":       {{"new-packet-mark", `"voip"`}},
	"/routing/nexthop":       {{"gateway", `"192.0.2.1"`}},
	"/ip/route":              {{"gateway", `["192.0.2.1"]`}},
	"/ipv6/route":            {{"gateway", `["2001:db8::1"]`}},
	"/routing/rule":          {{"table", `"main"`}},
	"/ip/dns/static":         {{"address", `"192.0.2.53"`}},
	"/queue/htb":             {{"interface", `"eth0"`}},
	"/ipv6/nd/prefix":        {{"prefix", `"2001:db8:1::/64"`}},
	"/system/trigger/action": {{"object", `"/interface/pppoe-client/wan0"`}},
}

// createNeeds are fields a create body carries although the schema does not mark them required, because
// the object's rule asks for one of two places (a peer's remote-as is its own or its template's). Unlike
// createExtras they do not make the row a working one: other rules may still find it incomplete.
var createNeeds = map[string][][2]string{
	"/routing/bgp/peer": {{"remote-as", `65551`}},
}

// exampleField is the example of one field: the type's own example, with a reference written as a
// row of its target, and any override.
func exampleField(reg *schema.Registry, o *schema.Object, f *schema.Field) bodyField {
	if v, ok := exampleOverrides[o.Path+" "+f.Name]; ok {
		return bodyField{Name: f.Name, JSON: v}
	}
	ref, isRef := refPath(f.Type)
	if !isRef {
		if strings.HasSuffix(f.Name, "interface") && f.Type.Meta().Kind == "string" && f.Type.Meta().MaxLen == 15 {
			// An interface name: the type's own example is a placeholder word.
			return bodyField{Name: f.Name, JSON: `"eth0"`}
		}
		return bodyField{Name: f.Name, JSON: f.Type.Example().String()}
	}
	target := reg.Object(ref)
	one, keyed := jsonString(exRefID), false
	if target != nil && target.Key != "" {
		if kf := target.Field(target.Key); kf != nil {
			one, keyed = kf.Type.Example().String(), true
		}
	}
	js := one
	if _, isList := f.Type.(schema.ListType); isList {
		js = "[" + one + "]"
	}
	return bodyField{Name: f.Name, JSON: js, Ref: ref, KeyedRef: keyed}
}

func jsonString(s string) string { return `"` + s + `"` }

// createBody is the body that stages a new row: every required field, and, where none is required,
// one optional field, so the example is never empty when the object has fields at all.
func createBody(reg *schema.Registry, o *schema.Object) []bodyField {
	var out []bodyField
	for i := range o.Fields {
		if f := &o.Fields[i]; f.Required {
			out = append(out, exampleField(reg, o, f))
		}
	}
	for _, e := range createExtras[o.Path] {
		out = append(out, bodyField{Name: e[0], JSON: e[1]})
	}
	for _, e := range createNeeds[o.Path] {
		out = append(out, bodyField{Name: e[0], JSON: e[1]})
	}
	if len(out) == 0 {
		if f, _, ok := schema.ExampleChange(o); ok {
			out = append(out, exampleField(reg, o, f))
		}
	}
	return out
}

// changeBody is a body that changes one field of an existing row: a field that can be changed, and
// whose example is not its default, so the change is a real one. There is none for an object whose
// fields are all required, fixed at creation or conditional.
func changeBody(reg *schema.Registry, o *schema.Object) []bodyField {
	f, _, ok := schema.ExampleChange(o)
	if !ok {
		return nil
	}
	return []bodyField{exampleField(reg, o, f)}
}

// argsBody is the body of an action: its required arguments, or, where none is required and it has
// some, the first.
func argsBody(reg *schema.Registry, o *schema.Object, a schema.Action) []bodyField {
	var out []bodyField
	for i := range a.Args {
		if f := &a.Args[i]; f.Required {
			out = append(out, exampleField(reg, o, f))
		}
	}
	if len(out) == 0 && len(a.Args) > 0 {
		out = append(out, exampleField(reg, o, &a.Args[0]))
	}
	return out
}

// renderBody writes a body as JSON, one field to a line.
func renderBody(fs []bodyField) string {
	if len(fs) == 0 {
		return "{}"
	}
	var b strings.Builder
	b.WriteString("{\n")
	for i, f := range fs {
		sep := ","
		if i == len(fs)-1 {
			sep = ""
		}
		fmt.Fprintf(&b, "  %s: %s%s\n", jsonString(f.Name), compactJSON(f.JSON), sep)
	}
	b.WriteString("}")
	return b.String()
}

// selectorExample is a row's selector as it goes in a path.
func selectorExample(reg *schema.Registry, o *schema.Object) (id, key string) {
	id = exRow
	if o.Key != "" {
		if kf := o.Field(o.Key); kf != nil {
			s := kf.Type.Example().String()
			s = strings.Trim(s, `"`)
			key = url.PathEscape(s)
			// A slash in a key is one segment, so it is sent as %2F.
			key = strings.ReplaceAll(key, "/", "%2F")
		}
	}
	return id, key
}

// endpoint is one row of an object's endpoint table.
type endpoint struct{ Method, Path, What string }

// endpoints lists what the API serves for an object, as the handler routes it.
func endpoints(m schema.ObjectMeta) []endpoint {
	base := "/rest" + m.Path
	sel := base + "/{selector}"
	var out []endpoint
	add := func(method, path, what string) { out = append(out, endpoint{method, path, what}) }
	switch {
	case m.Personal:
		add("GET", base, "Read your own row.")
		add("PATCH", base, "Change your own row. It takes effect at once: there is no candidate and nothing to commit.")
	case m.View && m.Kind == schema.Singleton:
		add("GET", base, "Read what the system reports. This object can't be written.")
	case m.View:
		add("GET", base, "List what the system reports, as `rows`. This object can't be written.")
		add("GET", sel, "Read one row, selected by its `name`.")
	case m.Kind == schema.Singleton:
		add("GET", base, "Read the object. `view=effective` adds managed and dynamic values, each with where it came from.")
		add("PATCH", base, "Stage changes to the fields in the body. Fields left out keep their values.")
		add("PUT", base, "Stage a whole-form save: fields left out go back to their defaults.")
		if len(m.Status) > 0 {
			add("GET", base+"/status", "Read the live status.")
		}
	default:
		add("GET", base, "List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from.")
		if m.Kind == schema.Ordered {
			add("POST", base, "Stage a new row. `before` or `after`, a row's selector, in the query puts it in that place; without either it goes last.")
		} else {
			add("POST", base, "Stage a new row.")
		}
		add("GET", sel, "Read one row.")
		add("PATCH", sel, "Stage changes to the fields in the body. Fields left out keep their values.")
		add("PUT", sel, "Stage a whole-form save of the row: fields left out go back to their defaults.")
		add("DELETE", sel, "Stage removing the row. It is refused while another row refers to it.")
		if len(m.Status) > 0 {
			add("GET", sel+"/status", "Read the row's live status.")
		}
		if m.Kind == schema.Ordered {
			add("POST", sel+"/move", "Stage a new position: `before` or `after` in the body, a row's selector.")
		}
	}
	for _, a := range m.Actions {
		p := sel + "/action/" + a.Name
		if m.Kind == schema.Singleton || m.View && m.Path == "/system/drift" {
			p = base + "/action/" + a.Name
		}
		add("POST", p, "Run `"+a.Name+"`.")
	}
	return out
}

// restSection is the REST API section of an object's page.
func restSection(reg *schema.Registry, m schema.ObjectMeta) string {
	o := reg.Object(m.Path)
	var b strings.Builder
	b.WriteString("## REST API\n\n")
	b.WriteString("How to reach the API, sign in and stage a change is on the [REST API](/reference/rest/) pages. This object is served at:\n\n")
	b.WriteString("| Method | Path | What it does |\n|---|---|---|\n")
	for _, e := range endpoints(m) {
		fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n", e.Method, e.Path, cell(e.What))
	}
	b.WriteString("\n")
	writes := !m.View && !m.Personal
	if m.Kind != schema.Singleton && !m.Personal {
		id, key := selectorExample(reg, o)
		b.WriteString("### Selecting a row\n\n")
		fmt.Fprintf(&b, "`{selector}` is the row's id, which a list or a create returns: `/rest%s/%s`.", m.Path, id)
		switch {
		case m.View:
			b.WriteString(" A view's rows are selected by their `name`.")
		case key != "":
			fmt.Fprintf(&b, " A row can also be selected by its `%s`: `/rest%s/%s`. Send a slash in a selector as `%%2F`.", m.Key, m.Path, key)
		default:
			b.WriteString(" This object has no key, so the id is the only way to select a row.")
		}
		b.WriteString("\n\n")
	}
	if !writes {
		if m.Personal {
			b.WriteString("### Changing your row\n\nSend the fields to change. Every field in the Fields table above is accepted, and read-only status fields are never sent.\n\n")
			if body := changeBody(reg, o); body != nil {
				fmt.Fprintf(&b, "```json\n%s\n```\n\n", renderBody(body))
			}
		}
		b.WriteString(actionSections(reg, m, o))
		return relativize(b.String(), URL(m.Path))
	}
	var fixed []string
	for _, f := range m.Fields {
		if f.Immutable {
			fixed = append(fixed, "`"+f.Name+"`")
		}
	}
	accept := "Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met."
	if len(fixed) > 0 {
		accept += " These can be set when the row is created and not changed after: " + strings.Join(fixed, ", ") + "."
	} else {
		accept += " Every field can be changed after the row is created."
	}
	if m.Kind != schema.Singleton {
		b.WriteString("### Creating a row\n\n")
		b.WriteString("`POST /rest" + m.Path + "` with the `X-Flintwall-Candidate` header and a JSON body of fields. ")
		if cb := createBody(reg, o); len(cb) > 0 {
			required := false
			for _, f := range m.Fields {
				required = required || f.Required
			}
			if required {
				b.WriteString("The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.\n\n")
			} else {
				b.WriteString("No field is required; this example shows one.\n\n")
			}
			fmt.Fprintf(&b, "```json\n%s\n```\n\n", renderBody(cb))
			if refs := refNotes(reg, cb); refs != "" {
				b.WriteString(refs + "\n\n")
			}
		} else {
			b.WriteString("This object has no fields, so the body is `{}`.\n\n")
		}
		b.WriteString(accept + "\n\n")
	}
	b.WriteString("### Changing a row\n\n")
	verb := "`PATCH /rest" + m.Path + "/{selector}`"
	if m.Kind == schema.Singleton {
		verb = "`PATCH /rest" + m.Path + "`"
	}
	b.WriteString(verb + " with the `X-Flintwall-Candidate` header and only the fields to change.")
	if cb := changeBody(reg, o); cb != nil {
		fmt.Fprintf(&b, "\n\n```json\n%s\n```\n\n", renderBody(cb))
		if refs := refNotes(reg, cb); refs != "" {
			b.WriteString(refs + "\n\n")
		}
	} else {
		b.WriteString(" Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.\n\n")
	}
	if m.Kind == schema.Singleton {
		b.WriteString(accept + "\n\n")
	}
	b.WriteString("`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.\n\n")
	b.WriteString(actionSections(reg, m, o))
	return relativize(b.String(), URL(m.Path))
}

// refNotes says what a reference in an example body stands for.
func refNotes(reg *schema.Registry, fs []bodyField) string {
	var notes []string
	seen := map[string]bool{}
	for _, f := range fs {
		if f.Ref == "" || seen[f.Ref] {
			continue
		}
		seen[f.Ref] = true
		how := "its id"
		if f.KeyedRef {
			how = "its key, or its id"
		}
		notes = append(notes, fmt.Sprintf("`%s` names a row of `%s`, by %s.", f.Name, f.Ref, how))
	}
	sort.Strings(notes)
	return strings.Join(notes, " ")
}

// actionSections describes how to run each action: its URL and, for one with arguments, a body.
func actionSections(reg *schema.Registry, m schema.ObjectMeta, o *schema.Object) string {
	if len(m.Actions) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("### Running actions\n\nAn action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.\n\n")
	for _, a := range m.Actions {
		act := o.Actions
		var decl schema.Action
		for _, x := range act {
			if x.Name == a.Name {
				decl = x
			}
		}
		fmt.Fprintf(&b, "#### `%s` {#rest-action-%s}\n\n", a.Name, slug(a.Name))
		if len(decl.Args) == 0 {
			b.WriteString("Takes no arguments: send no body, or `{}`.\n\n")
			continue
		}
		body := argsBody(reg, o, decl)
		any := false
		for _, f := range decl.Args {
			any = any || f.Required
		}
		if any {
			b.WriteString("The arguments in the Actions section above are accepted; the required ones are shown.\n\n")
		} else {
			b.WriteString("Every argument is optional; one is shown.\n\n")
		}
		fmt.Fprintf(&b, "```json\n%s\n```\n\n", renderBody(body))
	}
	return b.String()
}

// otherFamily is a value of the other address family for a field that takes either, so a page that
// shows an IPv6 address shows the IPv4 form too (and the reverse). It returns "" for a field that takes
// one family or no address at all.
func otherFamily(t schema.Type, shown string) string {
	switch v := t.(type) {
	case schema.ListType:
		return otherFamily(v.Elem, shown)
	case schema.OrType:
		return otherFamily(v.Elem, shown)
	}
	m := t.Meta()
	if m.Family != "" {
		return ""
	}
	isV6 := strings.Contains(shown, ":")
	if m.Kind == "endpoint" || m.Kind == "range" || m.Kind == "ip" || m.Kind == "prefix" || m.Kind == "host" || m.Kind == "gateway" || m.Kind == "addr-match" || m.Kind == "nat-target" {
		if isV6 {
			switch m.Kind {
			case "endpoint":
				return "192.0.2.1:51820"
			case "range":
				return "192.0.2.1-192.0.2.9"
			case "prefix":
				if m.AllowHost {
					return "192.0.2.1/24"
				}
				return "192.0.2.0/24"
			case "addr-match", "nat-target":
				return "192.0.2.0/24"
			}
			return "192.0.2.1"
		}
		switch m.Kind {
		case "endpoint":
			return "[2001:db8::1]:51820"
		case "range":
			return "2001:db8::1-2001:db8::ff"
		case "prefix", "addr-match", "nat-target":
			return "2001:db8::/32"
		}
		return "2001:db8::1"
	}
	return ""
}

// familyNotes says, for each address field of a body that takes both families, what the other family's
// value looks like.
func familyNotes(o *schema.Object, fs []bodyField) string {
	var notes []string
	for _, bf := range fs {
		f := o.Field(bf.Name)
		if f == nil || bf.Ref != "" {
			continue
		}
		shown := strings.Trim(bf.JSON, `[]"`)
		if i := strings.Index(shown, `"`); i >= 0 {
			shown = shown[:i]
		}
		if alt := otherFamily(f.Type, shown); alt != "" {
			notes = append(notes, fmt.Sprintf("`%s` takes IPv4 as well as IPv6: `%s`.", bf.Name, alt))
		}
	}
	return strings.Join(notes, " ")
}
