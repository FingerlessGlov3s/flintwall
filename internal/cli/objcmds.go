package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

func (c *CLI) object(n *Node, o *Object, cmd string, args []string) error {
	if o.Personal && (cmd == "set" || cmd == "unset") {
		return c.personal(o, cmd, args)
	}
	// A view has no rows to add or remove, so a verb the generic commands refuse there is the
	// object's own action when it has one (a boot environment's remove): the action is not hidden by the verb.
	if !c.allowed(o, cmd) {
		if a := o.Action(cmd); a != nil {
			return c.action(o, a, args)
		}
	}
	switch cmd {
	case "print":
		return c.print(o, args)
	case "status":
		return c.print(o, append([]string{"status"}, args...))
	case "get":
		return c.get(o, args)
	case "add":
		return c.add(o, args, nil)
	case "copy":
		return c.copyRow(o, args)
	case "set":
		return c.set(o, args)
	case "unset":
		return c.unset(o, args)
	case "remove":
		return c.forEach(o, args, false, func(id string, _ []string) error {
			return c.send(http.MethodDelete, RestPath(o.Path, id), nil)
		})
	case "enable", "disable":
		return c.forEach(o, args, false, func(id string, _ []string) error {
			return c.send(http.MethodPatch, rowTarget(o, id), map[string]any{"disabled": cmd == "disable"})
		})
	case "comment":
		return c.forEach(o, args, true, func(id string, rest []string) error {
			if len(rest) != 1 {
				return usageErr("comment <selector> \"text\"")
			}
			return c.send(http.MethodPatch, rowTarget(o, id), map[string]any{"comment": rest[0]})
		})
	case "move":
		return c.forEach(o, args, true, func(id string, rest []string) error {
			body := map[string]any{}
			for _, w := range rest {
				k, v, ok := strings.Cut(w, "=")
				if !ok || (k != "before" && k != "after") {
					return usageErr("move <selector> before=<selector> or after=<selector>")
				}
				ids, _, err := c.pick(o, []string{v})
				if err != nil {
					return err
				}
				body[k] = ids[0]
			}
			return c.send(http.MethodPost, RestPath(o.Path, id, "move"), body)
		})
	case "action":
		// An object's own command whose name is also a verb above: /system/clock set, /system/snapshot add
		// and remove, a lease's remove. "action" names it, so none is out of the CLI's reach.
		if len(args) == 0 {
			return usageErr("action <name> [arguments]")
		}
		a := o.Action(args[0])
		if a == nil {
			return c.unknown(n, args[0])
		}
		return c.action(o, a, args[1:])
	case "monitor":
		return c.monitor(o, args)
	case "export":
		return c.export(o.Path, args)
	}
	if a := o.Action(cmd); a != nil {
		return c.action(o, a, args)
	}
	return c.unknown(n, cmd)
}

func rowTarget(o *Object, id string) string {
	if o.Singleton() {
		return RestPath(o.Path)
	}
	return RestPath(o.Path, id)
}

// send makes a change through the candidate, and turns a refusal into an error.
func (c *CLI) send(method, target string, body any) error {
	r, err := c.c.Do(method, target, body, true)
	if err != nil {
		return err
	}
	if err := fromResponse(r); err != nil {
		return err
	}
	if c.o.JSON && bytes.Contains(r.Body, []byte(`"revealed"`)) {
		// A set that generated a value, such as secret=auto on a restored API token, shows it once: in --json
		// the whole reply, as add writes it, or the value is lost (exp-secrets, A-5731).
		c.out.Write(r.Body)
	}
	c.showRevealed(r)
	return nil
}

// showRevealed writes what a write generated and shows once (a new API token's secret, a named secret's
// generated value), as the reply carried it: in a plain session only, as --json writes the whole reply. It is
// written to this session's output and nowhere else, never to history, the audit log or a later show. At a
// terminal the note comes first on the same stream; with output that is not a terminal the value alone is on
// standard output, so a script can take it, and the note is on standard error.
func (c *CLI) showRevealed(r Response) {
	if c.o.JSON {
		return
	}
	var reply struct {
		Revealed []struct {
			Path  string `json:"path"`
			Field string `json:"field"`
			Value string `json:"value"`
		} `json:"revealed"`
	}
	if r.JSON(&reply) != nil || len(reply.Revealed) == 0 {
		return
	}
	note := "note: Shown once. It can't be shown again: copy it now.\n"
	if c.o.Term != nil {
		fmt.Fprint(c.out, note)
	} else {
		fmt.Fprint(c.errw, note)
	}
	for _, v := range reply.Revealed {
		label := v.Field
		if v.Path == "/system/user/api-token" {
			label = "token"
		}
		fmt.Fprintf(c.out, "%s: %s\n", label, v.Value)
	}
}

// forEach runs a change on each selected row. A where selector can hit many rows, so it
// says how many it staged.
func (c *CLI) forEach(o *Object, args []string, needRest bool, f func(id string, rest []string) error) error {
	ids, rest, err := c.pickRows(o, args, true)
	if err != nil {
		var nm *noMatchError
		if errors.As(err, &nm) {
			if c.o.Term != nil {
				fmt.Fprintf(c.out, "notice: %v, so nothing was staged\n", nm)
				return nil
			}
			return &exitError{code: ExitError, msg: nm.Error() + ": nothing was staged"}
		}
		return err
	}
	if needRest && len(rest) == 0 {
		return usageErr("%s: what to do with it is missing", o.Path)
	}
	for _, id := range ids {
		if err := f(id, rest); err != nil {
			return err
		}
	}
	if len(args) > 0 && args[0] == "where" && c.o.Term != nil {
		fmt.Fprintf(c.out, "staged on %d rows\n", len(ids))
	}
	return nil
}

// assignments reads field=value words. A secret given with no value is asked for with no
// echo, twice for a password, interactively. field=<< reads a multi-line value.
func (c *CLI) assignments(o *Object, words []string, current func(string) any) (map[string]any, map[string]string, error) {
	out := map[string]any{}
	place := map[string]string{}
	for _, w := range words {
		name, val, ok := strings.Cut(w, "=")
		if !ok {
			return nil, nil, usageErr("%q isn't field=value", w)
		}
		if name == "before" || name == "after" {
			place[name] = val
			continue
		}
		op := ""
		switch {
		case strings.HasSuffix(name, "+"):
			name, op = strings.TrimSuffix(name, "+"), "+"
		case strings.HasSuffix(name, "-"):
			name, op = strings.TrimSuffix(name, "-"), "-"
		}
		name, err := c.checkField(o, name)
		if err != nil {
			return nil, nil, err
		}
		f := o.Field(name)
		if val == "<<" {
			if val, err = c.readBlock(name); err != nil {
				return nil, nil, err
			}
		}
		if f.Secret && val == "" {
			if val, err = c.askSecret(name, true); err != nil {
				return nil, nil, err
			}
		}
		v := textInput(f.Type, val)
		if op != "" {
			if f.Type.Kind != "list" {
				return nil, nil, usageErr("%s isn't a list, so %s%s= means nothing", name, name, op)
			}
			items, _ := current(name).([]any)
			add, _ := v.([]any)
			if op == "+" {
				items = append(items, add...)
			} else {
				var keep []any
				for _, it := range items {
					drop := false
					for _, a := range add {
						if n, _ := compare(*f.Type.Elem, valueText(*f.Type.Elem, it), valueText(*f.Type.Elem, a)); n == 0 {
							drop = true
						}
					}
					if !drop {
						keep = append(keep, it)
					}
				}
				items = keep
			}
			if items == nil {
				items = []any{}
			}
			v = items
		}
		out[name] = v
	}
	return out, place, nil
}

func (c *CLI) add(o *Object, args []string, base map[string]any) error {
	fields, place, err := c.assignments(o, args, func(string) any { return nil })
	if err != nil {
		return err
	}
	for k, v := range base {
		if _, set := fields[k]; !set {
			fields[k] = v
		}
	}
	target := RestPath(o.Path)
	if len(place) > 0 {
		q := url.Values{}
		for k, v := range place {
			ids, _, err := c.pick(o, []string{v})
			if err != nil {
				return err
			}
			q.Set(k, ids[0])
		}
		target += "?" + q.Encode()
	}
	r, err := c.c.Do(http.MethodPost, target, fields, true)
	if err != nil {
		return err
	}
	if err := fromResponse(r); err != nil {
		return err
	}
	if c.o.JSON {
		c.out.Write(r.Body)
	}
	c.showRevealed(r)
	return nil
}

// copyRow stages a new row like an existing one, with the fields given changed (05-cli).
// A secret goes across by reference, so the copy has the same value without it being shown.
func (c *CLI) copyRow(o *Object, args []string) error {
	ids, rest, err := c.pick(o, args)
	if err != nil {
		return err
	}
	if len(ids) != 1 {
		return usageErr("copy takes one row")
	}
	r, err := c.c.Get(RestPath(o.Path, ids[0]), true)
	if err != nil {
		return err
	}
	if err := fromResponse(r); err != nil {
		return err
	}
	var row map[string]any
	r.JSON(&row)
	delete(row, "id")
	delete(row, "pos")
	for k, v := range row {
		if f := o.Field(k); f != nil && f.Secret {
			if m, ok := v.(map[string]any); ok && m["ref"] != nil {
				row[k] = map[string]any{"secret-ref": m["ref"]}
			} else {
				delete(row, k)
			}
		}
	}
	return c.add(o, rest, row)
}

func (c *CLI) set(o *Object, args []string) error {
	return c.forEach(o, args, true, func(id string, rest []string) error {
		var cur map[string]any
		fields, _, err := c.assignments(o, rest, func(name string) any {
			if cur == nil {
				r, err := c.c.Get(rowTarget(o, id), true)
				if err == nil && r.OK() {
					r.JSON(&cur)
				}
			}
			return cur[name]
		})
		if err != nil {
			return err
		}
		return c.send(http.MethodPatch, rowTarget(o, id), fields)
	})
}

func (c *CLI) unset(o *Object, args []string) error {
	return c.forEach(o, args, true, func(id string, rest []string) error {
		fields := map[string]any{}
		for _, w := range rest {
			name, err := c.checkField(o, w)
			if err != nil {
				return err
			}
			fields[name] = nil
		}
		return c.send(http.MethodPatch, rowTarget(o, id), fields)
	})
}

// get prints one bare value, for scripts. With json, its provenance too.
func (c *CLI) get(o *Object, args []string) error {
	wantJSON := c.o.JSON
	var words []string
	for _, a := range args {
		if a == "json" {
			wantJSON = true
		} else {
			words = append(words, a)
		}
	}
	var id string
	if !o.Singleton() {
		ids, rest, err := c.pick(o, words)
		if err != nil {
			return err
		}
		if len(ids) != 1 {
			return usageErr("get takes one row")
		}
		id, words = ids[0], rest
	}
	if len(words) != 1 {
		return usageErr("get <selector> <field>")
	}
	if o.View {
		rows, err := c.rowsOf(o, false)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if r.ID == id {
				fmt.Fprintln(c.out, valueText(TypeMeta{}, r.Flat[words[0]]))
				return nil
			}
		}
		return fmt.Errorf("%s: no row %s", o.Path, id)
	}
	name := words[0]
	isStatus := false
	if o.Field(name) == nil {
		for _, s := range o.Status {
			if s.Name == name {
				isStatus = true
			}
		}
		if !isStatus {
			var err error
			if name, err = c.checkField(o, name); err != nil {
				return err
			}
		}
	}
	if isStatus {
		st := c.statusOf(o, id)
		if wantJSON {
			data, _ := json.MarshalIndent(st[name], "", "  ")
			fmt.Fprintln(c.out, string(data))
			return nil
		}
		t := TypeMeta{}
		for _, sf := range o.Status {
			if sf.Name == name {
				t = sf.Type
			}
		}
		fmt.Fprintln(c.out, valueText(t, st[name]))
		return nil
	}
	r, err := c.c.Get(rowTarget(o, id)+"?view=effective", true)
	if err != nil {
		return err
	}
	if err := fromResponse(r); err != nil {
		return err
	}
	var row effRow
	if err := r.JSON(&row); err != nil {
		return err
	}
	if wantJSON {
		data, _ := json.MarshalIndent(row.Fields[name], "", "  ")
		fmt.Fprintln(c.out, string(data))
		return nil
	}
	fmt.Fprintln(c.out, row.textOf(o.Field(name), false))
	return nil
}

// hasSecretArg says whether an action takes an argument that holds a secret as plain text.
func hasSecretArg(a *Action) bool {
	for _, x := range a.Args {
		if x.SecretText {
			return true
		}
	}
	return false
}

// askActionSecrets asks for each required argument the schema marks secret-text that the line did not
// give, or gave empty: with no echo, twice for the new password, so the secret is not in the shell's
// history or on a screen (SECUSER-11). An optional one is not asked for: leaving it off means leaving
// it out, and the person can give it on the line, where it is kept out of history.
func (c *CLI) askActionSecrets(o *Object, a *Action, body map[string]any) error {
	for _, x := range a.Args {
		if !x.SecretText || !x.Required {
			continue
		}
		if v, ok := body[x.Name].(string); ok && v != "" {
			continue
		}
		v, err := c.askSecret(x.Name, x.Name == "password") // the new password twice; the rest once (A-2260)
		if err != nil {
			return err
		}
		body[x.Name] = v
	}
	return nil
}

// action runs one of an object's own commands. The first word is a row, unless it's an
// argument or the object has one row.
func (c *CLI) action(o *Object, a *Action, args []string) error {
	id := ""
	rest := args
	// An action that declares a scope is held to it: one that is on the object as a whole never takes a
	// row, and one that is on a row always does. Without one, the first word is a row unless it is an
	// argument or the object has one row.
	takesRow := !o.Singleton() && len(args) > 0 && !strings.Contains(args[0], "=") && args[0] != "json"
	switch a.Scope {
	case "object":
		takesRow = false
	case "row":
		if len(args) == 0 || strings.Contains(args[0], "=") || args[0] == "json" {
			return usageErr("%s %s needs a row: name which one", o.Path, a.Name)
		}
		takesRow = true
	}
	if takesRow {
		ids, r, err := c.pick(o, args)
		if err != nil {
			if hasSecretArg(a) {
				// The first word is a row's name, or a secret typed without its name: which, no one can tell.
				return usageErr("%s %s: the first word matched no row; it is not shown because it may hold a secret", o.Path, a.Name)
			}
			return err
		}
		if len(ids) != 1 {
			return usageErr("%s takes one row", a.Name)
		}
		id, rest = ids[0], r
	}
	body := map[string]any{}
	wantJSON := c.o.JSON
	toFile, force := "", false
	// The argument a bare word may fill (A-5500): /tool/ping 192.0.2.1 is address=192.0.2.1. One word, once.
	positional, bare := a.Positional(), ""
	for _, w := range rest {
		if w == "json" {
			wantJSON = true
			continue
		}
		// An action that answers a file takes two words of the CLI's own, as json is: to=<file> says where
		// to save it, and force lets it write over a file that is there.
		if a.Result == "file" && argByName(a, "force") == nil {
			if v, ok := strings.CutPrefix(w, "to="); ok && argByName(a, "to") == nil {
				toFile = v
				continue
			}
			if w == "force" {
				force = true
				continue
			}
		}
		k, v, ok := strings.Cut(w, "=")
		if !ok && positional != nil && bare == "" && w != "" {
			bare = w
			continue
		}
		if !ok {
			if hasSecretArg(a) {
				// A secret mistyped without its name, or with a space for the =: which word it is cannot
				// be told, so none is quoted.
				return usageErr("a word on the line isn't argument=value; the line is not shown because it may hold a secret")
			}
			return usageErr("%q isn't argument=value", w)
		}
		var f *Field
		for i := range a.Args {
			if a.Args[i].Name == k {
				f = &a.Args[i]
			}
		}
		if f == nil {
			var names []string
			for _, x := range a.Args {
				names = append(names, x.Name)
			}
			msg := fmt.Sprintf("%s %s has no argument %s", o.Path, a.Name, k)
			if near := nearest(k, names); near != "" {
				msg += ": did you mean " + near + "?"
			}
			return usageErr("%s", msg)
		}
		if v == "<<" {
			var err error
			if v, err = c.readBlock(k); err != nil {
				return err
			}
			if f.Type.Kind == "list" {
				body[k] = splitLinesAny(v)
				continue
			}
		}
		body[k] = textInput(f.Type, v)
	}
	if bare != "" {
		if _, given := body[positional.Name]; given {
			return usageErr("%s %s: %s is given twice, as %q and as %s=", o.Path, a.Name, positional.Name, bare, positional.Name)
		}
		body[positional.Name] = textInput(positional.Type, bare)
	}
	if err := c.askActionSecrets(o, a, body); err != nil {
		return err
	}
	for _, x := range a.Args {
		if x.Name == "candidate" {
			if _, set := body["candidate"]; !set {
				cand, err := c.c.EnsureCandidate()
				if err != nil {
					return err
				}
				body["candidate"] = cand
			}
		}
	}
	target := RestPath(o.Path, "action", a.Name)
	if id != "" {
		target = RestPath(o.Path, id, "action", a.Name)
	}
	if err := c.confirmImpact(o, a, id, body); err != nil {
		if errors.Is(err, errNotDone) {
			c.say("not done")
			return nil
		}
		return err
	}
	if a.Upload {
		if _, given := body["data"]; !given {
			// ssh <box> /system/update upload name=f.fwi < f.fwi: the file is standard input, and so
			// for an addon's package (A-1881) and a container's file.
			return c.uploadStdin(target, body, wantJSON)
		}
	}
	if a.Run == "stream" {
		return c.streamAction(target, body, wantJSON)
	}
	r, err := c.c.Do(http.MethodPost, target, body, false)
	if err != nil {
		return err
	}
	// A person with no password and a second factor is asked for a current code, not told to put it on the line
	// (A-2370): asked with no echo, kept out of history, and sent with the same request again.
	r, err = c.askAndRetry(r, body, func() (Response, error) { return c.c.Do(http.MethodPost, target, body, false) })
	if err != nil {
		return err
	}
	if err := fromResponse(r); err != nil {
		return err
	}
	if a.Run == "job" && r.Status == http.StatusAccepted {
		var started struct {
			Job jobView `json:"job"`
		}
		if err := r.JSON(&started); err == nil && started.Job.ID != "" {
			if !wantJSON {
				fmt.Fprintln(c.errw, "started job "+started.Job.ID)
			}
			return c.watchJob(started.Job.ID, wantJSON, func(out map[string]any) error {
				if a.Result == "file" {
					return c.saveFileInfo(out, toFile, force)
				}
				return c.showResult(o, a, out)
			})
		}
	}
	if o.Path == preferencesPath && a.Name == "clear-history" {
		c.clearHistory()
	}
	if a.Result == "file" && !wantJSON {
		if err := c.saveFile(r, toFile, force); err != nil {
			return err
		}
		return nil
	}
	if wantJSON {
		c.out.Write(r.Body)
		return nil
	}
	var out map[string]any
	if r.JSON(&out) == nil {
		return c.showResult(o, a, out)
	}
	return nil
}

// showResult prints an action's answer: a support bundle's bytes go to output that is not a terminal as
// they are, and anything else as name: value lines.
func (c *CLI) showResult(o *Object, a *Action, out map[string]any) error {
	if data, ok := out["data"].(string); ok && o.Path == "/system/health" && a.Name == "support-bundle" {
		// The bundle itself is binary: it goes to output that is not a terminal as it is, and a
		// terminal is told where the file is instead of being sent bytes it would show as noise.
		delete(out, "data")
		if c.o.Term == nil {
			b, err := base64.StdEncoding.DecodeString(data)
			if err != nil {
				return fmt.Errorf("the bundle in the answer is not base64: %w", err)
			}
			_, err = c.raw.Write(b)
			return err
		}
		out["note"] = "the bundle was not written to the terminal: redirect the output to a file, or use the file on the box"
	}
	c.printMap(out, "")
	return nil
}

func splitLinesAny(s string) []any {
	var out []any
	for _, l := range strings.Split(s, "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

// printMap prints an action's or a status's result as name: value lines.
func (c *CLI) printMap(m map[string]any, indent string) { c.printMapTyped(m, indent, nil) }

// printMapTyped is printMap with each top-level value written from its declared type, as a status
// is: a length of time as 4d2h13m, a byte count scaled.
func (c *CLI) printMapTyped(m map[string]any, indent string, types map[string]TypeMeta) {
	keys := make([]string, 0, len(m))
	width := 0
	for k := range m {
		keys = append(keys, k)
		width = max(width, len(k))
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := m[k]
		if s, ok := v.(string); ok && strings.Contains(s, "\n") {
			fmt.Fprintf(c.out, "%s%*s:\n%s", indent, width, k, s)
			if !strings.HasSuffix(s, "\n") {
				fmt.Fprintln(c.out)
			}
			continue
		}
		if sub, ok := v.(map[string]any); ok {
			fmt.Fprintf(c.out, "%s%*s:\n", indent, width, k)
			c.printMap(sub, indent+"  ")
			continue
		}
		fmt.Fprintf(c.out, "%s%*s: %s\n", indent, width, k, valueText(TypeMeta{}, v))
	}
}

// monitor shows a row's status, refreshed in place, until Ctrl-C, once, or for duration.
func (c *CLI) monitor(o *Object, args []string) error {
	interval, duration, once := time.Second, time.Duration(0), c.o.Term == nil
	var words []string
	for _, a := range args {
		switch {
		case a == "once":
			once = true
		case strings.HasPrefix(a, "interval="):
			d, err := schema.ParseDuration(strings.TrimPrefix(a, "interval="))
			if err != nil || d <= 0 {
				return usageErr("interval= must be a duration such as 2s")
			}
			interval = d
		case strings.HasPrefix(a, "duration="):
			d, err := schema.ParseDuration(strings.TrimPrefix(a, "duration="))
			if err != nil || d <= 0 {
				return usageErr("duration= must be a duration such as 30s")
			}
			duration = d
		default:
			words = append(words, a)
		}
	}
	ids, _, err := c.pick(o, words)
	if err != nil {
		return err
	}
	if len(ids) != 1 {
		return usageErr("monitor takes one row")
	}
	start := time.Now()
	lines := 0
	for {
		st := c.statusOf(o, ids[0])
		if st == nil {
			return fmt.Errorf("%s: no status for %s", o.Path, ids[0])
		}
		if c.o.JSON {
			data, _ := json.Marshal(st)
			fmt.Fprintln(c.out, string(data))
		} else {
			if lines > 0 && c.o.Term != nil {
				fmt.Fprintf(c.raw, "\x1b[%dA\x1b[J", lines)
			}
			var b strings.Builder
			old := c.out
			c.out = &b
			c.printMapTyped(st, "", statusTypes(o))
			c.out = old
			text := b.String()
			lines = strings.Count(text, "\n")
			fmt.Fprint(c.out, text)
		}
		if once || (duration > 0 && time.Since(start) >= duration) {
			return nil
		}
		if c.o.Term != nil {
			if c.o.Term.WaitInterrupt(interval) {
				return nil
			}
		} else {
			time.Sleep(interval)
		}
	}
}

// wantedCredential says which current credential an own-row action was refused for lacking, if only that: the
// password (E-USER-8, A-2260) or a code (E-USER-9, A-2370). The CLI sends the action first and asks only then, so
// a user with no password and no second factor is never prompted for either (CLI-KEYONLY-1).
func wantedCredential(r Response, body map[string]any) string {
	if r.OK() {
		return ""
	}
	for _, w := range []struct{ code, arg string }{{"E-USER-8", "current-password"}, {"E-USER-9", "current-code"}} {
		if v, _ := body[w.arg].(string); v != "" {
			continue
		}
		if bytes.Contains(r.Body, []byte(w.code)) && bytes.Contains(r.Body, []byte("with this: "+w.arg)) {
			return w.arg
		}
	}
	return ""
}

// askAndRetry asks for the credential a refusal says is wanted, and sends the request again with it, at most twice
// (a password, then a code is never both wanted, but a second refusal is not looped on).
func (c *CLI) askAndRetry(r Response, body map[string]any, send func() (Response, error)) (Response, error) {
	for range 2 {
		name := wantedCredential(r, body)
		if name == "" {
			break
		}
		if err := c.askCredential(name, body); err != nil {
			return r, err
		}
		var err error
		if r, err = send(); err != nil {
			return r, err
		}
	}
	return r, nil
}

// askCredential asks for it with no echo, once; a blank answer is refused.
func (c *CLI) askCredential(name string, body map[string]any) error {
	v, err := c.askSecret(name, false)
	if err != nil {
		return err
	}
	body[name] = strings.TrimSpace(v)
	return nil
}

// statusTypes is an object's status fields' types by name.
func statusTypes(o *Object) map[string]TypeMeta {
	m := make(map[string]TypeMeta, len(o.Status))
	for _, s := range o.Status {
		m[s.Name] = s.Type
	}
	return m
}

func argByName(a *Action, name string) *Field {
	for i := range a.Args {
		if a.Args[i].Name == name {
			return &a.Args[i]
		}
	}
	return nil
}

var errNotDone = errors.New("not done")

// confirmImpact asks before an action that disrupts traffic or a session, or destroys data, when a
// person is at a terminal. A script, or force, confirm or ack given on the line, said what it meant.
func (c *CLI) confirmImpact(o *Object, a *Action, row string, body map[string]any) error {
	if a.Impact == "" || c.o.Term == nil {
		return nil
	}
	for _, k := range []string{"force", "confirm", "ack"} {
		if v, ok := body[k]; ok && v != false && v != "no" && v != "" {
			return nil
		}
	}
	q := a.Name + " " + o.Path
	if row != "" {
		q += " " + row
	}
	switch {
	case o.Path == "/system/reboot":
		q = a.Name + " the box now?"
	case a.Impact == "destroys":
		q += ": this removes data and can't be undone. Go on?"
	default:
		q += ": this drops traffic or a session. Go on?"
	}
	ans, err := c.o.Term.ReadLine(q+" [y/N] ", Handlers{})
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(ans.Text)), "y") {
		return errNotDone
	}
	return nil
}

// saveFile fetches the file an action answered and writes it where the person said, or in the
// current directory under its own name, refusing to write over a file without force, and checks the
// SHA-256 the core gave against what arrived.
func (c *CLI) saveFile(r Response, to string, force bool) error {
	var out map[string]any
	if err := r.JSON(&out); err != nil {
		return fmt.Errorf("the box did not say where the file is")
	}
	return c.saveFileInfo(out, to, force)
}

// saveFileInfo is saveFile for an answer already read: a job's result is one.
func (c *CLI) saveFileInfo(ans map[string]any, to string, force bool) error {
	info, _ := ans["file"].(map[string]any)
	var out struct {
		File struct {
			Name, SHA256, Href string
			Size               int64
		}
	}
	out.File.Name, _ = info["name"].(string)
	out.File.Href, _ = info["href"].(string)
	if out.File.Href == "" {
		return fmt.Errorf("the box did not say where the file is")
	}
	if to == "" && c.o.Term == nil {
		// Output that is not a terminal is where a script or a pipe wants the file: it goes there as it is,
		// and what the box said of it goes to the error output.
		n, sum, want, err := c.c.Download(out.File.Href, c.raw)
		if err == nil && want != "" && sum != want {
			err = fmt.Errorf("the file arrived as SHA-256 %s, not the %s the box gave", sum, want)
		}
		if err == nil {
			fmt.Fprintf(c.errw, "%s: %d bytes, sha256 %s"+string(rune(10)), out.File.Name, n, sum)
		}
		return err
	}
	if to == "" {
		to = out.File.Name
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(to, flags, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return usageErr("%s is there already: give force to write over it, or to=<another file>", to)
	}
	if err != nil {
		return err
	}
	n, sum, want, derr := c.c.Download(out.File.Href, f)
	cerr := f.Close()
	if derr == nil {
		derr = cerr
	}
	if derr == nil && want != "" && sum != want {
		derr = fmt.Errorf("the file arrived as SHA-256 %s, not the %s the box gave", sum, want)
	}
	if derr != nil {
		os.Remove(to)
		return derr
	}
	c.printMap(map[string]any{"file": to, "size": n, "sha256": sum}, "")
	return nil
}
