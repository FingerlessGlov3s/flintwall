package cli

import (
	"fmt"
	"net/http"
	"sort"

	"flintwall.org/flintwall/internal/schema"
	"strings"
)

// help is ?: what can be typed here, from the schema (05-cli). A menu the user can't read
// isn't shown.
func (c *CLI) help(n *Node, words []string) {
	// help /ip/route lookup, or help ip route lookup: the words start with the menu, as they do on a line of their
	// own, and the help is that menu's or that command's (F10).
	if len(words) > 0 {
		if m, rest := c.helpMenu(n, words); m != n {
			n, words = m, rest
		}
	}
	if o := n.Object; o != nil && o.Runs != "" && (len(words) == 0 || words[0] == o.Runs || o.Action(words[0]) == nil) {
		// A command's help is its usage, and one argument's when the words end with it (A-5500).
		if len(words) > 0 {
			name, _, ok := strings.Cut(words[len(words)-1], "=")
			if a := o.Runner(); ok && a != nil {
				if f := argByName(a, name); f != nil {
					c.fieldHelp(f)
					return
				}
			}
		}
		c.writeUsage(c.out, o)
		return
	}
	if len(words) > 0 {
		c.helpFor(n, words)
		return
	}
	fmt.Fprintf(c.out, "%s\n", n.Path)
	if n.Object != nil {
		fmt.Fprintf(c.out, "  %s\n", n.Object.Help)
	}
	if names := c.readableChildren(n); len(names) > 0 {
		fmt.Fprintln(c.out, "menus:")
		for _, name := range names {
			fmt.Fprintf(c.out, "  %-24s %s\n", name, trimHelp(n.Children[name].Title()))
		}
	}
	if cmds := c.commandsAt(n); len(cmds) > 0 {
		fmt.Fprintln(c.out, "commands:")
		for _, cmd := range cmds {
			fmt.Fprintf(c.out, "  %-24s %s\n", cmd, c.commandHelp(n, cmd))
		}
	}
}

// helpMenu walks the menu words at the start of help's arguments from n, or from the root for an absolute path, and
// answers the menu reached and the words left. A word that is a command of the menu it is at stops the walk, so
// help print at a menu with a child of that name still means the command.
func (c *CLI) helpMenu(n *Node, words []string) (*Node, []string) {
	if strings.HasPrefix(words[0], "/") {
		n = c.s.Root
		segs := strings.Split(strings.Trim(words[0], "/"), "/")
		words = append(segs, words[1:]...)
	}
	for len(words) > 0 {
		w := words[0]
		child := n.Children[w]
		if w == "" {
			words = words[1:]
			continue
		}
		if child == nil || contains(c.commandsAt(n), w) {
			break
		}
		n, words = child, words[1:]
	}
	return n, words
}

func trimHelp(s string) string {
	if len(s) > 70 {
		return s[:69] + "…"
	}
	return s
}

var commandHelps = map[string]string{
	"print": "show rows: detail, verbose, terse, status, where ..., count-only, sort=, proplist=, interval=, json",
	"get":   "one bare value: get <selector> <field>", "add": "stage a new row: add field=value ...",
	"set": "stage changes: set <selector> field=value, field+=item, field-=item", "unset": "back to the default: unset <selector> field",
	"remove": "stage removing a row", "enable": "stage disabled=no", "disable": "stage disabled=yes",
	"comment": "comment <selector> \"text\"", "move": "move <selector> before=<selector> or after=<selector>",
	"copy": "copy <selector> name=<new> ...: a new row like that one", "monitor": "live status: once, interval=, duration=",
	"export": "the commands that recreate this", "status": "print status",
	"action": "action <name> [arguments]: run one of this object's own commands, such as set or add, whose name is also a verb",
	"diff":   "the staged changes: detail, a path, from=<revision>", "commit": "commit message=... check preview confirm=5m acknowledge=... max-impact=live, or auto=on or auto=off for this session",
	"confirm": "accept a commit made with confirm=", "discard": "drop staged changes, or those under a path",
	"rebase": "move the candidate onto running: ours or theirs", "history": "the commit log, N, session=<id>, or history diff from= to=",
	"rollback": "rollback to=N: a new commit with that revision's content, or session=<id>: undo that session's commits", "safe-mode": "on, off, discard, status, takeover", "job": "print, watch <id>, cancel <id>, remove <id>: the long actions started from this user",
	"candidate": "print, attach <id>, discard <id>, keep", "undo": "take back the last staged edit", "redo": "put it back",
	"import": "read an export, mode=merge for a snippet", "quit": "leave", "exit": "leave", "help": "this",
	"ping": "/tool/ping: ping <address> [count= interval= ...]", "traceroute": "/tool/traceroute: traceroute <address> [protocol= ...]",
	"dns-lookup": "/tool/dns-lookup: dns-lookup <name> [type= server= ...]", "wol": "/tool/wol: wol <mac> interface=<interface>",
}

// rootCommandHelps is the longer help of the root commands that take words of their own. A candidate belongs to the
// user who made it, so a candidate another user made (the web's, under another account) is not listed or discarded.
var rootCommandHelps = map[string]string{
	"candidate": "print lists your open candidates; attach <id> continues one; discard <id> drops one; keep makes a script keep its candidate. " +
		"A candidate belongs to the user who made it: one made in the web interface by another account is not listed here and cannot be attached or discarded from this account.",
	"candidate print":   "lists your open candidates: id, channel, base revision, changes and last edit. Only the ones you made are listed.",
	"candidate attach":  "candidate attach <id>: continue one of your candidates, such as one a dropped connection left.",
	"candidate discard": "candidate discard <id>: drop one of your candidates. A candidate belongs to the user who made it, so one made by another account (the web interface's, under another user) is refused as no such candidate; discard it from that account.",
	"candidate keep":    "at the end of a script, keep its candidate rather than discarding it.",
}

func (c *CLI) commandHelp(n *Node, cmd string) string {
	if n.Object != nil {
		if a := n.Object.Action(cmd); a != nil {
			return trimHelp(a.Help)
		}
	}
	return trimHelp(commandHelps[cmd])
}

func (c *CLI) readableChildren(n *Node) []string {
	var out []string
	for _, name := range n.ChildNames() {
		if c.canRead(n.Children[name]) {
			out = append(out, name)
		}
	}
	return out
}

// canRead asks the core whether a menu can be read, once per menu, by reading it.
func (c *CLI) canRead(n *Node) bool {
	if n.Object == nil {
		for _, ch := range n.Children {
			if c.canRead(ch) {
				return true
			}
		}
		return false
	}
	c.mu.Lock()
	if c.readable == nil {
		c.readable = map[string]bool{}
	}
	ok, known := c.readable[n.Path]
	c.mu.Unlock()
	if known {
		return ok
	}
	r, err := c.c.Do(http.MethodGet, RestPath(n.Path), nil, false)
	ok = err == nil && r.Status != http.StatusForbidden
	c.mu.Lock()
	c.readable[n.Path] = ok
	c.mu.Unlock()
	return ok
}

// helpFor is help on a command's arguments, or on one field.
func (c *CLI) helpFor(n *Node, words []string) {
	o := n.Object
	// A root command (candidate, commit, discard ...) names its own help, whatever menu it is asked from.
	if cmd := words[0]; contains(toolShortcuts, cmd) && (o == nil || n == c.s.Root) {
		// /ping ? is /tool/ping's help: the shortcut is that path.
		if t := c.s.Find("/tool/" + cmd); t != nil && t.Object != nil {
			c.help(t, words[1:])
			return
		}
	}
	if cmd := words[0]; contains(rootCommands, cmd) && (o == nil || !contains(c.commandsAt(n), cmd) || n == c.s.Root) {
		if h, ok := rootCommandHelps[cmd+" "+strings.Join(words[1:], " ")]; ok {
			fmt.Fprintf(c.out, "/%s: %s\n", strings.Join(words, " "), h)
			c.writeKeywordHelp(cmd, words[1:])
			return
		}
		if h, ok := rootCommandHelps[cmd]; ok {
			fmt.Fprintf(c.out, "/%s: %s\n", cmd, h)
			c.writeKeywordHelp(cmd, words[1:])
			return
		}
		if h := commandHelps[cmd]; h != "" {
			fmt.Fprintf(c.out, "/%s: %s\n", cmd, h)
			c.writeKeywordHelp(cmd, words[1:])
			return
		}
	}
	if o == nil {
		c.help(n, nil)
		return
	}
	last := words[len(words)-1]
	if name, _, ok := strings.Cut(last, "="); ok {
		name = strings.TrimRight(name, "+-")
		if f := o.Field(name); f != nil {
			c.fieldHelp(f)
			return
		}
		if a := o.Action(words[0]); a != nil {
			for i := range a.Args {
				if a.Args[i].Name == name {
					c.fieldHelp(&a.Args[i])
					return
				}
			}
		}
	}
	cmd := words[0]
	if a := o.Action(cmd); a != nil {
		fmt.Fprintf(c.out, "%s %s: %s\n", o.Path, a.Name, a.Help)
		for i := range a.Args {
			fmt.Fprintf(c.out, "  %-24s %s\n", a.Args[i].Name+"=", typeText(a.Args[i].Type))
		}
		fmt.Fprintf(c.out, "  %-24s %s\n", "json", "the answer as JSON")
		if a.Result == "file" && argByName(a, "force") == nil {
			fmt.Fprintf(c.out, "  %-24s %s\n", "force", "write over a file that is already there")
			if argByName(a, "to") == nil {
				fmt.Fprintf(c.out, "  %-24s %s\n", "to=", "save the file to this path")
			}
		}
		return
	}
	fmt.Fprintf(c.out, "%s %s: %s\n", o.Path, cmd, commandHelps[cmd])
	switch cmd {
	case "add", "set", "copy", "unset":
		groups := map[string][]*Field{}
		var order []string
		for i := range o.Fields {
			f := &o.Fields[i]
			if f.Computed {
				continue // the box makes it: no command takes it
			}
			g := f.Group
			if g == "" {
				g = "General"
			}
			if _, ok := groups[g]; !ok {
				order = append(order, g)
			}
			groups[g] = append(groups[g], f)
		}
		for _, g := range order {
			fmt.Fprintf(c.out, "%s:\n", g)
			for _, f := range groups[g] {
				extra := ""
				if f.Required {
					extra = ", required"
				}
				if d := f.DefaultText(); d != "" {
					extra += ", default " + d
				}
				fmt.Fprintf(c.out, "  %-24s %s%s\n", f.Name+"=", typeText(f.Type), extra)
			}
		}
	case "monitor", "export":
		c.writeKeywordHelp(cmd, words[1:])
	case "print":
		c.writeKeywordHelp(cmd, words[1:])
		var names []string
		for _, s := range o.Status {
			names = append(names, s.Name)
		}
		if len(names) > 0 {
			fmt.Fprintf(c.out, "status fields for where: %s\n", strings.Join(names, ", "))
		}
	}
}

func (c *CLI) fieldHelp(f *Field) {
	fmt.Fprintf(c.out, "%s: %s\n", f.Name, f.Help)
	fmt.Fprintf(c.out, "  type: %s\n", typeText(f.Type))
	if d := f.DefaultText(); d != "" {
		fmt.Fprintf(c.out, "  default: %s\n", d)
	}
	if f.Required {
		fmt.Fprintln(c.out, "  required")
	}
	if f.Positional {
		fmt.Fprintf(c.out, "  given first, it needs no %s=\n", f.Name)
	}
	if f.Impact != "" {
		fmt.Fprintf(c.out, "  impact: %s\n", f.Impact)
	}
	if f.Computed {
		fmt.Fprintln(c.out, "  set by the box: it can't be given")
	} else if f.Immutable {
		fmt.Fprintln(c.out, "  set when the row is added, then fixed")
	}
	if f.Secret {
		fmt.Fprintln(c.out, "  write-only: give it with no value to be asked with no echo")
	}
}

// typeText says what a type takes, for help.
func typeText(t TypeMeta) string {
	switch t.Kind {
	case "int":
		s := "a whole number"
		if t.Min != nil && t.Max != nil {
			s += fmt.Sprintf(", %d to %d", *t.Min, *t.Max)
		}
		return s
	case "bool":
		return "yes or no"
	case "enum":
		return "one of " + strings.Join(t.Values, ", ")
	case "duration":
		s := "a duration such as 30s or 5m"
		if t.MinText != "" && t.MaxText != "" {
			s += ", " + t.MinText + " to " + t.MaxText
		}
		return s
	case "list":
		if t.Elem != nil {
			return "a list, comma-separated, of " + typeText(*t.Elem)
		}
		return "a list"
	case "or":
		inner := ""
		if t.Elem != nil {
			inner = typeText(*t.Elem)
		}
		return inner + ", or " + strings.Join(t.Values, ", ")
	case "ref":
		return "the name of a row of " + t.Ref
	case "ip":
		return "an IP address, either family"
	case "prefix":
		if t.AllowHost {
			return "an address with its length, such as 192.0.2.1/24 or 2001:db8::1/64"
		}
		return "a prefix, such as 192.0.2.0/24 or 2001:db8::/32"
	case "secret":
		return "a secret, write-only"
	case "host":
		return "an address, IPv4 or IPv6, or a name"
	case "mac":
		return "a MAC address such as 02:00:5e:00:53:01"
	case "string":
		if t.MaxLen > 0 {
			return fmt.Sprintf("text, up to %d bytes", t.MaxLen)
		}
	case "size":
		return "a size such as 64M"
	case "rate":
		return "a rate such as 890M"
	}
	return t.Kind
}

// Complete returns what Tab offers at the end of a line, and the part of the last word that
// they complete. Menus the user can't read aren't offered.
func (c *CLI) Complete(line string) (string, []string) {
	words, err := tokenizeLoose(line)
	if err != nil {
		return "", nil
	}
	partial := ""
	if !strings.HasSuffix(line, " ") && len(words) > 0 {
		partial = words[len(words)-1]
		words = words[:len(words)-1]
	}
	// Where we are, by the words before the partial one.
	n := c.s.Find(c.cwd)
	if n == nil {
		n = c.s.Root
	}
	var rest []string
	if len(words) > 0 {
		n, rest, _ = c.resolve(words)
	} else if strings.HasPrefix(partial, "/") {
		// A path being typed: complete its last segment.
		return partial, c.pathChoices(partial)
	}
	if len(rest) > 0 && contains(toolShortcuts, rest[0]) && (n.Object == nil || n == c.s.Root) {
		// /ping completes as /tool/ping does: the shortcut is that path.
		if t := c.s.Find("/tool/" + rest[0]); t != nil && t.Object != nil {
			n, rest = t, rest[1:]
		}
	}
	var choices []string
	if o := n.Object; o != nil && o.Runs != "" && (len(rest) == 0 || o.Action(rest[0]) == nil) {
		// A command's line is its arguments, and its other commands first (A-5500): never a verb.
		choices = c.argChoices(o, append([]string{o.Runs}, rest...), partial)
		if len(rest) == 0 && !strings.Contains(partial, "=") {
			choices = append(choices, c.commandsAt(n)...)
		}
	} else if len(rest) == 0 {
		choices = append(c.readableChildren(n), c.commandsAt(n)...)
		if n != c.s.Root {
			choices = append(choices, "..")
		}
	} else if c.keywordCommand(n, rest[0]) {
		choices = c.rootArgChoices(rest[0], rest[1:], partial)
	} else if n.Object != nil {
		choices = c.argChoices(n.Object, rest, partial)
	}
	var out []string
	for _, ch := range choices {
		if strings.HasPrefix(ch, partial) {
			out = append(out, ch)
		}
	}
	sort.Strings(out)
	return partial, uniqSorted(out)
}

// pathChoices completes the last segment of a menu path being typed: the menus the user can read, and at the
// root the commands.
func (c *CLI) pathChoices(partial string) []string {
	base := partial[:strings.LastIndex(partial, "/")+1]
	node := c.s.Find(strings.TrimSuffix(base, "/"))
	if node == nil {
		return nil
	}
	var out []string
	seg := partial[len(base):]
	for _, name := range c.readableChildren(node) {
		if strings.HasPrefix(name, seg) {
			out = append(out, base+name)
		}
	}
	if node == c.s.Root {
		for _, cmd := range rootCommands {
			if strings.HasPrefix(cmd, seg) {
				out = append(out, "/"+cmd)
			}
		}
	}
	sort.Strings(out)
	return out
}

// keywordCommand says cmd, typed at n, is a command that takes the words of commandKeywords rather than
// an object's fields: a root command, or export at a menu with no object of its own.
func (c *CLI) keywordCommand(n *Node, cmd string) bool {
	if _, ok := commandKeywords[cmd]; !ok {
		return false
	}
	if cmd == "export" && n.Object == nil {
		return true
	}
	return contains(rootCommands, cmd) && (n.Object == nil || !contains(c.commandsAt(n), cmd) || n == c.s.Root)
}

// rootArgChoices are what can follow a root command: its keywords from the table, a menu path where it takes
// one, and for candidate attach and discard, the ids of the user's candidates.
func (c *CLI) rootArgChoices(cmd string, args []string, partial string) []string {
	if strings.HasPrefix(partial, "/") {
		for _, k := range commandKeywords[cmd] {
			if k.Path {
				return c.pathChoices(partial)
			}
		}
		return nil
	}
	if cmd == "candidate" && len(args) == 1 && (args[0] == "attach" || args[0] == "discard") {
		list, _ := c.candidates()
		var out []string
		for _, x := range list {
			out = append(out, x.ID)
		}
		return out
	}
	return keywordChoices(cmd, args, partial)
}

func uniqSorted(s []string) []string {
	var out []string
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}

// argChoices are what can follow a command: fields, values of a field, rows.
func (c *CLI) argChoices(o *Object, rest []string, partial string) []string {
	cmd := rest[0]
	if name, val, ok := strings.Cut(partial, "="); ok {
		name = strings.TrimRight(name, "+-")
		f := o.Field(name)
		if a := o.Action(cmd); a != nil {
			for i := range a.Args {
				if a.Args[i].Name == name {
					f = &a.Args[i]
				}
			}
		}
		if f == nil {
			if cmd == "print" && (name == "sort" || name == "proplist") {
				var out []string
				prefix := partial[:len(partial)-len(val)]
				if i := strings.LastIndex(val, ","); i >= 0 && name == "proplist" {
					prefix += val[:i+1]
				}
				for _, fn := range fieldNamesOf(o) {
					out = append(out, prefix+fn)
				}
				return out
			}
			if cmd == "print" || cmd == "monitor" || cmd == "export" {
				return keywordChoices(cmd, nil, partial)
			}
			return nil
		}
		prefix := partial[:len(partial)-len(val)]
		if f.Type.Kind == "list" {
			// Each item of a list completes on its own, after the last comma.
			if i := strings.LastIndex(val, ","); i >= 0 {
				prefix += val[:i+1]
			}
		}
		choices := c.valueChoices(f.Type)
		if name == "dst-service" || name == "src-service" {
			// A-115: the service list's rows, and the built-ins, which have none.
			choices = c.serviceNames()
		}
		var out []string
		for _, v := range choices {
			out = append(out, prefix+v)
		}
		return out
	}
	var out []string
	switch cmd {
	case "add", "set", "copy":
		for _, f := range o.Fields {
			if !f.Computed {
				out = append(out, f.Name+"=")
			}
		}
		if cmd != "add" {
			out = append(out, c.rowNames(o)...)
			if !o.Singleton() && len(rest) == 1 {
				out = append(out, "where")
			}
		}
		if o.Kind == "ordered" && cmd == "add" {
			out = append(out, "before=", "after=")
		}
	case "unset":
		for _, f := range o.Fields {
			if !f.Computed {
				out = append(out, f.Name)
			}
		}
		out = append(out, c.rowNames(o)...)
	case "print":
		for _, w := range keywordChoices("print", nil, partial) {
			if w == "kernel" && !o.KernelView {
				continue
			}
			out = append(out, w)
		}
		out = append(out, fieldNamesOf(o)...)
	case "export":
		out = append(out, keywordChoices("export", rest[1:], partial)...)
		if strings.HasPrefix(partial, "/") {
			out = append(out, c.pathChoices(partial)...)
		}
	case "remove", "enable", "disable", "comment", "move", "get", "monitor":
		out = append(out, c.rowNames(o)...)
		if !o.Singleton() && len(rest) == 1 {
			out = append(out, "where")
		}
		if cmd == "monitor" {
			out = append(out, keywordChoices("monitor", nil, partial)...)
		}
		if cmd == "get" && len(rest) > 1 {
			out = fieldNamesOf(o)
		}
	default:
		if a := o.Action(cmd); a != nil {
			for _, arg := range a.Args {
				out = append(out, arg.Name+"=")
			}
			out = append(out, c.rowNames(o)...)
			out = append(out, "json")
			if a.Result == "file" && argByName(a, "force") == nil {
				out = append(out, "force")
				if argByName(a, "to") == nil {
					out = append(out, "to=")
				}
			}
		}
	}
	return out
}

// valueChoices are the values Tab offers for a type: its words, yes and no, and the names of
// rows it can refer to.
func (c *CLI) valueChoices(t TypeMeta) []string {
	switch t.Kind {
	case "bool":
		return []string{"yes", "no"}
	case "enum":
		return t.Values
	case "or":
		out := append([]string{}, t.Values...)
		if t.Elem != nil {
			out = append(out, c.valueChoices(*t.Elem)...)
		}
		return out
	case "ref":
		if o := c.s.Objects[t.Ref]; o != nil {
			return c.rowNames(o)
		}
	case "list":
		if t.Elem != nil {
			return c.valueChoices(*t.Elem)
		}
	case "string":
		if t.Pattern != "" && strings.Contains(t.Pattern, "A-Za-z0-9][A-Za-z0-9._-]") {
			return c.interfaceNames()
		}
	}
	return nil
}

// serviceNames are what dst-service and src-service take: /firewall/service-list's rows, and
// its built-ins, which have no rows and come from its builtins action, once a session.
func (c *CLI) serviceNames() []string {
	var out []string
	if o := c.s.Objects["/firewall/service-list"]; o != nil {
		out = append(out, c.rowNames(o)...)
		if c.builtinServices == nil {
			c.builtinServices = []string{}
			if r, err := c.c.Do(http.MethodPost, "/rest/firewall/service-list/action/builtins", map[string]any{}, false); err == nil && r.OK() {
				var doc struct {
					Services []struct {
						Name string `json:"name"`
					} `json:"services"`
				}
				r.JSON(&doc)
				for _, s := range doc.Services {
					c.builtinServices = append(c.builtinServices, s.Name)
				}
			}
		}
		out = append(out, c.builtinServices...)
	}
	sort.Strings(out)
	return uniqSorted(out)
}

// rowNames are the keys of an object's rows.
func (c *CLI) rowNames(o *Object) []string {
	if o.Key == "" || o.View {
		return nil
	}
	rows, err := c.rowsOf(o, false)
	if err != nil {
		return nil
	}
	f := o.Field(o.Key)
	var out []string
	for _, r := range rows {
		if t := r.text(f); t != "" {
			out = append(out, schema.QuoteWord(t, false))
		}
	}
	return out
}

// interfaceNames are the names a field that takes an interface is offered: those with rows,
// and the kernel's own from /interface, such as a port no row names yet (05-cli).
func (c *CLI) interfaceNames() []string {
	var out []string
	for path, o := range c.s.Objects {
		if strings.HasPrefix(path, "/interface/") && o.Key == "name" && !o.View {
			out = append(out, c.rowNames(o)...)
		}
	}
	if o := c.s.Objects["/interface"]; o != nil && o.View {
		if rows, err := c.rowsOf(o, false); err == nil {
			for _, r := range rows {
				if name, _ := r.Flat["name"].(string); name != "" {
					out = append(out, name)
				}
			}
		}
	}
	sort.Strings(out)
	return uniqSorted(out)
}

// tokenizeLoose splits a line being typed, where a quote may still be open.
func tokenizeLoose(line string) ([]string, error) {
	if strings.Count(line, `"`)%2 == 1 {
		line += `"`
	}
	return schema.Tokenize(line)
}
