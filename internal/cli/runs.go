package cli

import (
	"fmt"
	"io"
	"strings"
)

// A menu whose path runs an action is a command, not a table (A-5500): /tool/ping 192.0.2.1 runs a ping,
// and /tool/ping address=192.0.2.1 count=4 does too. It offers its actions and none of the standard verbs,
// a verb typed there is answered with what the menu takes, and its path alone prints its usage. The
// action's name still runs it, so /tool/ping run address=192.0.2.1 (scripts, and the REST path) is unchanged.

// standardVerbs are the words that mean something on a table and nothing on a command.
var standardVerbs = append(append([]string{}, objectCommands...), "edit")

// runsLine runs a line at a command's menu: an action by its name, a verb that is not here answered with
// what the menu takes, and anything else the arguments of the action the path runs.
func (c *CLI) runsLine(n *Node, rest []string) error {
	o := n.Object
	if rest[len(rest)-1] == "?" {
		c.help(n, rest[:len(rest)-1])
		return nil
	}
	cmd := rest[0]
	if a := o.Action(cmd); a != nil {
		return c.action(o, a, rest[1:])
	}
	if cmd == "help" {
		return c.root(cmd, rest[1:], n)
	}
	if contains(standardVerbs, cmd) || contains(rootCommands, cmd) {
		return usageErr("%s", c.runsHint(o, cmd))
	}
	a := o.Runner()
	if a == nil {
		return usageErr("%s runs %s, which this box does not have", o.Path, o.Runs)
	}
	return c.action(o, a, rest)
}

// runsHint is the one line a verb that does not apply at a command's menu is answered with: what the menu
// takes, and how to give a target that is spelt like the verb.
func (c *CLI) runsHint(o *Object, verb string) string {
	a := o.Runner()
	if a == nil {
		return fmt.Sprintf("%s has no %s", o.Path, verb)
	}
	line := usageLine(o, a)
	if p := a.Positional(); p != nil {
		return fmt.Sprintf("%s takes %s: %s; for one named %s, give %s=%s", o.Path, noun(p), line, verb, p.Name, verb)
	}
	return fmt.Sprintf("%s has no %s: it runs, as %s", o.Path, verb, line)
}

// runsUsage prints a command's usage, for its path typed alone. It is help, so a terminal is told and the
// line succeeds; a script asked for nothing it can use, so the usage goes to the error output and the exit
// status is a usage error, with no further error line.
func (c *CLI) runsUsage(o *Object) error {
	if c.o.Term != nil {
		c.writeUsage(c.out, o)
		return nil
	}
	c.writeUsage(c.errw, o)
	return &exitError{code: ExitUsage}
}

// writeUsage writes a command's usage line, what it does, its arguments and its other commands.
func (c *CLI) writeUsage(w io.Writer, o *Object) {
	a := o.Runner()
	if a == nil {
		fmt.Fprintf(w, "%s: %s\n", o.Path, o.Help)
		return
	}
	fmt.Fprintf(w, "usage: %s\n", usageLine(o, a))
	if o.Help != "" {
		fmt.Fprintf(w, "  %s\n", o.Help)
	}
	if len(a.Args) > 0 {
		fmt.Fprintln(w, "arguments:")
		for i := range a.Args {
			x := &a.Args[i]
			name, extra := x.Name+"=", ""
			if x.Positional {
				name = "<" + x.Name + ">"
				extra = ", required, first without " + x.Name + "="
			} else if x.Required {
				extra = ", required"
			}
			fmt.Fprintf(w, "  %-24s %s%s\n", name, typeText(x.Type), extra)
		}
	}
	var others []string
	for _, x := range o.Actions {
		if x.Name != o.Runs {
			others = append(others, x.Name)
		}
	}
	if len(others) > 0 {
		fmt.Fprintln(w, "commands:")
		for _, name := range others {
			fmt.Fprintf(w, "  %-24s %s\n", name, trimHelp(o.Action(name).Help))
		}
	}
	fmt.Fprintf(w, "%s <argument>= ? says more of one argument\n", o.Path)
}

// usageLine is a command's line in short: /tool/ping <address> [count= interval= size= ...].
func usageLine(o *Object, a *Action) string {
	parts := []string{o.Path}
	p := a.Positional()
	if p != nil {
		parts = append(parts, "<"+p.Name+">")
	} else {
		// With nothing to give first, the path alone is the usage: the action's name starts it with its defaults.
		parts = append(parts, a.Name)
	}
	var opt []string
	for _, x := range a.Args {
		if x.Positional {
			continue
		}
		if x.Required {
			parts = append(parts, x.Name+"=<"+x.Name+">")
			continue
		}
		opt = append(opt, x.Name+"=")
	}
	if len(opt) > 3 {
		opt = append(opt[:3], "...")
	}
	if len(opt) > 0 {
		parts = append(parts, "["+strings.Join(opt, " ")+"]")
	}
	return strings.Join(parts, " ")
}

// noun is what a positional argument is called in a sentence: an address, a name, a MAC address.
func noun(f *Field) string {
	if f.Type.Kind == "mac" {
		return "a MAC address"
	}
	if strings.ContainsRune("aeiou", rune(f.Name[0])) {
		return "an " + f.Name
	}
	return "a " + f.Name
}
