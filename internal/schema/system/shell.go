package system

import (
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// ShellPath is /system/shell.
const ShellPath = "/system/shell"

// Shell is /system/shell: a root shell, started by the core on a terminal it relays (A-126).
var Shell = schema.Object{
	Path: ShellPath, Title: "Shell", Kind: schema.Singleton,
	Help: "A root bash on the box, for debugging. Needs the shell permission, which is root. Each session is audited, listed, and ends with the CLI session that started it.",
	Fields: []schema.Field{
		{Name: "idle-timeout", Type: schema.Or(schema.Duration(time.Minute, 24*time.Hour), "unlimited"), Default: "15m", Impact: live, Group: general,
			Help: "The shell's TMOUT: how long it waits at a prompt before it exits."},
	},
	Status: []schema.StatusField{
		{Name: "active-sessions", Type: schema.List(schema.String(256), 0), Help: "Who, from where, since when, and the CLI session it belongs to."},
	},
	Actions: []schema.Action{
		{Name: "command", Needs: "shell", Scope: schema.ScopeObject, Help: "Runs one command as the shell would, with no terminal, and returns its output and exit status.", Args: []schema.Field{
			{Name: "command", Type: schema.String(4096), Required: true, Help: "The command line, for bash -c."},
		}},
	},
}
