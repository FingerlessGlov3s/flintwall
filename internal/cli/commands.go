package cli

// Command is one command the CLI has, as the help and the generated reference both give it.
type Command struct {
	Name  string
	Scope string // "any menu" for a root command, "an object" for one every object has
	Help  string // the one-line help, as `?` shows it
	// When says which objects have it, where not all do.
	When string
}

// commandWhen is what allowed decides, in words.
var commandWhen = map[string]string{
	"add": "collections, not single objects or views", "remove": "collections, not single objects or views",
	"copy": "collections, not single objects or views", "enable": "objects with a disabled setting, not views",
	"disable": "objects with a disabled setting, not views", "comment": "collections, not single objects or views",
	"move": "ordered collections", "set": "objects with settings, not views", "unset": "objects with settings, not views",
	"print": "objects with settings or status, and views", "get": "objects with settings or status, and views",
	"monitor": "objects with settings or status, and views", "status": "objects with settings or status, and views",
	"export": "objects with settings", "action": "objects with actions of their own",
}

// CommandsNote is what the reference says of the menus that are commands (A-5500).
const CommandsNote = "No menu that is a command has these: the tools under /tool run from their path, as /tool/ping 192.0.2.1, and offer only their own commands, such as stop."

// CommandTable is the commands the CLI has: the ones that work from any menu, then the ones every
// object has. The CLI's own help and the generated reference both read it, so they cannot differ.
func CommandTable() []Command {
	var out []Command
	for _, n := range rootCommands {
		out = append(out, Command{Name: n, Scope: "any menu", Help: commandHelps[n]})
	}
	for _, n := range objectCommands {
		out = append(out, Command{Name: n, Scope: "an object", Help: commandHelps[n], When: commandWhen[n]})
	}
	return out
}
