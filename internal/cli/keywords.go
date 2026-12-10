package cli

import (
	"fmt"
	"strings"
)

// Keyword is one word a command takes besides the rows and fields the schema gives it. This table is
// the one list of them: Tab, ? and the usage errors read it, and a test holds each parser's own words to it,
// so a word the parser accepts cannot go unlisted.
type Keyword struct {
	// Word is the word as typed. A word that takes a value ends in "=".
	Word string
	Help string
	// Values are the words the value of Word may take, offered after the "=".
	Values []string
	// Sub is the verb this keyword follows: "" for one straight after the command, "*" after any verb.
	Sub string
	// Verb marks a word that begins a sub-command and so changes what follows it.
	Verb bool
	// Path marks a place for a menu path: it is described by ? and completes as the paths do, but is no word.
	Path bool
	// Hint marks a word that is only described: it is not completed, as a revision number is not.
	Hint bool
	// Alias is the word this one stands for, for an alias that is accepted but not worth a line of its own.
	Alias string
}

// name is the word without its "=".
func (k Keyword) name() string { return strings.TrimSuffix(k.Word, "=") }

var impactNames = []string{"live", "peer", "flap", "restart", "recreate"}

// commandKeywords are the keywords of each command that takes words of its own, by command name.
// "print" and "monitor" are the object commands; the rest are the root commands.
var commandKeywords = map[string][]Keyword{
	"export": {
		{Word: "verbose", Help: "write the values left at their defaults too"},
		{Word: "terse", Help: "write only what is set (the default)"},
		{Word: "compact", Help: "the same as terse", Alias: "terse"},
		{Word: "json", Help: "the canonical JSON form of the whole configuration"},
		{Word: "show-secrets", Help: "write the secrets' values in the clear and the stored hashes of users' passwords and API tokens' secrets, so a restore keeps each one working: needs the backup-secrets permission, and asks first at a terminal"},
		{Word: "passphrase=", Help: "with json: seal every secret, API tokens' included, under this passphrase; left empty it is asked for with no echo"},
		{Word: "candidate", Help: "export your staged candidate instead of what is running"},
		{Word: "/<menu>", Help: "export only that menu and those under it, such as /firewall", Path: true},
	},
	"import": {
		{Word: "mode=", Help: "merge adds and sets and removes nothing, for a snippet; replace makes the candidate equal the file", Values: []string{"merge", "replace"}},
		{Word: "passphrase=", Help: "a JSON export's passphrase, for its sealed secrets; asked for with no echo when the file has them and this is not given"},
	},
	"commit": {
		{Word: "message=", Help: "the commit's message, shown in /history"},
		{Word: "check", Help: "validate and show the plan; apply nothing"},
		{Word: "preview", Help: "check, and list the plan's steps"},
		{Word: "confirm=", Help: "apply, and revert by itself unless /confirm comes within this time, such as confirm=5m"},
		{Word: "acknowledge=", Help: "the warning codes, comma-separated, to accept, as a refused commit lists them"},
		{Word: "max-impact=", Help: "refuse a plan that disturbs more than this: live, peer, flap, restart or recreate", Values: impactNames},
		{Word: "auto=", Help: "on or off: commit each valid change by itself, for this session; goes alone", Values: []string{"on", "off"}},
	},
	"diff": {
		{Word: "detail", Help: "show each field's old and new value"},
		{Word: "/<menu>", Help: "only the changes under that menu", Path: true},
		{Word: "from=", Help: "compare against that revision number (the candidate, or running, against it)"},
	},
	"history": {
		{Word: "<N>", Help: "show only the last N commits", Hint: true},
		{Word: "session=", Help: "only the commits of that session"},
		{Word: "diff", Help: "what changed between two revisions: history diff from=N to=M", Verb: true},
		{Word: "from=", Help: "the older revision", Sub: "diff"},
		{Word: "to=", Help: "the newer revision", Sub: "diff"},
	},
	"rollback": {
		{Word: "to=", Help: "a new commit with that revision's content"},
		{Word: "session=", Help: "undo every commit that session made, in one rollback"},
		{Word: "check", Help: "validate and show what it would do; apply nothing"},
		{Word: "message=", Help: "the commit's message"},
		{Word: "acknowledge=", Help: "the warning codes, comma-separated, to accept"},
	},
	"safe-mode": {
		{Word: "on", Help: "hold this session's guard: if the session is lost, the commits since now are undone", Verb: true},
		{Word: "off", Help: "end the guard and keep everything", Verb: true},
		{Word: "discard", Help: "undo what safe mode guarded now", Verb: true},
		{Word: "status", Help: "who holds safe mode and since when", Verb: true},
		{Word: "takeover", Help: "take safe mode over from another session", Verb: true},
		{Word: "timeout=", Help: "how long before safe mode ends by itself, such as 5m", Sub: "*"},
	},
	"job": {
		{Word: "print", Help: "list the jobs, or show one: job print <id>", Verb: true},
		{Word: "watch", Help: "follow a job until it ends: job watch <id>", Verb: true},
		{Word: "cancel", Help: "stop a running job: job cancel <id>", Verb: true},
		{Word: "remove", Help: "forget a finished job: job remove <id>", Verb: true},
		{Word: "json", Help: "the answer as JSON", Sub: "*"},
	},
	"candidate": {
		{Word: "print", Help: "list your open candidates", Verb: true},
		{Word: "attach", Help: "continue one of them: candidate attach <id>", Verb: true},
		{Word: "discard", Help: "drop one of them: candidate discard <id>", Verb: true},
		{Word: "keep", Help: "at the end of a script, keep its candidate rather than discarding it", Verb: true},
	},
	"rebase": {
		{Word: "ours", Help: "on a conflict keep the candidate's value"},
		{Word: "theirs", Help: "on a conflict take the running value"},
	},
	"discard": {
		{Word: "/<menu>", Help: "drop only the staged changes under that menu; with a row after it, only that row", Path: true},
	},
	"print": {
		{Word: "detail", Help: "one block per row, every field that is set"},
		{Word: "verbose", Help: "detail, with the values left at their defaults too"},
		{Word: "terse", Help: "one line per row, the key fields only"},
		{Word: "status", Help: "the live status of the rows, not their settings"},
		{Word: "stats", Help: "the same as status", Alias: "status"},
		{Word: "json", Help: "the rows as JSON"},
		{Word: "count-only", Help: "only how many rows there are"},
		{Word: "without-paging", Help: "do not stop at the end of a screen"},
		{Word: "running", Help: "what is running, not the candidate"},
		{Word: "kernel", Help: "the kernel's own view of it, where the menu has one"},
		{Word: "where", Help: "only the rows that match: where <field> <op> <value> ..."},
		{Word: "sort=", Help: "order the rows by a field"},
		{Word: "proplist=", Help: "the fields to show, comma-separated"},
		{Word: "interval=", Help: "refresh in place at this interval, such as 2s"},
	},
	"monitor": {
		{Word: "once", Help: "print once and stop"},
		{Word: "interval=", Help: "how often to refresh, such as 2s (default 1s)"},
		{Word: "duration=", Help: "stop after this long, such as 30s"},
	},
	// The words every action that answers a file takes besides its own arguments.
	"action-file": {
		{Word: "json", Help: "the answer as JSON"},
		{Word: "to=", Help: "save the file to this path"},
		{Word: "force", Help: "write over a file that is already there"},
	},
}

// keywordsAt are the keywords that can follow the words already typed after a command: the words of
// the command with no verb, or those of the verb in args[0].
func keywordsAt(cmd string, args []string) []Keyword {
	all := commandKeywords[cmd]
	var verb string
	for _, k := range all {
		if k.Verb && len(args) > 0 && args[0] == k.Word {
			verb = k.Word
		}
	}
	var out []Keyword
	for _, k := range all {
		switch {
		case verb != "":
			if k.Sub == verb || k.Sub == "*" {
				out = append(out, k)
			}
		default:
			if k.Sub == "" {
				out = append(out, k)
			}
		}
	}
	return out
}

// keywordNames lists a command's keywords by name, for a usage error.
func keywordNames(cmd string) string {
	var names []string
	for _, k := range commandKeywords[cmd] {
		if k.Alias != "" || k.Sub != "" || k.Path || k.Hint {
			continue
		}
		names = append(names, k.name())
	}
	return strings.Join(names, ", ")
}

// keywordKnown says a word is one the command takes: a keyword, with or without its value.
func keywordKnown(cmd, w string) bool {
	name, _, _ := strings.Cut(w, "=")
	for _, k := range commandKeywords[cmd] {
		if k.name() == name {
			return true
		}
	}
	return false
}

// keywordChoices are what Tab offers for the keywords after the words typed: the words, and after a
// "=" the values that keyword takes.
func keywordChoices(cmd string, args []string, partial string) []string {
	if name, val, ok := strings.Cut(partial, "="); ok {
		var out []string
		for _, k := range commandKeywords[cmd] {
			if k.name() == name && k.Word != name {
				for _, v := range k.Values {
					out = append(out, partial[:len(partial)-len(val)]+v)
				}
			}
		}
		return out
	}
	var out []string
	for _, k := range keywordsAt(cmd, args) {
		if k.Path || k.Hint {
			continue
		}
		out = append(out, k.Word)
	}
	return out
}

// writeKeywordHelp lists a command's keywords with a line each, as ? shows them.
func (c *CLI) writeKeywordHelp(cmd string, args []string) {
	ks := keywordsAt(cmd, args)
	if len(ks) == 0 {
		return
	}
	fmt.Fprintln(c.out, "words:")
	for _, k := range ks {
		w := k.Word
		if k.Alias != "" {
			continue
		}
		fmt.Fprintf(c.out, "  %-24s %s\n", w, k.Help)
	}
}
