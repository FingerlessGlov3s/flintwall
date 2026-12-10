package dns

import (
	"sort"
	"strings"
)

// refusedDirectives are the unbound directives that reach outside the resolver: they read or run
// other files, change who the resolver runs as or where it is confined, or load code (A-2060). They
// are refused in custom-server and custom-toplevel for everyone, the root-level permission
// included, because Flintwall's own config sets the ones it needs (username, chroot, directory,
// pidfile and the log) and nothing else may move them.
var refusedDirectives = []string{
	"include", "include-toplevel", "username", "chroot", "directory", "pidfile", "logfile",
	"python-script", "dynlib-file", "control-interface", "module-config",
}

// clauseHeaders are the unbound clauses. A header inside custom-server would end the server clause
// where Flintwall's own text still follows it, so the text could start a clause of its own at a
// place Flintwall did not plan for: whole clauses belong in custom-toplevel.
var clauseHeaders = []string{
	"server", "remote-control", "forward-zone", "stub-zone", "auth-zone", "view", "python", "dynlib",
	"rpz", "cachedb", "dnstap", "dnscrypt", "ipset", "redis",
}

// CustomRefusal is a custom text that unbound would read as something Flintwall refuses.
type CustomRefusal struct {
	// Code is E-DNS-28 for a refused directive and E-DNS-29 for a clause header in custom-server.
	Code string
	// Word is the directive or header, as written.
	Word string
	// Line is the line it starts on, from 1.
	Line int
}

// CheckCustom reads a custom text the way unbound's configuration reader does, as words, and says
// what it refuses. unbound reads a directive as a word ending in a colon wherever it stands, not
// only at the start of a line, so every word is looked at, and a comment is only recognised when it
// begins the line: a # later in a line may be inside a quoted value, and a directive after the quote
// is still a directive. The cost is that a trailing comment which names a refused directive is
// refused too.
//
// toplevel is true for custom-toplevel, where a clause header is expected.
func CheckCustom(text string, toplevel bool) []CustomRefusal {
	var out []CustomRefusal
	for i, line := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		trimmed := strings.TrimLeft(line, " \t")
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		words := strings.Fields(splitAfterQuotes(strings.ReplaceAll(line, "\t", " ")))
		for wi, w := range words {
			key, _, found := strings.Cut(w, ":")
			if !found || key == "" {
				continue
			}
			lk := strings.ToLower(strings.Trim(key, `"'`))
			if contains(refusedDirectives, lk) {
				out = append(out, CustomRefusal{Code: "E-DNS-28", Word: key + ":", Line: i + 1})
				continue
			}
			// A header is a known clause name, or a word with a colon and nothing after it on the
			// line (a directive has its value after it).
			alone := wi == len(words)-1 && strings.HasSuffix(w, ":")
			if !toplevel && (contains(clauseHeaders, lk) || (alone && wi == 0)) {
				out = append(out, CustomRefusal{Code: "E-DNS-29", Word: key + ":", Line: i + 1})
			}
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Line < out[b].Line })
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// splitAfterQuotes puts a space after each closing quote. The resolver's reader is back at the
// start of a directive the moment a quoted value closes, so `"x"username: ""` is a value and then
// a directive; read as white-space words it is one word whose key is not on the list.
// A quote that opens a run is left alone, and so is a quote of the other kind inside one.
func splitAfterQuotes(line string) string {
	var b strings.Builder
	var open byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		b.WriteByte(c)
		switch {
		case open == 0 && (c == '"' || c == '\''):
			open = c
		case open != 0 && c == open:
			open = 0
			b.WriteByte(' ')
		}
	}
	return b.String()
}
