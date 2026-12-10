// Package alarm is the list of every alarm kind the box can raise: its default severity, the
// object it points at, a line of help, and the part of the box that raises it (A-1416). The core's
// alarms are kept by kind, and /system/health shows them through this list.
package alarm

import (
	"sort"
	"strings"
)

// Severities, least to most serious.
const (
	Info     = "info"
	Warning  = "warning"
	Error    = "error"
	Critical = "critical"
)

// Rank orders severities. Anything that isn't one reads as warning, the way an alarm that did not
// say reads.
func Rank(sev string) int {
	switch sev {
	case Info:
		return 0
	case Warning:
		return 1
	case Error:
		return 2
	case Critical:
		return 3
	}
	return 1
}

// Valid says whether s is one of the four severities.
func Valid(s string) bool { return s == Info || s == Warning || s == Error || s == Critical }

// Entry is one kind, or a family of kinds that share a prefix.
type Entry struct {
	// Kind is the whole kind, or the prefix when Prefix is set. A prefix is what comes before a
	// name: "disk-pool:" for "disk-pool:zroot".
	Kind   string
	Prefix bool
	// Severity is the default, for a raise that does not say. A raise may say a higher or lower one.
	Severity string
	// Object is the path an operator goes to. For a prefix entry the name after the prefix is the
	// row in it. Empty when the alarm has no object of its own.
	Object string
	// Help says what the alarm means and what to do, in words an operator reads.
	Help string
	// Source is the part of the box that raises it.
	Source string
}

var byKind = map[string]Entry{}
var prefixes []Entry

func init() {
	for _, e := range entries {
		if e.Prefix {
			prefixes = append(prefixes, e)
		} else {
			byKind[e.Kind] = e
		}
	}
	// The longest prefix first, so "dhcp-server-down:" is not taken for "dhcp-server-".
	sort.Slice(prefixes, func(i, j int) bool { return len(prefixes[i].Kind) > len(prefixes[j].Kind) })
}

// Lookup finds the entry for a kind.
func Lookup(kind string) (Entry, bool) {
	if e, ok := byKind[kind]; ok {
		return e, true
	}
	for _, p := range prefixes {
		if strings.HasPrefix(kind, p.Kind) {
			return p, true
		}
	}
	return Entry{}, false
}

// Entries returns the list, for the tests and the docs.
func Entries() []Entry { return append([]Entry(nil), entries...) }

// SeverityOf is the severity an alarm of this kind has: what the raise said if it was one of the
// four, else the kind's default, else warning for a kind that declares none.
func SeverityOf(kind, raised string) string {
	if Valid(raised) {
		return raised
	}
	if e, ok := Lookup(kind); ok && Valid(e.Severity) {
		return e.Severity
	}
	return Warning
}

// ObjectOf is the path an alarm of this kind points at, or empty.
func ObjectOf(kind string) string {
	e, _ := Lookup(kind)
	return e.Object
}

// RowOf is the row an alarm names within its object: what follows the prefix, up to a further
// colon. It is empty for a kind that names no row.
func RowOf(kind string) string {
	e, ok := Lookup(kind)
	if !ok || !e.Prefix {
		return ""
	}
	rest := strings.TrimPrefix(kind, e.Kind)
	if i := strings.Index(rest, ":"); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

// Sources lists the parts of the box that raise alarms, from the registry, sorted.
func Sources() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		if e.Source != "" && !seen[e.Source] {
			seen[e.Source] = true
			out = append(out, e.Source)
		}
	}
	sort.Strings(out)
	return out
}
