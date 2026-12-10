package schema

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Severity says whether a problem blocks a commit.
type Severity string

const (
	SevError   Severity = "error"   // blocks
	SevWarning Severity = "warning" // needs an explicit acknowledge
	SevNotice  Severity = "notice"  // shown in the preview, and blocks nothing
)

// Problem is one thing wrong with a config or a request. It always names the
// path, field and rule, so CLI, UI and API can all show the same reason.
type Problem struct {
	Severity Severity `json:"severity"`
	Code     string   `json:"code"`            // stable, for acknowledge and for docs
	Path     string   `json:"path,omitempty"`  // object path, or the route a request to a route that is no object's was made to (/commit, /rollback, /safe-mode, /import)
	ID       string   `json:"id,omitempty"`    // row
	Field    string   `json:"field,omitempty"` // field
	Rule     string   `json:"rule"`            // machine-readable rule name
	Message  string   `json:"message"`
	// Shown is the field=value text for the message. It's only ever a number or a
	// yes/no. A string could be a secret typed into the wrong place, and an error
	// response is no place to repeat one.
	Shown string `json:"shown,omitempty"`
	// Standing marks a warning a commit's report carries that the running revision already has: the
	// commit that caused it acknowledged it, so it needs no acknowledgement again, and clients show it
	// as a count, not as news, on every later commit (A-5439).
	Standing bool `json:"standing,omitempty"`
}

// Error formats a problem the way the CLI prints it:
// /interface/wireguard mtu=99999: must be between 1280 and 65456
func (p Problem) Error() string {
	var b strings.Builder
	b.WriteString(p.Path)
	if p.ID != "" && p.ID != SingletonID {
		b.WriteString(" ")
		b.WriteString(p.ID)
	}
	if p.Shown != "" {
		b.WriteString(" ")
		b.WriteString(p.Shown)
	} else if p.Field != "" {
		b.WriteString(" ")
		b.WriteString(p.Field)
	}
	// A problem with no place to name (a refused login, a refused token) is its sentence alone, not
	// ": sentence".
	if b.Len() > 0 {
		b.WriteString(": ")
	}
	b.WriteString(p.Message)
	return strings.TrimSpace(b.String())
}

// UnknownField builds the error for a field that isn't in the schema.
func UnknownField(o *Object, name string) Problem {
	return Problem{Severity: SevError, Code: "E-UNKNOWN", Path: o.Path, Field: name, Rule: "unknown-field",
		Message: "no such field on " + o.Path}
}

// FieldError builds the error for a value its type refused.
func FieldError(o *Object, id string, f *Field, in any, err error) Problem {
	p := Problem{Severity: SevError, Code: "E-TYPE", Path: o.Path, ID: id, Field: f.Name, Rule: "type",
		Message: err.Error()}
	if f.Secret() {
		return p
	}
	switch in.(type) {
	case json.Number, int, int64, bool:
		p.Shown = fmt.Sprintf("%s=%v", f.Name, in)
	}
	return p
}

func sortProblems(ps []Problem) {
	slices.SortFunc(ps, func(a, b Problem) int {
		return strings.Compare(a.key(), b.key())
	})
}

func (p Problem) key() string {
	return strings.Join([]string{string(p.Severity), p.Path, p.ID, p.Field, p.Rule, p.Code, p.Message}, "\x00")
}

// Errors returns only the blocking problems.
func Errors(ps []Problem) []Problem {
	var out []Problem
	for _, p := range ps {
		if p.Severity == SevError {
			out = append(out, p)
		}
	}
	return out
}
