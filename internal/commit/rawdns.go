package commit

import (
	"fmt"

	"flintwall.org/flintwall/internal/schema"
	dnss "flintwall.org/flintwall/internal/schema/dns"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

// rawFields are the settings whose text is handed to a daemon that starts as root as it is, so
// setting one needs the dns-raw permission and not only a write on the path (A-2060). The
// directives that reach outside the resolver are refused for everyone by the schema.
var rawFields = map[string][]string{dnss.Path: {"custom-server", "custom-toplevel"}}

// needsRaw says whether a row's field is one of the raw ones, set to something other than what the
// row has now. Clearing a text asks for nothing: it only takes root-level text away.
func needsRaw(path, field string, now, next schema.Value) bool {
	for _, f := range rawFields[path] {
		if f == field {
			return !next.IsZero() && now != next
		}
	}
	return false
}

// requireRaw is the check at staging: the actor sets raw text, so it must hold dns-raw.
func (a Actor) requireRaw(path, field string, now, next schema.Value) error {
	if !needsRaw(path, field, now, next) || a.Can(PermDNSRaw) {
		return nil
	}
	return refuse(ErrForbidden, "E-PERM", "dns-raw", path, fmt.Sprintf("%s needs the dns-raw permission, which user %q doesn't have: the text is read by the resolver, which starts as root", field, a.User))
}

// rawProblems is the check at commit, so every way a candidate gets such text (an import, a restored
// candidate, a merge of another's edit) meets it: a commit that sets raw text different from the
// running config's, by an actor without dns-raw, is refused. A rollback is a return to text an
// earlier commit already passed, and the box's own commits and a replica's (checked on the primary,
// against its author) are not the author's to answer for.
func (e *Engine) rawProblems(prev, next *schema.Config, a Actor) []schema.Problem {
	if a.Can(PermDNSRaw) || a.Via == "system" || a.Source == schemaha.ReplicaSource {
		return nil
	}
	var out []schema.Problem
	for path, fields := range rawFields {
		for _, r := range next.Rows(path) {
			old, _ := prev.Row(path, r.ID)
			for _, f := range fields {
				if needsRaw(path, f, old.Get(f), r.Get(f)) {
					out = append(out, schema.Problem{Severity: schema.SevError, Code: "E-PERM", Rule: "dns-raw", Path: path, ID: r.ID, Field: f,
						Message: fmt.Sprintf("%s needs the dns-raw permission, which user %q doesn't have: the text is read by the resolver, which starts as root", f, a.User)})
				}
			}
		}
	}
	return out
}
