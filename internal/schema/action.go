package schema

import (
	"errors"
	"fmt"
)

// Action declares something an object can do beyond the standard verbs, such as
// a scan or a key rotation. Generated surfaces offer it from this declaration, and the engine
// and the CLI read what it needs, whether it changes anything and how it runs from here too (A-3472).
type Action struct {
	Name string
	// Title is the action's plain name where a window shows it ("Reset counters" for reset-counters). Empty is
	// the name in words, which a client makes from it.
	Title string
	// Primary marks the action a window offers as its one button, the rest going in its More menu (A-5250). At
	// most one an object, never one that disrupts or destroys. None marked is the first that does neither.
	Primary bool
	Help    string
	Args    []Field

	// Needs is the permission the action needs on its path: read, write, commit, tools, capture,
	// update, backup-secrets, addon, rollback, user-admin, shell, reboot. Empty is commit.
	Needs string
	// Also are further permissions: each on Path (the action's own when empty), always, or only
	// when the argument When asks for it: a bool when it is on, any other argument when it is given at all, with
	// any value (A-3921).
	Also []Need
	// OwnRow lets a user run it on their own row without Needs, as set-password and the TOTP
	// actions allow.
	OwnRow bool
	// ReadOnly: it changes nothing on the box. It needs read on the path by the path rules (a GET's
	// verb), not write, and it is not audited unless Audited.
	ReadOnly bool
	// Audited: on the audit record even though ReadOnly, as a certificate export with a passphrase is.
	Audited bool
	// Impact: "" (no disturbance), "disrupts" (traffic or a session drops: a reset, a restart, a
	// failover) or "destroys" (data goes: wipe, purge, delete, restore over). A client asks before
	// either.
	Impact string
	// Scope: "row" (needs a selector), "object" (refuses one) or "either".
	Scope string
	// Run: "" (the request waits for the answer), "stream" (lines as they come, ?stream=1) or "job".
	Run string
	// Cancel: a job or stream can be stopped part way.
	Cancel bool
	// Upload: takes a file in chunks, with the arguments internal/upload reads.
	Upload bool
	// Result: "" (an object), "file" (one file to download), "candidate" (stages into a candidate,
	// and answers its id).
	Result string
	// Guard: the action is worth what a guarded setting is (A-3990). GuardLogin asks what a root key needs, and
	// the action takes the current-password argument a web session gives.
	Guard string
	// OwnRowOnly: the engine runs it on the actor's own row only, whatever the actor holds.
	OwnRowOnly bool
	// NoToken: an API token may not run it at all.
	NoToken bool
	// TokenNotOwn: an API token may not run it on its own user's row, as it may not change how that user logs
	// in.
	TokenNotOwn bool
	// Shows is how a window shows the answer, when the answer is neither a file nor a candidate: ShowsLines (the
	// answer's ShowsKey holds a string or a list of strings, one line each) or ShowsTable (the answer's ShowsKey holds
	// a list of rows, each a map). Empty is an answer of named fields a window declares for itself, which an action
	// says on purpose by being listed in the repo test that holds every read action to one or the other.
	Shows string
	// ShowsKey is the answer's key that holds the lines or the rows. Empty is "lines" for ShowsLines and "rows" for
	// ShowsTable.
	ShowsKey string
	// Columns are the table's columns, in order, when it needs some left out or put first. Empty shows every key.
	Columns []string
	// PageNext is the answer's key that holds the cursor for the next page, for an action with a PagingAfter
	// argument (A-4661). An action with a PagingOffset argument answers the whole count in "total" instead.
	PageNext string
	// Returns declares the answer's named parts with status types, so a client shows each as what it is: a
	// count, an address, a list of records as a table with named columns (A-4662). An answer part that is not
	// declared is still shown, as structured data, never as JSON text.
	Returns []StatusField
}

// Need is a permission an action needs besides its Needs.
type Need struct{ Perm, When, Path string }

// Perms are the permission words an action may need.
var Perms = []string{"read", "write", "commit", "tools", "capture", "update", "backup-secrets", "addon", "rollback", "user-admin", "shell", "reboot"}

// The words an Action's Impact, Scope, Run and Result take.
const (
	ImpactDisrupts  = "disrupts"
	ImpactDestroys  = "destroys"
	ScopeRow        = "row"
	ScopeObject     = "object"
	ScopeEither     = "either"
	RunStream       = "stream"
	RunJob          = "job"
	ResultFile      = "file"
	ResultCandidate = "candidate"
	ShowsLines      = "lines"
	ShowsTable      = "table"
)

// ActionMeta is an action as generated surfaces see them.
type ActionMeta struct {
	Name     string      `json:"name"`
	Title    string      `json:"title,omitempty"`
	Primary  bool        `json:"primary,omitempty"`
	Help     string      `json:"help,omitempty"`
	Args     []FieldMeta `json:"args,omitempty"`
	Needs    string      `json:"needs"`
	Also     []NeedMeta  `json:"also,omitempty"`
	OwnRow   bool        `json:"own-row,omitempty"`
	ReadOnly bool        `json:"read-only,omitempty"`
	Audited  bool        `json:"audited,omitempty"`
	Impact   string      `json:"impact,omitempty"`
	Scope    string      `json:"scope"`
	Run      string      `json:"run,omitempty"`
	Cancel   bool        `json:"cancel,omitempty"`
	Upload   bool        `json:"upload,omitempty"`
	Result   string      `json:"result,omitempty"`
	// Guard is what the action needs beyond Needs and Also: login, backup-secrets or addon.
	Guard string `json:"guard,omitempty"`
	// OwnRowOnly is an action run on the caller's own row only; NoToken one an API token may not run.
	OwnRowOnly  bool `json:"own-row-only,omitempty"`
	NoToken     bool `json:"no-token,omitempty"`
	TokenNotOwn bool `json:"token-not-own,omitempty"`
	// Shows, ShowsKey and Columns say how the answer is shown (lines or a table) and where in the answer it is.
	Shows    string   `json:"shows,omitempty"`
	ShowsKey string   `json:"shows-key,omitempty"`
	Columns  []string `json:"columns,omitempty"`
	// PageNext and Returns: the next page's cursor key, and the answer's parts typed (A-4661, A-4662).
	PageNext string       `json:"page-next,omitempty"`
	Returns  []StatusMeta `json:"returns,omitempty"`
}

// NeedMeta is a Need as generated surfaces see it.
type NeedMeta struct {
	Perm string `json:"perm"`
	When string `json:"when,omitempty"`
	Path string `json:"path,omitempty"`
}

// NeedsOf is the permission an action needs on its path: commit when none is declared.
func (a Action) NeedsOf() string {
	if a.Needs == "" {
		return "commit"
	}
	return a.Needs
}

// actionMetas is an object's actions as generated surfaces see them.
func actionMetas(o *Object) []ActionMeta {
	var out []ActionMeta
	for _, a := range o.Actions {
		am := ActionMeta{Name: a.Name, Title: a.Title, Primary: a.Primary, Help: a.Help, Needs: a.NeedsOf(), OwnRow: a.OwnRow, ReadOnly: a.ReadOnly,
			Audited: a.Audited, Impact: a.Impact, Scope: a.Scope, Run: a.Run, Cancel: a.Cancel, Upload: a.Upload, Result: a.Result,
			Guard: a.Guard, OwnRowOnly: a.OwnRowOnly, NoToken: a.NoToken, TokenNotOwn: a.TokenNotOwn,
			Shows: a.Shows, ShowsKey: a.ShowsKey, Columns: a.Columns, PageNext: a.PageNext}
		for _, r := range a.Returns {
			am.Returns = append(am.Returns, StatusMeta{Name: r.Name, Type: r.Type.Meta(), Help: r.Help})
		}
		for _, n := range a.Also {
			am.Also = append(am.Also, NeedMeta{Perm: n.Perm, When: n.When, Path: n.Path})
		}
		for i := range a.Args {
			am.Args = append(am.Args, fieldMeta(&a.Args[i]))
		}
		out = append(out, am)
	}
	return out
}

func oneOf(s string, words ...string) bool {
	for _, w := range words {
		if s == w {
			return true
		}
	}
	return false
}

// checkActions checks an object's action declarations when it is added.
func checkActions(o *Object) error {
	primaries := 0
	for _, a := range o.Actions {
		if a.Primary {
			primaries++
			if a.Impact != "" {
				return fmt.Errorf("schema: %s action %s: a primary action cannot disrupt or destroy", o.Path, a.Name)
			}
			if primaries > 1 {
				return fmt.Errorf("schema: %s action %s: more than one primary action", o.Path, a.Name)
			}
		}
		bad := func(f string, x ...any) error {
			return fmt.Errorf("schema: %s action %s: %s", o.Path, a.Name, fmt.Sprintf(f, x...))
		}
		if a.Needs != "" && !oneOf(a.Needs, Perms...) {
			return bad("unknown permission %q in Needs", a.Needs)
		}
		for _, n := range a.Also {
			if !oneOf(n.Perm, Perms...) {
				return bad("unknown permission %q in Also", n.Perm)
			}
			if n.When != "" {
				found := false
				for _, f := range a.Args {
					found = found || f.Name == n.When
				}
				if !found {
					return bad("Also names argument %q, which it has not", n.When)
				}
			}
		}
		if !oneOf(a.Impact, "", ImpactDisrupts, ImpactDestroys) {
			return bad("unknown Impact %q", a.Impact)
		}
		if !oneOf(a.Scope, ScopeRow, ScopeObject, ScopeEither) {
			return bad("Scope must be row, object or either, not %q", a.Scope)
		}
		if !oneOf(a.Run, "", RunStream, RunJob) {
			return bad("unknown Run %q", a.Run)
		}
		if !oneOf(a.Result, "", ResultFile, ResultCandidate) {
			return bad("unknown Result %q", a.Result)
		}
		if a.Upload {
			have := map[string]bool{}
			for _, f := range a.Args {
				have[f.Name] = true
			}
			for _, k := range []string{"offset", "data", "done"} {
				if !have[k] {
					return bad("Upload needs the chunk argument %s", k)
				}
			}
		}
		if a.Result == ResultCandidate {
			found := false
			for _, f := range a.Args {
				found = found || f.Name == "candidate"
			}
			if !found {
				return bad("Result candidate needs a candidate argument")
			}
		}
		if !oneOf(a.Shows, "", ShowsLines, ShowsTable) {
			return bad("Shows must be lines or table, not %q", a.Shows)
		}
		if a.Shows != "" && a.Result != "" {
			return bad("Shows is for an answer that is an object; a %s result is shown as it is", a.Result)
		}
		if a.Shows == "" && (a.ShowsKey != "" || len(a.Columns) > 0) {
			return bad("ShowsKey and Columns need Shows")
		}
		if len(a.Columns) > 0 && a.Shows != ShowsTable {
			return bad("Columns are for a table")
		}
		if a.Cancel && a.Run == "" {
			return bad("Cancel needs Run to be stream or job")
		}
		if a.Guard != "" && !oneOf(a.Guard, Guards...) {
			return bad("unknown Guard %q", a.Guard)
		}
		if a.Guard == GuardLogin {
			found := false
			for _, f := range a.Args {
				found = found || f.Name == "current-password" && f.SecretText
			}
			if !found {
				return bad("Guard login needs a secret-text current-password argument, which a web session gives")
			}
		}
		if a.OwnRowOnly && !a.OwnRow {
			return bad("OwnRowOnly needs OwnRow")
		}
		if err := checkPaging(a); err != nil {
			return bad("%v", err)
		}
		positional := ""
		for _, f := range a.Args {
			if !f.Positional {
				continue
			}
			switch {
			case positional != "":
				return bad("two positional arguments, %s and %s: a bare word can fill only one", positional, f.Name)
			case a.Scope != ScopeObject:
				return bad("argument %s is positional, and only an action on the object as a whole takes one: a bare word there could be a row", f.Name)
			case f.SecretText:
				return bad("argument %s is positional and a secret, which is never typed without its name", f.Name)
			case f.Type == Bool:
				return bad("argument %s is positional and yes or no, which a bare word cannot say", f.Name)
			}
			positional = f.Name
		}
	}
	return checkRuns(o)
}

// checkRuns holds an object whose path runs an action (A-5500) to being a command: one row, no settings, and an
// action that runs on the object as a whole, never one that disrupts or destroys, so that a path typed alone
// can never do harm by a missing word.
func checkRuns(o *Object) error {
	if o.Runs == "" {
		return nil
	}
	bad := func(f string, x ...any) error {
		return fmt.Errorf("schema: %s runs %s: %s", o.Path, o.Runs, fmt.Sprintf(f, x...))
	}
	if o.Kind != Singleton || len(o.Fields) > 0 || o.View || o.Personal {
		return bad("a menu that runs an action is a single object with no settings")
	}
	for _, a := range o.Actions {
		if a.Name != o.Runs {
			continue
		}
		switch {
		case a.Scope != ScopeObject:
			return bad("the action runs on the object as a whole")
		case a.Impact != "":
			return bad("an action that disrupts or destroys is never run by the path")
		case a.Upload || a.Result != "":
			return bad("the action answers lines or an object, not a file or a candidate")
		}
		return nil
	}
	return bad("no such action")
}

// checkPaging holds an action's paging arguments to one shape a table can drive (A-4661): each word at most once,
// on an action whose answer is a table; a limit with an offset or a cursor; an offset never with a cursor; and a
// cursor only where the answer says where the next page starts.
func checkPaging(a Action) error {
	seen := map[string]bool{}
	for _, f := range a.Args {
		if f.Paging == "" {
			continue
		}
		if !oneOf(f.Paging, PagingOffset, PagingLimit, PagingAfter, PagingFilter) {
			return fmt.Errorf("argument %s: unknown Paging %q", f.Name, f.Paging)
		}
		if seen[f.Paging] {
			return fmt.Errorf("two arguments are Paging %s", f.Paging)
		}
		seen[f.Paging] = true
		if f.Required {
			return fmt.Errorf("argument %s: a paging argument is never required, the table fills it in", f.Name)
		}
	}
	if len(seen) == 0 {
		if a.PageNext != "" {
			return errors.New("PageNext needs a Paging after argument")
		}
		return nil
	}
	if a.Shows != ShowsTable {
		return errors.New("paging arguments are for an answer shown as a table")
	}
	if (seen[PagingOffset] || seen[PagingAfter]) && !seen[PagingLimit] {
		return errors.New("an offset or a cursor needs a Paging limit argument")
	}
	if seen[PagingOffset] && seen[PagingAfter] {
		return errors.New("an action pages by offset or by cursor, not both")
	}
	if seen[PagingAfter] != (a.PageNext != "") {
		return errors.New("a Paging after argument and PageNext go together")
	}
	return nil
}
