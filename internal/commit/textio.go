package commit

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// TextExportOptions shape /export.
type TextExportOptions struct {
	// Path exports only that subtree: the object at it, and those below.
	Path string
	// Verbose writes defaults too. Compact, the default, writes only what's set.
	Verbose bool
	// Candidate exports a candidate's view instead of running.
	Candidate string
	// ShowSecrets writes the secret fields' values in the clear (A-141). It needs the
	// backup-secrets permission, and is audited with a count, never a value.
	ShowSecrets bool
}

// ClearSecretsBanner opens an export made with ShowSecrets, so nobody keeps one by accident, and
// tells an import to read secret fields as values.
const ClearSecretsBanner = "# CONTAINS SECRETS IN THE CLEAR"

func underPath(path, prefix string) bool {
	return prefix == "" || prefix == "/" || path == prefix || strings.HasPrefix(path, strings.TrimSuffix(prefix, "/")+"/")
}

// ExportText writes config as the commands that recreate it, in dependency order, so it can
// be read, diffed and imported (A-127, A-141). It starts with a # header an import ignores. It
// holds config only: managed and dynamic rows aren't config. A secret shows its reference, so
// re-importing on the same box is no change, and the value never leaves.
func (e *Engine) ExportText(a Actor) (string, error) {
	return e.ExportTextWith(a, TextExportOptions{})
}

// ExportTextWith is ExportText with options.
func (e *Engine) ExportTextWith(a Actor, o TextExportOptions) (string, error) {
	if err := a.requirePath(PermRead, o.Path); err != nil {
		return "", err
	}
	if o.ShowSecrets {
		// Checked before anything is read, and audited as denied, so a refusal leaves a trace.
		if err := a.require(PermSecrets, ""); err != nil {
			en := a.entry("config.export")
			en.Result, en.Detail = "denied", "show-secrets"
			e.mustAudit(en)
			return "", err
		}
	}
	rev, cfg := e.Running()
	what := "running"
	if o.Candidate != "" {
		var err error
		if cfg, err = e.View(a, o.Candidate); err != nil {
			return "", err
		}
		what = "candidate " + o.Candidate
	}
	name := "flintwall"
	if r, ok := cfg.Row(system.Identity.Path, schema.SingletonID); ok && r.Get("name").Str() != "" {
		name = r.Get("name").Str()
	}
	// The rows are written first, so the header can say what the file leaves out (A-5731).
	var b strings.Builder
	clearCount, hashCount := 0, 0
	// What a plain export leaves out, by kind: what carries each differs (A-5731).
	var refPasswords, refTokens, refOther int
	for _, path := range e.dependencyOrder() {
		ob := e.reg.Object(path)
		if ob.View || !underPath(path, o.Path) || !a.CanRead(path) {
			continue
		}
		rows := cfg.Rows(path)
		if ob.Kind == schema.Singleton {
			r, ok := cfg.Row(path, schema.SingletonID)
			if !ok && !o.Verbose {
				continue
			}
			if !ok {
				r = schema.NewRow(schema.SingletonID, "")
			}
			rows = []schema.Row{r}
		}
		for _, r := range rows {
			verb := "add"
			if ob.Kind == schema.Singleton {
				verb = "set"
			}
			var words []string
			var nodeSpecific []string
			for i := range ob.Fields {
				f := &ob.Fields[i]
				v := r.Get(f.Name)
				if v.IsZero() && o.Verbose {
					v = f.DefaultValue()
				}
				if v.IsZero() {
					continue
				}
				if f.NodeSpecific {
					nodeSpecific = append(nodeSpecific, f.Name)
				}
				st, isSecret := f.Type.(schema.SecretType)
				if isSecret && !o.ShowSecrets && schema.ValidSecretRef(v.Str()) {
					switch {
					case st.Hash != nil && st.Reveal:
						refTokens++
					case st.Hash != nil:
						refPasswords++
					default:
						refOther++
					}
				}
				if isSecret && o.ShowSecrets {
					if st.Hash != nil && st.CarryHash != nil {
						// A password's hash or an API token's sha256, written as the hash, never a value: the import stores it as it is (A-5730, A-5712).
						stored, err := e.secrets.Get(v.Str())
						if err != nil {
							return "", fmt.Errorf("%s %s: its secret can't be read, so nothing is exported", path, f.Name)
						}
						hashCount++
						words = append(words, f.Name+"="+schema.QuoteWord(schema.HashedSecretPrefix+string(stored), false))
						continue
					}
					if schema.ValidSecretName(v.Str()) {
						// A name is not a value: the value is /system/secret's, exported there.
						words = append(words, f.Name+"="+v.Str())
						continue
					}
					plain, err := e.secrets.Get(v.Str())
					if err != nil {
						return "", fmt.Errorf("%s %s: its secret can't be read, so nothing is exported", path, f.Name)
					}
					clearCount++
					words = append(words, f.Name+"="+schema.QuoteWord(string(plain), false))
					continue
				}
				words = append(words, f.Name+"="+schema.QuoteWord(e.textOf(cfg, f.Type, v), false))
			}
			if ob.Kind == schema.Singleton && len(words) == 0 {
				continue
			}
			if len(nodeSpecific) > 0 {
				fmt.Fprintf(&b, "# node-specific: %s\n", strings.Join(nodeSpecific, ", "))
			}
			b.WriteString(path + " " + verb)
			for _, w := range words {
				b.WriteString(" " + w)
			}
			b.WriteString("\n")
		}
	}
	var h strings.Builder
	if o.ShowSecrets {
		h.WriteString(ClearSecretsBanner + "\n")
	}
	fmt.Fprintf(&h, "# Flintwall config, schema version %d, box %s, revision %d (%s), %s\n", schema.Version, name, rev, what,
		e.now().UTC().Format(time.RFC3339))
	if o.Path != "" {
		fmt.Fprintf(&h, "# subtree %s: importing this replaces only what's under it\n", o.Path)
	}
	h.WriteString(secretsHeader(o.ShowSecrets, clearCount, hashCount, refPasswords, refTokens, refOther))
	text := h.String() + b.String()
	entry := a.entry("config.export")
	entry.Commit, entry.Result, entry.Detail = rev, "success", "as text"
	if o.ShowSecrets {
		entry.Detail = fmt.Sprintf("as text, show-secrets, %d secrets in the clear, %d password hashes", clearCount, hashCount)
	}
	if o.Path != "" {
		entry.Path = o.Path
	}
	if err := e.audit.Append(entry); err != nil {
		return "", err
	}
	return text, nil
}

// What carries each kind of secret, said the same way by an export's header and an import's notice
// (A-5731). A backup with secrets and the JSON export under a passphrase carry every kind, as the
// store holds it; show-secrets carries values and the stored hashes of passwords and API tokens' secrets,
// which keeps a restored token working with its original secret (A-5712); a plain export carries none.
const (
	carriesAll   = "a backup with secrets or /export json passphrase= carries every secret"
	carriesShown = "/export show-secrets keeps each user's password and API token working with its original secret"
)

// secretsHeader is the comment an export's header gives about secrets: what a plain export leaves out
// and what to use for a full restore, or what a show-secrets export holds. "" when there are none.
func secretsHeader(shown bool, clear, hashes, passwords, tokens, other int) string {
	plural := func(n int, one, many string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %s", n, many)
	}
	if shown {
		if clear+hashes == 0 {
			return ""
		}
		return fmt.Sprintf("# holds %s in the clear and %s (a user's password or an API token's secret), so a restore keeps each working with its original secret\n",
			plural(clear, "secret", "secrets"), plural(hashes, "stored hash", "stored hashes"))
	}
	n := passwords + tokens + other
	if n == 0 {
		return ""
	}
	var kinds []string
	if passwords > 0 {
		kinds = append(kinds, plural(passwords, "user password", "user passwords"))
	}
	if tokens > 0 {
		kinds = append(kinds, plural(tokens, "API token secret", "API token secrets"))
	}
	if other > 0 {
		kinds = append(kinds, plural(other, "key or other secret", "keys and other secrets"))
	}
	return fmt.Sprintf("# leaves out the values of %s (%s), written as references: a restore onto another box or a fresh install needs them again. For a full restore, %s; %s\n",
		plural(n, "secret", "secrets"), strings.Join(kinds, ", "), carriesAll, carriesShown)
}

// upperFirst is s with its first letter a capital, to start a sentence.
func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// missingSecretHint says what carries a missing secret of this field's kind, and what else to do, for an
// import's notice (A-5731).
func missingSecretHint(f *schema.Field) string {
	st, _ := f.Type.(schema.SecretType)
	if st.Hash != nil && st.Reveal {
		return "a plain export carries no API token's secret, so restore from a file that carries it (/export show-secrets, /export json passphrase= or a backup with secrets) to keep the original, or set " + f.Name + "=auto on the row for a new one, or remove the row"
	}
	return "set it again, or restore from a file that carries it: /export show-secrets, /export json passphrase= or a backup with secrets"
}

// textOf is a value's text, unquoted: a reference as its target's key, a list as its items,
// each quoted if it needs it.
func (e *Engine) textOf(cfg *schema.Config, t schema.Type, v schema.Value) string {
	switch tt := t.(type) {
	case schema.OrType:
		if _, isRef := tt.Elem.(schema.RefType); isRef && !slices.Contains(tt.Words, v.Str()) {
			return e.textOf(cfg, tt.Elem, v)
		}
		if _, isList := tt.Elem.(schema.ListType); isList && !slices.Contains(tt.Words, v.Str()) {
			return e.textOf(cfg, tt.Elem, v)
		}
		if s := v.Str(); s != "" || strings.HasPrefix(v.String(), `"`) {
			return s
		}
		return v.String()
	case schema.BoolType:
		if v.Bool() {
			return "yes"
		}
		return "no"
	case schema.RefType:
		target := e.reg.Object(tt.Path)
		if target != nil && target.Key != "" {
			if r, ok := cfg.Row(tt.Path, v.Str()); ok {
				return r.Get(target.Key).Str()
			}
		}
		return v.Str()
	case schema.ListType:
		items := v.Items()
		parts := make([]string, len(items))
		for i, it := range items {
			parts[i] = schema.QuoteWord(e.textOf(cfg, tt.Elem, it), true)
		}
		return strings.Join(parts, ",")
	case schema.IntType, schema.SizeType, schema.RateType:
		return strconv.FormatInt(v.Int(), 10)
	}
	if s := v.Str(); s != "" || strings.HasPrefix(v.String(), `"`) {
		return s
	}
	return v.String()
}

// TextImportOptions shape /import of a text export.
type TextImportOptions struct {
	// Merge adds and sets, and removes nothing, for a snippet. Without it, the import is
	// declarative: what it covers becomes what the file says.
	Merge bool
}

// textRow is one parsed line.
type textRow struct {
	line   int
	path   string
	fields map[string]string
}

// ImportText loads a text export into a candidate (A-127). It's declarative: a whole-config
// file makes the candidate equal to it, and a subtree's file, whose header names the subtree,
// replaces only that subtree. Rows are matched by their key, or with no key by their content,
// so a row that hasn't changed keeps its id and makes no diff, and re-importing an export on
// the same box is an empty diff. With Merge, nothing is removed. Lines starting # are ignored,
// apart from the subtree header. Nothing is applied: it's staged, like any change.
func (e *Engine) ImportText(a Actor, candID, text string, o TextImportOptions) (*ImportResult, error) {
	if err := a.require(PermWrite, ""); err != nil {
		return nil, err
	}
	rows, subtree, problems := e.parseText(text)
	clear := strings.HasPrefix(text, ClearSecretsBanner)
	if clear {
		// Reading values in needs the permission that wrote them out (A-141).
		if err := a.require(PermSecrets, ""); err != nil {
			return nil, err
		}
	}
	if !o.Merge && !strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(text, ClearSecretsBanner)), "# Flintwall config") {
		// Declarative means what isn't in the file goes, so a file has to say it's an export
		// before it can remove anything. A snippet is mode=merge.
		problems = append(problems, schema.Problem{Severity: schema.SevError, Code: "E-IMPORT", Rule: "header",
			Message: "this doesn't start with an export's header, so it can't replace config: mode=merge adds a snippet"})
	}
	if len(problems) > 0 {
		e.auditImportDenied(a, problems)
		return nil, &Error{Kind: ErrInvalid, Problems: problems}
	}
	rev, latest := e.Running()
	var result *ImportResult
	info, err := e.edit(a, candID, func(c *candidate, next *draft) ([]store.AuditEntry, error) {
		view, _, _, err := e.view(c)
		if err != nil {
			return nil, err
		}
		target, supplied, problems := e.buildTarget(a, view, rows, subtree, o.Merge, clear)
		if len(problems) > 0 {
			return nil, &Error{Kind: ErrInvalid, Problems: problems}
		}
		target, kept := e.keepLocalSecrets(target, view, nil)
		// Every row the file changes, removals included, is held to what a direct edit of it asks
		// (A-2890). A line that changes nothing asks nothing, so a reader's own export goes back in.
		if problems := e.stagedProblems(a, schema.Diff(e.reg, latest, target), latest, target,
			stageCheck{path: true, immutable: true, bind: true, supplied: supplied, view: view, named: textPaths(rows)}); len(problems) > 0 {
			return nil, stageError(problems)
		}
		next.ReplaceAll(changesBetween(e.reg, latest, target))
		c.base = rev
		result = &ImportResult{Problems: kept}
		for _, p := range e.checkSecrets(target) {
			p.Severity = schema.SevNotice
			// A plain export holds references, never values, so on a box that lacks them the commit is
			// refused: say so now, with the row and field, and what carries a value across.
			who := "this row"
			if o := e.reg.Object(p.Path); o != nil {
				if r, ok := target.Row(p.Path, p.ID); ok {
					if n := r.Get(o.Key).Str(); o.Key != "" && n != "" {
						who = n
					}
				}
			}
			p.Message = fmt.Sprintf("%s has no value for this secret on this box: this export carries a reference, not the value. %s. /commit is refused until then", who, upperFirst(missingSecretHint(e.reg.Object(p.Path).Field(p.Field))))
			result.Problems = append(result.Problems, p)
		}
		en := a.entry("config.import")
		en.Detail = fmt.Sprintf("text into candidate %s, %d changes", c.id, next.Len())
		if subtree != "" {
			en.Path = subtree
		}
		return []store.AuditEntry{en}, nil
	})
	if err != nil {
		return nil, err
	}
	result.Candidate = info
	return result, nil
}

// parseText reads the lines. Each is "<path> add|set field=value ...", as an export writes
// them, with a \ at the end of a line continuing it.
func (e *Engine) parseText(text string) ([]textRow, string, []schema.Problem) {
	var rows []textRow
	var problems []schema.Problem
	subtree := ""
	bad := func(line int, path, msg string) {
		problems = append(problems, schema.Problem{Severity: schema.SevError, Code: "E-IMPORT", Rule: "line", Path: path,
			Message: fmt.Sprintf("line %d: %s", line, msg)})
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	// An export says which schema version it was written at. An older one is read through the migration
	// of the words it uses, so an upgrade does not make last month's export unreadable. A snippet with no
	// header is written in this build's words.
	from := schema.Version
	for i, l := range lines {
		if s, ok := strings.CutPrefix(strings.TrimSpace(l), "# Flintwall config, schema version "); ok {
			n, err := strconv.Atoi(strings.TrimSpace(strings.SplitN(s, ",", 2)[0]))
			switch {
			case err != nil || n < 1:
				bad(i+1, "", "the header's schema version is not a whole number of 1 or more")
				return nil, "", problems
			case n > schema.Version:
				// What a later version changed is not known here: reading its lines in this build's words
				// could stage the old meaning of a word that kept its spelling (A-4077).
				bad(i+1, "", fmt.Sprintf("this export is schema version %d and this image supports up to %d: update the box first", n, schema.Version))
				return nil, "", problems
			case n < 2:
				// Version 2 changed values that have no text form (sensor limits, prefix lists, BGP templates),
				// so a version 1 export is not read by this build as text.
				bad(i+1, "", "this export is schema version 1, whose lines this build does not read: import it as JSON, which is migrated")
				return nil, "", problems
			}
			from = n
			break
		}
	}
	for i := 0; i < len(lines); i++ {
		n := i + 1
		line := strings.TrimSpace(lines[i])
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
			i++
			line = strings.TrimSuffix(line, "\\") + " " + strings.TrimSpace(lines[i])
		}
		if s, ok := strings.CutPrefix(line, "# subtree "); ok {
			subtree, _, _ = strings.Cut(s, ":")
			subtree = strings.TrimSpace(subtree)
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		words, err := schema.Tokenize(line)
		if err != nil {
			bad(n, "", err.Error())
			continue
		}
		if len(words) < 2 {
			bad(n, "", "needs a path and add or set")
			continue
		}
		path, verb := words[0], words[1]
		ob := e.reg.Object(path)
		switch {
		case ob == nil:
			bad(n, path, "no such object type")
			continue
		case ob.View:
			bad(n, path, "is a read-only view")
			continue
		case ob.Kind == schema.Singleton && verb != "set", ob.Kind != schema.Singleton && verb != "add":
			bad(n, path, "an export only has add, and set for a singleton")
			continue
		}
		r := textRow{line: n, path: path, fields: map[string]string{}}
		given := map[string]string{}
		var order []string
		for _, w := range words[2:] {
			name, val, ok := strings.Cut(w, "=")
			if !ok {
				bad(n, path, fmt.Sprintf("%q isn't field=value", name))
				continue
			}
			if _, dup := given[name]; dup {
				bad(n, path, name+" is given twice")
				continue
			}
			given[name] = val
			order = append(order, name)
		}
		migrated := false
		if from < 3 {
			if err := schema.MigrateTextRowV3(path, given); err != nil {
				bad(n, path, err.Error())
				continue
			}
			migrated = true
		}
		if from < 4 {
			if err := schema.MigrateTextRowV4(path, given); err != nil {
				bad(n, path, err.Error())
				continue
			}
			migrated = true
		}
		if from < 5 {
			if err := schema.MigrateTextRowV5(path, given); err != nil {
				bad(n, path, err.Error())
				continue
			}
			migrated = true
		}
		if from < 6 {
			if err := schema.MigrateTextRowV6(path, given); err != nil {
				bad(n, path, err.Error())
				continue
			}
		}
		if from < 9 {
			if err := schema.MigrateTextRowV9(path, given); err != nil {
				bad(n, path, err.Error())
				continue
			}
			migrated = true
		}
		if migrated {
			order = order[:0]
			for name := range given {
				order = append(order, name)
			}
			sort.Strings(order)
		}
		for _, name := range order {
			if ob.Field(name) == nil {
				problems = append(problems, schema.UnknownField(ob, name))
				continue
			}
			r.fields[name] = given[name]
		}
		rows = append(rows, r)
	}
	return rows, subtree, problems
}

// buildTarget is the config the import asks for, matching rows to what's there. It also returns the
// references it stored from values given in the clear, which are the actor's own.
func (e *Engine) buildTarget(a Actor, view *schema.Config, rows []textRow, subtree string, merge, clear bool) (*schema.Config, map[string]bool, []schema.Problem) {
	var problems []schema.Problem
	supplied := map[string]bool{}
	b := view.Edit()
	if !merge {
		// What the file covers starts empty, so the file decides what exists there. A path its actor
		// can't read is covered only if a line names it: an export leaves such a path out (A-2892).
		named := map[string]bool{}
		for _, r := range rows {
			named[r.path] = true
		}
		for _, path := range e.reg.Paths() {
			ob := e.reg.Object(path)
			if ob.View || !underPath(path, subtree) || (!named[path] && !a.CanRead(path)) {
				continue
			}
			for _, r := range view.Rows(path) {
				b.Delete(path, r.ID)
			}
		}
	}
	// Ids for keyed rows, first, so references between rows resolve whatever the order.
	type planned struct {
		row textRow
		id  string
	}
	var plan []planned
	byKey := map[string]map[string]string{} // path, key text, id
	for _, r := range rows {
		ob := e.reg.Object(r.path)
		if subtree != "" && !underPath(r.path, subtree) {
			problems = append(problems, schema.Problem{Severity: schema.SevError, Code: "E-IMPORT", Rule: "subtree", Path: r.path,
				Message: fmt.Sprintf("line %d is outside the subtree %s this file says it covers", r.line, subtree)})
			continue
		}
		id := ""
		switch {
		case ob.Kind == schema.Singleton:
			id = schema.SingletonID
		case ob.Key != "":
			keyText := r.fields[ob.Key]
			if v, err := ob.Field(ob.Key).Type.Normalize(schema.TextInput(ob.Field(ob.Key).Type, keyText)); err == nil {
				if found, ok := schema.FindRow(ob, view, v.Str()); ok && found.Get(ob.Key) == v {
					id = found.ID
				}
			}
			if byKey[r.path] == nil {
				byKey[r.path] = map[string]string{}
			}
			if id == "" {
				id = schema.NewID()
			}
			byKey[r.path][keyText] = id
		}
		plan = append(plan, planned{row: r, id: id})
	}
	resolve := func(path, text string) (string, bool) {
		if id, ok := byKey[path][text]; ok {
			return id, true
		}
		if r, ok := schema.FindRow(e.reg.Object(path), view, text); ok {
			return r.ID, true
		}
		return "", false
	}
	// Values, then keyless rows matched by content.
	type built struct {
		path string
		row  schema.Row
	}
	var out []built
	byContent := contentIndex{}
	for _, p := range plan {
		ob := e.reg.Object(p.row.path)
		vals := map[string]schema.Value{}
		defaulted := map[string]schema.Value{}
		for name, text := range p.row.fields {
			f := ob.Field(name)
			var v schema.Value
			var err error
			if clear && f.Secret() {
				// A value in the clear goes into the secret store through the normal set path, and a password's
				// hash as it is (A-5730). The value this box holds for the same row, if the same, is kept, so a
				// box's own show-secrets export goes back in as no change.
				var en *store.AuditEntry
				var keep bool
				cur := schema.Value{}
				if existing, ok := view.Row(p.row.path, p.id); ok && p.id != "" {
					cur = existing.Get(name)
				}
				st, _ := f.Type.(schema.SecretType)
				if h, isHash := strings.CutPrefix(text, schema.HashedSecretPrefix); isHash && st.Hash != nil {
					v, keep, en, err = e.secretHash(a, ob, f, st, cur, h)
				} else {
					v, keep, en, err = e.secretValue(a, ob, f, cur, text, view, schema.NewRow(p.id, ""), nil)
				}
				if err == nil && keep {
					v = cur
				}
				if err == nil && en != nil {
					e.mustAudit(*en)
					supplied[v.Str()] = true
				}
			} else {
				v, err = e.textToValue(f, text, resolve)
			}
			if err != nil {
				problems = append(problems, schema.FieldError(ob, p.id, f, nil, fmt.Errorf("line %d: %w", p.row.line, err)))
				continue
			}
			if v != f.DefaultValue() || f.KeepDefault {
				vals[name] = v
			} else {
				defaulted[name] = v
			}
		}
		id := p.id
		if id == "" {
			// No key: the same content is the same row, the first unused one in the path's order.
			id = byContent.match(view, ob, p.row.path, vals)
			if id == "" {
				id = schema.NewID()
			}
		}
		var row schema.Row
		if existing, ok := view.Row(p.row.path, id); ok && merge {
			row = existing
		} else {
			row = schema.NewRow(id, "")
			if existing, ok := view.Row(p.row.path, id); ok {
				row = schema.NewRow(id, existing.Pos)
			}
		}
		for name, v := range vals {
			row = row.With(name, v)
		}
		// A field the row already holds at its default, which the file names with that value, stays as
		// it is: an export of this box imports as no change.
		if existing, ok := view.Row(p.row.path, id); ok && !merge {
			for name, v := range defaulted {
				if cur := existing.Get(name); !cur.IsZero() && cur == v {
					row = row.With(name, v)
				}
			}
		}
		if merge {
			// A line that names a field with its default value puts it back to that value when the row
			// holds another, as a direct set does. A row that holds nothing there already has it.
			for name, v := range defaulted {
				if cur := row.Get(name); !cur.IsZero() && cur != v {
					row = row.With(name, v)
				}
			}
		}
		out = append(out, built{path: p.row.path, row: row})
	}
	// Order: an ordered collection keeps its rows' positions while the file's order is theirs,
	// and is given new ones in the file's order if not.
	byPath := map[string][]int{}
	for i, x := range out {
		byPath[x.path] = append(byPath[x.path], i)
	}
	for path, idx := range byPath {
		if e.reg.Object(path).Kind != schema.Ordered {
			continue
		}
		keep := true
		prev := ""
		for _, i := range idx {
			pos := out[i].row.Pos
			if pos == "" || pos <= prev {
				keep = false
				break
			}
			prev = pos
		}
		if merge && !keep {
			// A snippet's new rows go after what's there.
			last := ""
			for _, r := range view.Rows(path) {
				last = max(last, r.Pos)
			}
			hi := e.publishedFloor(path, last)
			for _, i := range idx {
				if out[i].row.Pos == "" {
					last = keyAmong(last, hi)
					out[i].row = out[i].row.WithPos(last)
				}
			}
			continue
		}
		if !keep {
			pos := ""
			hi := e.publishedFloor(path, "")
			for _, i := range idx {
				pos = keyAmong(pos, hi)
				out[i].row = out[i].row.WithPos(pos)
			}
		}
	}
	for _, x := range out {
		b.Put(x.path, x.row)
	}
	return b.Done(), supplied, problems
}

// secretHash stores a hash an export made with show-secrets carried, as it is, for a field whose type
// carries its hash (A-5730). Only an import of a file with the clear banner reads one, which needs the
// backup-secrets permission, as writing it did. The hash this box holds for the row, if the same, is kept.
func (e *Engine) secretHash(a Actor, o *schema.Object, f *schema.Field, t schema.SecretType, current schema.Value, h string) (schema.Value, bool, *store.AuditEntry, error) {
	if t.CarryHash == nil {
		return schema.Value{}, false, nil, errors.New("no export carries this secret's hash: set a new one after the import")
	}
	if err := t.CarryHash([]byte(h)); err != nil {
		return schema.Value{}, false, nil, err
	}
	if !current.IsZero() && schema.ValidSecretRef(current.Str()) && e.secrets.Matches(current.Str(), []byte(h)) {
		return schema.Value{}, true, nil, nil
	}
	ref, err := e.secrets.Put([]byte(h))
	if err != nil {
		return schema.Value{}, false, nil, errors.New("the secret store can't be written")
	}
	v, err := f.Type.Normalize(ref)
	if err != nil {
		return schema.Value{}, false, nil, err
	}
	en := a.entry("secret.write")
	en.Path, en.Field, en.New, en.Detail = o.Path, f.Name, ref, "a hash from an export made with show-secrets"
	return v, false, &en, nil
}

// keepLocalSecrets is A-5732: in a config an import asks for, a field whose type keeps the local value
// (a user's password) and whose reference has no value on this box takes the value this box holds for
// the row of the same key, when there is one, and a notice says so. A plain export carries no password,
// so restoring one onto a fresh install keeps the installer's administrator's password, the one the
// person restoring logs in with, rather than refusing the commit for it. A user this box doesn't have
// is left to the missing-secret notice. Nothing is taken that this field of this path doesn't hold.
// pending are the references the import is about to store, which are not missing.
func (e *Engine) keepLocalSecrets(target, view *schema.Config, pending map[string][]byte) (*schema.Config, []schema.Problem) {
	var notes []schema.Problem
	var b *schema.Builder
	for _, path := range target.Paths() {
		o := e.reg.Object(path)
		if o == nil || o.Key == "" {
			continue
		}
		for i := range o.Fields {
			f := &o.Fields[i]
			st, ok := f.Type.(schema.SecretType)
			if !ok || !st.KeepLocal {
				continue
			}
			for _, r := range target.Rows(path) {
				ref := r.Get(f.Name).Str()
				if _, coming := pending[ref]; !schema.ValidSecretRef(ref) || coming || e.secrets.Has(ref) {
					continue
				}
				for _, local := range view.Rows(path) {
					own := local.Get(f.Name).Str()
					if local.Get(o.Key) != r.Get(o.Key) || !schema.ValidSecretRef(own) || !e.secrets.Has(own) {
						continue
					}
					if b == nil {
						b = target.Edit()
					}
					b.Put(path, r.With(f.Name, local.Get(f.Name)))
					notes = append(notes, schema.Problem{Severity: schema.SevNotice, Code: "N-IMPORT-2", Path: path, ID: r.ID, Field: f.Name, Rule: "secret-kept-local",
						Message: fmt.Sprintf("%s keeps this box's own %s: the file's isn't on this box (a plain export carries none)", r.Get(o.Key).Str(), f.Name)})
					break
				}
			}
		}
	}
	if b == nil {
		return target, nil
	}
	return b.Done(), notes
}

// textToValue reads one field's text.
func (e *Engine) textToValue(f *schema.Field, text string, resolve func(path, text string) (string, bool)) (schema.Value, error) {
	if f.Secret() {
		// An export carries a secret's reference. On the box it came from, that's the value;
		// elsewhere, checkSecrets says it needs entering again.
		if !schema.ValidSecretRef(text) && !schema.ValidSecretName(text) {
			return schema.Value{}, fmt.Errorf("must be a secret reference, as an export writes it: set the value itself afterwards")
		}
		return f.Type.Normalize(text)
	}
	in := schema.TextInput(f.Type, text)
	t := f.Type
	if or, ok := t.(schema.OrType); ok {
		if s, isStr := in.(string); isStr && slices.Contains(or.Words, s) {
			return or.Normalize(s)
		}
		t = or.Elem
	}
	switch tt := t.(type) {
	case schema.RefType:
		id, ok := resolve(tt.Path, text)
		if !ok {
			return schema.Value{}, fmt.Errorf("must name a row of %s", tt.Path)
		}
		return f.Type.Normalize(id)
	case schema.ListType:
		if rt, ok := tt.Elem.(schema.RefType); ok {
			var ids []any
			for _, item := range schema.SplitList(text) {
				id, ok := resolve(rt.Path, item)
				if !ok {
					return schema.Value{}, fmt.Errorf("must name rows of %s", rt.Path)
				}
				ids = append(ids, id)
			}
			return f.Type.Normalize(ids)
		}
	}
	return f.Type.Normalize(in)
}

// contentIndex finds a keyless row by its fields. Each path's rows are indexed once, by a digest of
// their names and values, to their ids in the path's order, so a file of n rows costs n lookups rather
// than n scans of the path (A-2897). A match is what a scan would find: the first row not yet
// matched with exactly the same fields, as each match takes its row off the index.
type contentIndex map[string]map[string][]string // path, digest, ids in order

func (ix contentIndex) match(view *schema.Config, ob *schema.Object, path string, vals map[string]schema.Value) string {
	idx := ix[path]
	if idx == nil {
		idx = map[string][]string{}
		for _, r := range view.Rows(path) {
			// A field stored at its default is the same as one not stored: the export writes it, and
			// the import leaves it out of the row it builds.
			var names []string
			for _, n := range r.Names() {
				if f := ob.Field(n); f != nil && !f.KeepDefault && !f.DefaultValue().IsZero() && r.Get(n) == f.DefaultValue() {
					continue
				}
				names = append(names, n)
			}
			d := contentDigest(names, r.Get)
			idx[d] = append(idx[d], r.ID)
		}
		ix[path] = idx
	}
	names := make([]string, 0, len(vals))
	for n := range vals {
		names = append(names, n)
	}
	d := contentDigest(names, func(n string) schema.Value { return vals[n] })
	ids := idx[d]
	if len(ids) == 0 {
		idx[d] = nil
		return ""
	}
	idx[d] = ids[1:]
	return ids[0]
}

// contentDigest is a row's names and values as one string: equal exactly when the fields are.
func contentDigest(names []string, get func(string) schema.Value) string {
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n)
		b.WriteByte(0)
		b.WriteString(get(n).String())
		b.WriteByte(0)
	}
	return b.String()
}

// keyAfter is a position after another, or the first one.
func keyAfter(prev string) string {
	p, err := schema.PosBetween(prev, "")
	if err != nil {
		return prev + "m"
	}
	return p
}

// keyAmong is a position after prev and ahead of hi, the first published row of the path, so a row an
// operator places stays ahead of the published rows (A-2934). hi is "" when there are none.
func keyAmong(prev, hi string) string {
	p, err := schema.PosBetween(prev, hi)
	if err != nil {
		return keyAfter(prev)
	}
	return p
}

// publishedFloor is the earliest position of a published row of the path that is after one, or "".
func (e *Engine) publishedFloor(path, after string) string {
	floor := ""
	for _, r := range e.managedSnapshot() {
		if r.Published && r.Path == path && r.Pos > after && (floor == "" || r.Pos < floor) {
			floor = r.Pos
		}
	}
	return floor
}

// textPaths are the paths the lines of a text import name.
func textPaths(rows []textRow) []string {
	var out []string
	for _, r := range rows {
		out = append(out, r.path)
	}
	return out
}
