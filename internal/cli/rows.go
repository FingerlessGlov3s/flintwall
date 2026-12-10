package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// effRow is a row from ?view=effective: each field's value and where it came from.
type effRow struct {
	ID     string              `json:"id"`
	Pos    string              `json:"pos"`
	Owner  string              `json:"owner"`
	Fields map[string]effField `json:"fields"`
	// Status is filled in when asked for.
	Status map[string]any `json:"-"`
	// Mark is +, ~ or - against running, with a candidate open.
	Mark string `json:"-"`
	// Flat is a view's row, which has no fields of its own.
	Flat map[string]any `json:"-"`
	// Kernel marks a row of the kernel's table (print kernel).
	Kernel bool `json:"-"`
}

type effField struct {
	Value      any    `json:"value"`
	Provenance string `json:"provenance"`
	Shown      string `json:"shown"`
}

// text is a field's value as typed, a reference by its target's name.
func (r effRow) text(f *Field) string { return r.textOf(f, true) }

// textOf is text, with a masked setting's value when mask is false: what get asks for by name.
func (r effRow) textOf(f *Field, mask bool) string {
	if r.Flat != nil {
		return valueText(TypeMeta{}, r.Flat[f.Name])
	}
	ef, ok := r.Fields[f.Name]
	if !ok {
		return ""
	}
	if f.Secret {
		return valueText(f.Type, ef.Value)
	}
	if f.Masked && mask {
		// Said as set, so a pasted listing carries no account id (N10).
		if v := valueText(f.Type, ef.Value); v != "" {
			return maskedWord
		}
		return ""
	}
	if ef.Shown != "" {
		return ef.Shown
	}
	return valueText(f.Type, ef.Value)
}

// maskedWord is what a masked setting shows in place of its value.
const maskedWord = "(set)"

func (r effRow) set(name string) bool {
	ef, ok := r.Fields[name]
	return ok && ef.Provenance != "default"
}

// rowsOf reads an object's rows: the candidate's view if one is open, or running.
func (c *CLI) rowsOf(o *Object, running bool) ([]effRow, error) {
	return c.rowsWhere(o, running, nil)
}

// rowsWhere is rowsOf, giving a view the terms of where it filters on itself, so a view of a big
// table answers the rows that match rather than refusing for its size (A-817). where is still
// applied to what comes back.
func (c *CLI) rowsWhere(o *Object, running bool, where Expr) ([]effRow, error) {
	if o.View {
		var r Response
		var err error
		if n := newestOnly[o.Path]; n > 0 {
			// The log is read newest first, and a whole log is not what a print wants: the newest entries, as it
			// always showed, oldest of them first.
			target := RestPath(o.Path) + viewQuery(o.Path, where)
			sep := "?"
			if strings.Contains(target, "?") {
				sep = "&"
			}
			r, err = c.c.Get(target+sep+"limit="+strconv.Itoa(n), false)
			if err == nil && r.OK() {
				r.Body = reverseRows(r.Body)
			}
		} else {
			r, err = c.c.GetPages(RestPath(o.Path)+viewQuery(o.Path, where), false)
		}
		if err != nil {
			return nil, err
		}
		if !r.OK() {
			return nil, fromResponse(r)
		}
		var doc struct {
			Rows     []map[string]any `json:"rows"`
			Withheld int              `json:"withheld"`
		}
		if err := r.JSON(&doc); err != nil {
			return nil, err
		}
		if doc.Withheld > 0 {
			c.note("%d rows you may not read were left out", doc.Withheld)
		}
		out := make([]effRow, len(doc.Rows))
		for i, row := range doc.Rows {
			id, _ := row["id"].(string)
			if id == "" {
				id, _ = row["name"].(string)
			}
			out[i] = effRow{ID: id, Flat: row}
		}
		return out, nil
	}
	r, err := c.c.Get(RestPath(o.Path)+"?view=effective", !running)
	if err != nil {
		return nil, err
	}
	if !r.OK() {
		return nil, fromResponse(r)
	}
	if o.Singleton() {
		var row effRow
		if err := r.JSON(&row); err != nil {
			return nil, err
		}
		return []effRow{row}, nil
	}
	var doc struct {
		Rows []effRow `json:"rows"`
	}
	if err := r.JSON(&doc); err != nil {
		return nil, err
	}
	return doc.Rows, nil
}

// newestOnly are the views a print reads one page of, the newest rows, and no further: the log.
var newestOnly = map[string]int{"/log": 1000}

// reverseRows turns a page's rows end for end, for a list the core answers newest first and a print shows oldest
// first. A body that is not a page is left as it is.
func reverseRows(body []byte) []byte {
	var doc map[string]json.RawMessage
	var rows []json.RawMessage
	if json.Unmarshal(body, &doc) != nil || json.Unmarshal(doc["rows"], &rows) != nil {
		return body
	}
	slices.Reverse(rows)
	b, err := json.Marshal(rows)
	if err != nil {
		return body
	}
	doc["rows"] = b
	out, err := json.Marshal(doc)
	if err != nil {
		return body
	}
	return out
}

// fillStatus reads the live status of the rows that have one: a view's rows carry their own, and
// a row a candidate removed has none. A path of many rows is read in one request (A-2930), not
// one a row; a row only the candidate has is left with none. It says what it could not read: a
// request that failed, or rows the core answered with problems. A caller that selects
// by a status field must not go on from that, as a missing value reads as "not yes".
func (c *CLI) fillStatus(o *Object, rows []effRow) error {
	want := 0
	for i := range rows {
		if rows[i].Mark != "-" && rows[i].Flat == nil {
			want++
		}
	}
	if want == 0 {
		return nil
	}
	if o.Singleton() {
		for i := range rows {
			if rows[i].Mark != "-" && rows[i].Flat == nil {
				st, err := c.statusOfErr(o, rows[i].ID)
				if err != nil {
					return fmt.Errorf("the status of %s could not be read: %v", o.Path, err)
				}
				rows[i].Status = st
			}
		}
		return nil
	}
	byID, bad, err := c.statusRows(o)
	for i := range rows {
		if rows[i].Mark != "-" && rows[i].Flat == nil {
			rows[i].Status = byID[rows[i].ID]
		}
	}
	if err != nil {
		return fmt.Errorf("the status of %s could not be read: %v", o.Path, err)
	}
	if len(bad) > 0 {
		show := bad
		more := ""
		if len(show) > 3 {
			show, more = show[:3], fmt.Sprintf(" and %d more", len(bad)-3)
		}
		return fmt.Errorf("the status of %d row(s) of %s could not be read: %s%s", len(bad), o.Path, strings.Join(show, "; "), more)
	}
	return nil
}

// statusRows reads every running row's live status of a path in one request, by id. bad says the
// rows the core answered with problems, each as its key and the first problem's text.
func (c *CLI) statusRows(o *Object) (out map[string]map[string]any, bad []string, err error) {
	r, err := c.c.Get(RestPath(o.Path)+"?view=status", false)
	if err != nil {
		return nil, nil, err
	}
	if !r.OK() {
		return nil, nil, fromResponse(r)
	}
	var doc struct {
		Rows []struct {
			ID       string         `json:"id"`
			Status   map[string]any `json:"status"`
			Problems []struct {
				Message string `json:"message"`
			} `json:"problems"`
		} `json:"rows"`
	}
	if err := r.JSON(&doc); err != nil {
		return nil, nil, err
	}
	out = make(map[string]map[string]any, len(doc.Rows))
	for _, row := range doc.Rows {
		switch {
		case len(row.Problems) > 0:
			bad = append(bad, row.ID+": "+row.Problems[0].Message)
		case row.Status != nil:
			out[row.ID] = row.Status
		}
	}
	return out, bad, nil
}

// statusOf reads a row's live status.
func (c *CLI) statusOf(o *Object, id string) map[string]any {
	st, _ := c.statusOfErr(o, id)
	return st
}

// statusOfErr is statusOf with the reason it could not read.
func (c *CLI) statusOfErr(o *Object, id string) (map[string]any, error) {
	target := RestPath(o.Path, id, "status")
	if o.Singleton() {
		target = RestPath(o.Path, "status")
	}
	r, err := c.c.Get(target, false)
	if err != nil {
		return nil, err
	}
	if !r.OK() {
		return nil, fromResponse(r)
	}
	var st map[string]any
	if err := r.JSON(&st); err != nil {
		return nil, err
	}
	return st, nil
}

// whereRow is what a where expression sees of a row.
func whereRow(o *Object, r effRow) Row {
	row := Row{"id": {Value: r.ID}}
	if r.Flat != nil {
		for _, s := range o.Status {
			row[s.Name] = Cell{Type: s.Type, Value: r.Flat[s.Name]}
		}
		for k, v := range r.Flat {
			if _, ok := row[k]; !ok {
				row[k] = Cell{Value: v}
			}
		}
		return row
	}
	for i := range o.Fields {
		f := &o.Fields[i]
		var v any
		if ef, ok := r.Fields[f.Name]; ok {
			v = ef.Value
			if ef.Shown != "" {
				v = ef.Shown
			}
		}
		row[f.Name] = Cell{Type: f.Type, Value: v}
	}
	// A port with no name set keeps its default-name, so that is the name to match.
	if c, ok := row["name"]; ok && c.Value == nil && o.Field("default-name") != nil {
		row["name"] = Cell{Type: c.Type, Value: row["default-name"].Value}
	}
	for _, s := range o.Status {
		// A status of the same name as a config field must not blank the field's value
		// when status wasn't read: the field is what the row says.
		if o.Field(s.Name) != nil && r.Status[s.Name] == nil {
			continue
		}
		row[s.Name] = Cell{Type: s.Type, Value: r.Status[s.Name]}
	}
	return row
}

// needsStatus says an expression uses a status field, so status has to be read.
func needsStatus(o *Object, e Expr) bool {
	if e == nil {
		return false
	}
	for _, f := range e.Fields() {
		if o.Field(f) == nil {
			for _, s := range o.Status {
				if s.Name == f {
					return true
				}
			}
		}
	}
	return false
}

// whereSpan is how many words a selector's where expression takes: comparisons joined by and
// or or, with not and brackets, so set where zone=TRUST disabled=yes sets disabled.
func whereSpan(words []string) int {
	i, depth := 0, 0
	for i < len(words) {
		w := words[i]
		for strings.HasPrefix(w, "(") {
			depth++
			w = w[1:]
		}
		if w == "not" || w == "" {
			i++
			continue
		}
		if i+1 < len(words) && (words[i+1] == "in" || contains(ops, words[i+1])) {
			i += 3
			w = words[min(i-1, len(words)-1)]
		} else {
			i++
		}
		for strings.HasSuffix(w, ")") {
			depth--
			w = w[:len(w)-1]
		}
		if i < len(words) && (words[i] == "and" || words[i] == "or") {
			i++
			continue
		}
		if depth > 0 {
			continue
		}
		break
	}
	return min(i, len(words))
}

// noMatchError is a where that selected no row (A-860). A script treats it as a failure;
// the interactive prompt turns it into a notice.
type noMatchError struct{ path, cond string }

func (e *noMatchError) Error() string {
	return fmt.Sprintf("%s: no row matches where %s", e.path, e.cond)
}

// pick selects rows for a command: a number from this menu's last print, a key or id, or a
// where expression. It returns the ids and the words left over.
func (c *CLI) pick(o *Object, words []string) ([]string, []string, error) {
	return c.pickRows(o, words, false)
}

// pickRows is pick. With skipOwned, a where selector leaves out the rows another part of the box owns (a
// DHCP client's default route, say), which a person cannot change, and says how many it left out; if that is
// every row it matched, it refuses plainly. A single named row is never skipped: its own refusal stands.
func (c *CLI) pickRows(o *Object, words []string, skipOwned bool) ([]string, []string, error) {
	if o.Singleton() {
		return []string{""}, words, nil
	}
	if len(words) == 0 {
		return nil, nil, usageErr("%s: which row? A number from print, a %s, or where ...", o.Path, keyName(o))
	}
	if words[0] == "where" {
		n := whereSpan(words[1:])
		e, err := ParseWhere(words[1 : 1+n])
		if err != nil {
			return nil, nil, usageErr("%v", err)
		}
		rows, err := c.rowsOf(o, false)
		if err != nil {
			return nil, nil, err
		}
		if needsStatus(o, e) {
			// A status that could not be read has no value, and "not yes" would then pick every row.
			if err := c.fillStatus(o, rows); err != nil {
				return nil, nil, err
			}
		}
		var ids []string
		skipped := 0
		for _, r := range rows {
			ok, err := e.Eval(whereRow(o, r))
			if err != nil {
				return nil, nil, usageErr("%v", err)
			}
			if ok {
				if skipOwned && r.Owner != "" {
					skipped++
					continue
				}
				ids = append(ids, r.ID)
			}
		}
		if len(ids) == 0 && skipped > 0 {
			return nil, nil, fmt.Errorf("%s: %d matching rows are managed by the box (M in print) and cannot be changed, so nothing was staged", o.Path, skipped)
		}
		if len(ids) == 0 {
			return nil, nil, &noMatchError{path: o.Path, cond: strings.Join(words[1:1+n], " ")}
		}
		if skipped > 0 {
			c.note("%d matching rows are managed by the box (M in print) and were skipped", skipped)
		}
		return ids, words[1+n:], nil
	}
	sel := words[0]
	if n, err := strconv.Atoi(sel); err == nil && !looksLikeKey(o, sel) {
		list, ok := c.prints[o.Path]
		if !ok {
			return nil, nil, usageErr("%s: there's no print here to take %d from: print first", o.Path, n)
		}
		if n < 0 || n >= len(list) {
			return nil, nil, usageErr("%s: the last print had no row %d", o.Path, n)
		}
		// The number names what was shown, and must still be there.
		r, err := c.c.Get(RestPath(o.Path, list[n]), true)
		if err != nil {
			return nil, nil, err
		}
		if r.Status == http.StatusNotFound {
			return nil, nil, usageErr("%s: row %d of the last print has gone since", o.Path, n)
		}
		return []string{list[n]}, words[1:], nil
	}
	return []string{sel}, words[1:], nil
}

// looksLikeKey says a number is really a key, as for an object keyed by a number.
func looksLikeKey(o *Object, s string) bool {
	if o.Key == "" {
		return false
	}
	f := o.Field(o.Key)
	return f != nil && (f.Type.Kind == "int")
}

func keyName(o *Object) string {
	if o.Key == "" {
		return "row id"
	}
	return o.Key
}

// rowName is how a row is named in messages: its key, or its id.
func rowName(o *Object, r effRow) string {
	if o.Key != "" {
		if f := o.Field(o.Key); f != nil {
			if t := r.text(f); t != "" {
				return t
			}
		}
	}
	return r.ID
}

func sortRows(o *Object, rows []effRow, by string) error {
	desc := strings.HasPrefix(by, "-")
	by = strings.TrimPrefix(by, "-")
	f := o.Field(by)
	var t TypeMeta
	if f != nil {
		t = f.Type
	} else {
		found := false
		for _, s := range o.Status {
			if s.Name == by {
				t, found = s.Type, true
			}
		}
		if !found && by != "id" {
			return usageErr("sort=%s: no such field", by)
		}
	}
	get := func(r effRow) string {
		if f != nil {
			return r.text(f)
		}
		if r.Flat != nil {
			return plainText(t, r.Flat[by])
		}
		return plainText(t, r.Status[by])
	}
	sort.SliceStable(rows, func(i, j int) bool {
		n, _ := compare(t, get(rows[i]), get(rows[j]))
		if desc {
			return n > 0
		}
		return n < 0
	})
	return nil
}

func fieldNamesOf(o *Object) []string {
	out := make([]string, len(o.Fields))
	for i, f := range o.Fields {
		out[i] = f.Name
	}
	return out
}

func (c *CLI) checkField(o *Object, name string) (string, error) {
	if o.Field(name) != nil {
		return name, nil
	}
	if c.o.Term != nil {
		if m := uniquePrefix(name, fieldNamesOf(o)); m != "" {
			return m, nil
		}
	}
	msg := fmt.Sprintf("%s: no field %s", o.Path, name)
	if near := nearest(name, fieldNamesOf(o)); near != "" {
		msg += ": did you mean " + near + "?"
	}
	return "", usageErr("%s", msg)
}
