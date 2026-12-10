package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"flintwall.org/flintwall/internal/schema"
)

type printOpts struct {
	detail, verbose, terse, status, json, countOnly, noPage, running, kernel bool
	where                                                                    Expr
	whereText                                                                string
	proplist                                                                 []string
	sort                                                                     string
	interval                                                                 time.Duration
}

var printWords = map[string]bool{"detail": true, "verbose": true, "terse": true, "status": true, "stats": true, "json": true,
	"count-only": true, "without-paging": true, "running": true, "kernel": true}

func (c *CLI) parsePrint(o *Object, args []string) (printOpts, error) {
	var p printOpts
	p.json = c.o.JSON
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "detail":
			p.detail = true
		case a == "verbose":
			p.verbose, p.detail = true, true
		case a == "terse":
			p.terse = true
		case a == "status" || a == "stats":
			p.status = true
		case a == "json":
			p.json = true
		case a == "count-only":
			p.countOnly = true
		case a == "without-paging":
			p.noPage = true
		case a == "running":
			p.running = true
		case a == "kernel":
			if !o.KernelView {
				return p, usageErr("%s", schema.NoKernelView(o.Path))
			}
			p.kernel = true
		case strings.HasPrefix(a, "proplist="):
			for _, name := range strings.Split(strings.TrimPrefix(a, "proplist="), ",") {
				if o.Field(name) == nil && !hasStatus(o, name) && name != "id" {
					n, err := c.checkField(o, name)
					if err != nil {
						return p, err
					}
					name = n
				}
				p.proplist = append(p.proplist, name)
			}
		case strings.HasPrefix(a, "sort="):
			p.sort = strings.TrimPrefix(a, "sort=")
		case strings.HasPrefix(a, "interval="):
			d, err := schema.ParseDuration(strings.TrimPrefix(a, "interval="))
			if err != nil || d <= 0 {
				return p, usageErr("interval= must be a duration such as 2s")
			}
			p.interval = d
		case a == "where":
			j := i + 1
			for j < len(args) && !printWords[args[j]] && !strings.HasPrefix(args[j], "proplist=") &&
				!strings.HasPrefix(args[j], "sort=") && !strings.HasPrefix(args[j], "interval=") {
				j++
			}
			e, err := ParseWhere(args[i+1 : j])
			if err != nil {
				return p, usageErr("%v", err)
			}
			p.where = e
			p.whereText = strings.Join(args[i+1:j], " ")
			i = j - 1
		default:
			msg := fmt.Sprintf("print doesn't take %q", a)
			if near := nearest(a, []string{"detail", "verbose", "terse", "status", "json", "count-only", "without-paging", "running", "kernel", "where"}); near != "" {
				msg += ": did you mean " + near + "?"
			}
			return p, usageErr("%s", msg)
		}
	}
	// A singleton with nothing to set and only status, as /system/resource, has nothing to print but its status: a
	// plain print printed an empty row. A view's rows are its own, and stay as they are.
	if o.Kind == "singleton" && !o.View && len(o.Fields) == 0 && len(o.Status) > 0 && !p.kernel {
		p.status = true
	}
	return p, nil
}

func hasStatus(o *Object, name string) bool {
	for _, s := range o.Status {
		if s.Name == name {
			return true
		}
	}
	return false
}

func (c *CLI) print(o *Object, args []string) error {
	p, err := c.parsePrint(o, args)
	if err != nil {
		return err
	}
	for {
		if err := c.printOnce(o, p); err != nil {
			return err
		}
		if p.interval == 0 {
			return nil
		}
		if c.o.Term == nil {
			time.Sleep(p.interval)
			continue
		}
		if c.o.Term.WaitInterrupt(p.interval) {
			return nil
		}
		fmt.Fprint(c.raw, "\x1b[H\x1b[2J")
	}
}

func (c *CLI) printOnce(o *Object, p printOpts) error {
	if p.kernel {
		return c.printKernel(o, p)
	}
	if p.json && p.where == nil && !p.status {
		target := RestPath(o.Path)
		r, err := c.c.GetPages(target, !p.running)
		if err != nil {
			return err
		}
		if err := fromResponse(r); err != nil {
			return err
		}
		c.out.Write(r.Body)
		return nil
	}
	rows, err := c.rowsWhere(o, p.running, p.where)
	if err != nil {
		return err
	}
	// Against running, with a candidate open: what's added, changed and gone.
	if c.c.Candidate != "" && !p.running && !o.View {
		run, err := c.rowsOf(o, true)
		if err == nil {
			byID := map[string]effRow{}
			for _, r := range run {
				byID[r.ID] = r
			}
			seen := map[string]bool{}
			for i := range rows {
				seen[rows[i].ID] = true
				old, ok := byID[rows[i].ID]
				switch {
				case !ok:
					rows[i].Mark = "+"
				case !sameRow(old, rows[i]):
					rows[i].Mark = "~"
				}
			}
			for _, r := range run {
				if !seen[r.ID] {
					r.Mark = "-"
					rows = append(rows, r)
				}
			}
		}
	}
	var statusGap error
	if p.status || needsStatus(o, p.where) || hasStatus(o, "check-state") {
		statusGap = c.fillStatus(o, rows)
		if statusGap != nil && needsStatus(o, p.where) {
			return statusGap // a where on a missing status would read every row as having no value
		}
	}
	if p.where != nil {
		var keep []effRow
		for _, r := range rows {
			ok, err := p.where.Eval(whereRow(o, r))
			if err != nil {
				return usageErr("%v", err)
			}
			if ok {
				keep = append(keep, r)
			}
		}
		rows = keep
		if len(rows) == 0 && !p.countOnly {
			nm := &noMatchError{path: o.Path, cond: p.whereText}
			c.prints[o.Path] = nil
			if c.o.Term != nil {
				fmt.Fprintf(c.out, "notice: %v\n", nm)
				return nil
			}
			return &exitError{code: ExitError, msg: nm.Error()}
		}
	}
	if p.sort != "" {
		if err := sortRows(o, rows, p.sort); err != nil {
			return err
		}
	}
	ids := make([]string, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	c.prints[o.Path] = ids
	if p.countOnly {
		fmt.Fprintln(c.out, len(rows))
		return nil
	}
	if p.json {
		data, _ := json.MarshalIndent(rows, "", "  ")
		c.out.Write(append(data, '\n'))
		return nil
	}
	var text string
	switch {
	case p.detail:
		text = c.renderDetail(o, rows, p)
	case p.terse:
		text = c.renderTerse(o, rows, p)
	default:
		text = c.renderTable(o, rows, p)
	}
	if err := c.page(text, p.noPage); err != nil {
		return err
	}
	if statusGap != nil {
		fmt.Fprintf(c.errw, "notice: %v\n", statusGap)
	}
	return nil
}

// kernelObject is the object read as the kernel's table: a view whose columns are the settings and status names
// that the kernel's rows carry, in the object's own order, those with a value in some row (N3).
func kernelObject(o *Object, rows []effRow) *Object {
	k := *o
	k.View, k.Fields, k.Status = true, nil, nil
	seen := map[string]bool{}
	has := func(name string, t TypeMeta) bool {
		for _, r := range rows {
			if valueText(t, r.Flat[name]) != "" {
				return true
			}
		}
		return false
	}
	for _, f := range o.Fields {
		if !seen[f.Name] && has(f.Name, f.Type) {
			seen[f.Name] = true
			k.Status = append(k.Status, StatusField{Name: f.Name, Type: f.Type, Help: f.Help})
		}
	}
	for _, s := range o.Status {
		if !seen[s.Name] && has(s.Name, s.Type) {
			seen[s.Name] = true
			k.Status = append(k.Status, s)
		}
	}
	return &k
}

// printKernel is print for the kernel's table of an object that has stored rows too (print kernel): every row the
// kernel has, whoever made it, flagged D for one that is not a static row's and M for one that is managed, with the
// origin in its column. Its numbers name nothing a command can use, so a later number is refused as before (N3).
func (c *CLI) printKernel(o *Object, p printOpts) error {
	if p.status || p.running {
		return usageErr("print kernel lists the kernel's own table: status and running don't apply to it")
	}
	target := RestPath(o.Path) + "?view=kernel"
	r, err := c.c.GetPages(target, false)
	if err != nil {
		return err
	}
	if err := fromResponse(r); err != nil {
		return err
	}
	if p.json {
		c.out.Write(r.Body)
		return nil
	}
	var doc struct {
		Rows     []map[string]any `json:"rows"`
		Withheld int              `json:"withheld"`
	}
	if err := r.JSON(&doc); err != nil {
		return err
	}
	rows := make([]effRow, len(doc.Rows))
	for i, row := range doc.Rows {
		id, _ := row["id"].(string)
		rows[i] = effRow{ID: id, Flat: row, Kernel: true}
	}
	ko := kernelObject(o, rows)
	if len(p.proplist) > 0 {
		for _, n := range p.proplist {
			if !hasStatus(ko, n) {
				return usageErr("proplist=%s: the kernel's rows have no such column", n)
			}
		}
	}
	if p.where != nil {
		var keep []effRow
		for _, row := range rows {
			ok, err := p.where.Eval(whereRow(ko, row))
			if err != nil {
				return usageErr("%v", err)
			}
			if ok {
				keep = append(keep, row)
			}
		}
		rows = keep
		if len(rows) == 0 && !p.countOnly {
			c.prints[o.Path] = nil
			return &exitError{code: ExitError, msg: (&noMatchError{path: o.Path, cond: p.whereText}).Error()}
		}
	}
	if p.sort != "" {
		if err := sortRows(ko, rows, p.sort); err != nil {
			return err
		}
	}
	c.prints[o.Path] = nil
	if p.countOnly {
		fmt.Fprintln(c.out, len(rows))
		return nil
	}
	var text string
	switch {
	case p.detail:
		text = c.renderDetail(ko, rows, p)
	case p.terse:
		text = c.renderTerse(ko, rows, p)
	default:
		text = c.renderTable(ko, rows, p)
	}
	return c.page(text, p.noPage)
}

func sameRow(a, b effRow) bool {
	if len(a.Fields) != len(b.Fields) || a.Pos != b.Pos {
		return false
	}
	for k, v := range a.Fields {
		w, ok := b.Fields[k]
		if !ok {
			return false
		}
		x, _ := json.Marshal(v.Value)
		y, _ := json.Marshal(w.Value)
		if string(x) != string(y) {
			return false
		}
	}
	return true
}

// flags is the leading column (05-cli): X disabled, M managed, D dynamic, H held by an
// overlay such as a trigger, C a route's check passing, F its check failing, and +, ~ or - for the candidate's changes.
func flags(o *Object, r effRow) string {
	if r.Kernel {
		// The kernel's own table: D for what is not a static row's, M for what the platform manages (N3).
		var k strings.Builder
		if d, _ := r.Flat["dynamic"].(bool); d {
			k.WriteString("D")
		}
		// M too for what a runtime owner published, such as a lease's address, which plain print flags M (A-5404).
		owner, _ := r.Flat["owner"].(string)
		if org, _ := r.Flat["origin"].(string); org == "managed" || strings.HasPrefix(owner, "/") || strings.HasPrefix(owner, "addon:") {
			k.WriteString("M")
		}
		k.WriteString(checkFlag(r.Flat))
		return k.String()
	}
	var b strings.Builder
	if r.Mark != "" {
		b.WriteString(r.Mark)
	}
	if ef, ok := r.Fields["disabled"]; ok {
		if v, _ := ef.Value.(bool); v {
			b.WriteString("X")
		}
		if strings.HasPrefix(ef.Provenance, "managed:") && r.Owner == "" {
			b.WriteString("H")
		}
	}
	managed, dynamic := r.Owner != "", false
	for _, ef := range r.Fields {
		if strings.HasPrefix(ef.Provenance, "managed:") {
			managed = true
		}
		if strings.HasPrefix(ef.Provenance, "dynamic:") {
			dynamic = true
		}
	}
	if dynamic {
		b.WriteString("D")
	}
	if managed {
		b.WriteString("M")
	}
	if st, ok := r.Status["state"].(string); ok && st == "waiting" {
		b.WriteString("W")
	}
	b.WriteString(checkFlag(r.Status))
	return b.String()
}

// checkFlag is a route's check as a flag: C while its controlling check is up, F while it is down and holds the
// route out. A route with no check, or a check that has not answered yet, shows neither, so a mark is never a guess.
// It needs the row's status (print status, or the kernel's table, which carries it) (A-5441).
func checkFlag(st map[string]any) string {
	switch s, _ := st["check-state"].(string); s {
	case "up":
		return "C"
	case "down":
		return "F"
	}
	return ""
}

type column struct {
	name    string
	field   *Field
	status  *StatusField
	address bool
}

func (c *CLI) columns(o *Object, rows []effRow, p printOpts) []column {
	var cols []column
	add := func(name string) {
		// A name that is both a setting and a status is one column: the setting's, which the status repeats (N9).
		for _, have := range cols {
			if have.name == name {
				return
			}
		}
		if f := o.Field(name); f != nil {
			cols = append(cols, column{name: name, field: f, address: isAddressType(f.Type)})
			return
		}
		for i := range o.Status {
			if o.Status[i].Name == name {
				cols = append(cols, column{name: name, status: &o.Status[i], address: isAddressType(o.Status[i].Type)})
			}
		}
	}
	if len(p.proplist) > 0 {
		for _, n := range p.proplist {
			add(n)
		}
		return cols
	}
	if o.View {
		for _, s := range o.Status {
			add(s.Name)
		}
		return cols
	}
	if o.Key != "" {
		add(o.Key)
	}
	for _, f := range o.Fields {
		if f.Name == o.Key || f.Name == "disabled" || f.Name == "comment" {
			continue
		}
		for _, r := range rows {
			if r.set(f.Name) {
				add(f.Name)
				break
			}
		}
	}
	if p.status {
		for _, s := range o.Status {
			for _, r := range rows {
				if v := r.Status[s.Name]; v != nil && valueText(s.Type, v) != "" {
					add(s.Name)
					break
				}
			}
		}
	}
	return cols
}

func (c *CLI) cell(r effRow, col column) string {
	if col.field != nil {
		return r.text(col.field)
	}
	if r.Flat != nil {
		return cellText(col.status.Type, r.Flat[col.name])
	}
	return cellText(col.status.Type, r.Status[col.name])
}

// renderTable fits the terminal. Addresses are never cut, so the part of an address that
// differs is always shown. A table too wide drops its last columns, then falls back to terse.
func (c *CLI) renderTable(o *Object, rows []effRow, p printOpts) string {
	cols := c.columns(o, rows, p)
	if len(rows) > 0 && rows[0].Kernel && len(p.proplist) == 0 {
		cols = kernelColumnOrder(o, cols)
	}
	width := c.width()
	cells := make([][]string, len(rows))
	for i, r := range rows {
		for _, col := range cols {
			cells[i] = append(cells[i], c.cell(r, col))
		}
	}
	widths := make([]int, len(cols))
	for j, col := range cols {
		widths[j] = len(col.name)
		for i := range rows {
			widths[j] = max(widths[j], utf8.RuneCountInString(cells[i][j]))
		}
		if !col.address && width > 0 && widths[j] > 40 {
			widths[j] = 40
		}
	}
	lead := len(strconv.Itoa(max(len(rows)-1, 0))) + 1 + 4
	total := func(n int) int {
		t := lead
		for j := 0; j < n; j++ {
			t += widths[j] + 2
		}
		return t
	}
	n := len(cols)
	for width > 0 && n > 1 && total(n) > width {
		n--
	}
	if width > 0 && n >= 1 && total(n) > width && !p.terse {
		return c.renderTerse(o, rows, p)
	}
	var b strings.Builder
	numW := len(strconv.Itoa(max(len(rows)-1, 0)))
	fmt.Fprintf(&b, "%*s %-4s", numW, "#", "")
	for j := 0; j < n; j++ {
		fmt.Fprintf(&b, "%-*s  ", widths[j], strings.ToUpper(cols[j].name))
	}
	b.WriteString("\n")
	for i, r := range rows {
		if cm := r.text(&Field{Name: "comment"}); cm != "" && o.Field("comment") != nil {
			fmt.Fprintf(&b, "%*s %-4s;;; %s\n", numW, "", "", cm)
		}
		fmt.Fprintf(&b, "%*d %-4s", numW, i, flags(o, r))
		for j := 0; j < n; j++ {
			v := cells[i][j]
			if utf8.RuneCountInString(v) > widths[j] {
				v = string([]rune(v)[:widths[j]-1]) + "…"
			}
			fmt.Fprintf(&b, "%-*s  ", widths[j], v)
		}
		b.WriteString("\n")
	}
	if n < len(cols) {
		var hidden []string
		for _, col := range cols[n:] {
			hidden = append(hidden, col.name)
		}
		note := fmt.Sprintf("(not shown for width: %s; print detail or proplist= shows them)", strings.Join(hidden, ", "))
		b.WriteString(wrapWords(note, width) + "\n")
	}
	return trimRight(b.String())
}

// kernelColumnOrder puts the kernel table's columns in the order a narrow terminal should lose them, the last
// first: what tells the rows apart (the key, or a route's destination where the object has no key), then where
// a row goes and the rest of what tells two rows for one destination apart (gateway, interface, table, metric),
// then what kind of row it is (type, origin), then the rest as the object lists them, then the ones another
// column or the leading flags already say (dynamic is the D flag) or that only describe a row's state. A-5430:
// a route table at 80 columns kept origin and table and lost the destination, so four default routes read alike.
// kernelColumnsFirst are the columns that follow the key, in the order they're kept.
var kernelColumnsFirst = []string{"dst-address", "immediate-gw", "immediate-interface", "table", "metric", "type", "origin"}

func kernelColumnOrder(o *Object, cols []column) []column {
	rank := func(c column) int {
		switch c.name {
		case o.Key:
			return 0
		case "dynamic", "installed", "active", "ecmp", "hop-interfaces", "next-hops", "kernel-scope", "inactive-reason":
			return len(kernelColumnsFirst) + 2
		}
		if i := slices.Index(kernelColumnsFirst, c.name); i >= 0 {
			return i + 1
		}
		return len(kernelColumnsFirst) + 1
	}
	out := append([]column(nil), cols...)
	sort.SliceStable(out, func(i, j int) bool { return rank(out[i]) < rank(out[j]) })
	return out
}

// wrapWords breaks text at spaces so no line is longer than width (no limit when width is 0).
func wrapWords(text string, width int) string {
	if width <= 0 {
		return text
	}
	var lines []string
	cur := ""
	for _, w := range strings.Fields(text) {
		if cur != "" && utf8.RuneCountInString(cur)+1+utf8.RuneCountInString(w) > width {
			lines = append(lines, cur)
			cur = w
			continue
		}
		if cur != "" {
			cur += " "
		}
		cur += w
	}
	return strings.Join(append(lines, cur), "\n")
}

func trimRight(s string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " ")
	}
	return strings.Join(lines, "\n")
}

// renderTerse is one row per line, field=value, nothing wrapped, for grep.
func (c *CLI) renderTerse(o *Object, rows []effRow, p printOpts) string {
	var b strings.Builder
	for i, r := range rows {
		fmt.Fprintf(&b, "%d %s", i, flags(o, r))
		for _, w := range c.rowWords(o, r, p) {
			b.WriteString(" " + w)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// rowWords are a row's field=value words: set fields, or with verbose defaults too.
func (c *CLI) rowWords(o *Object, r effRow, p printOpts) []string {
	return c.rowWordsIn(o, r, p, false)
}

// stateTones are the colours of a state's tones: ok green, info cyan, warning yellow, error red,
// off and unknown grey.
var stateTones = map[string]string{"ok": "32", "info": "36", "warning": "33", "error": "31", "off": "90", "unknown": "90"}

// tonedWord is a status word, with a state's value coloured in its tone when paint is set. Only a
// state has a tone, and only print detail on a terminal paints: a table, a pipe and the terse form
// carry no escape sequences (A-3730).
func tonedWord(s StatusField, v any, text string, paint bool) string {
	w := s.Name + "=" + schema.QuoteWord(text, false)
	if !paint || s.Type.Kind != "state" {
		return w
	}
	str, _ := v.(string)
	for _, st := range s.Type.States {
		if st.Value == str {
			if code, ok := stateTones[st.Tone]; ok {
				return s.Name + "=\x1b[" + code + "m" + schema.QuoteWord(text, false) + "\x1b[0m"
			}
		}
	}
	return w
}

// rowWordsIn is rowWords with the states coloured when paint is set.
func (c *CLI) rowWordsIn(o *Object, r effRow, p printOpts, paint bool) []string {
	var out []string
	if r.Flat != nil {
		for _, s := range o.Status {
			if v := r.Flat[s.Name]; v != nil {
				out = append(out, tonedWord(s, v, valueText(s.Type, v), paint))
			}
		}
		return out
	}
	for i := range o.Fields {
		f := &o.Fields[i]
		ef, ok := r.Fields[f.Name]
		if !ok || (ef.Provenance == "default" && !p.verbose) {
			continue
		}
		w := f.Name + "=" + schema.QuoteWord(r.text(f), false)
		switch {
		case ef.Provenance == "default":
			w += " (default)"
		case strings.HasPrefix(ef.Provenance, "managed:"):
			w += " [managed: " + strings.TrimPrefix(ef.Provenance, "managed:") + "]"
		case strings.HasPrefix(ef.Provenance, "dynamic:"):
			w += " [dynamic: " + strings.TrimPrefix(ef.Provenance, "dynamic:") + "]"
		}
		out = append(out, w)
	}
	if p.status && r.Status != nil {
		for _, s := range o.Status {
			if v := r.Status[s.Name]; v != nil && valueText(s.Type, v) != "" {
				out = append(out, "status:"+tonedWord(s, v, valueText(s.Type, v), paint))
			}
		}
	}
	return out
}

// renderDetail is one block per row, wrapped at the terminal's width.
func (c *CLI) renderDetail(o *Object, rows []effRow, p printOpts) string {
	width := c.width()
	if width <= 0 {
		width = 100
	}
	var b strings.Builder
	numW := len(strconv.Itoa(max(len(rows)-1, 0)))
	indent := strings.Repeat(" ", numW+5)
	paint := c.o.Term != nil && c.colorOn()
	for i, r := range rows {
		line := fmt.Sprintf("%*d %-4s", numW, i, flags(o, r))
		used := len(line)
		for _, w := range c.rowWordsIn(o, r, p, paint) {
			if used+1+visibleLen(w) > width && used > len(indent) {
				b.WriteString(line + "\n")
				line, used = indent, len(indent)
			}
			line += w + " "
			used += visibleLen(w) + 1
		}
		b.WriteString(strings.TrimRight(line, " ") + "\n")
		if i < len(rows)-1 {
			b.WriteString("\n")
		}
	}
	return b.String()
}

func (c *CLI) width() int {
	if c.o.Term == nil {
		return 0
	}
	w, _ := c.o.Term.Size()
	return w
}

// page shows long output a screen at a time, interactively. Never on a non-terminal.
func (c *CLI) page(text string, noPage bool) error {
	if c.o.Term == nil || noPage {
		fmt.Fprint(c.out, text)
		if text != "" && !strings.HasSuffix(text, "\n") {
			fmt.Fprintln(c.out)
		}
		return nil
	}
	return c.o.Term.Page(text)
}

// export writes the commands that recreate a subtree, or with json the canonical form.
func (c *CLI) export(path string, args []string) error {
	q := url.Values{"format": {"cli"}}
	if path != "/" && path != "" {
		q.Set("path", path)
	}
	// A passphrase seals the secrets into the JSON form (A-5733). Given on the line it is kept out of history;
	// passphrase= with no value, or the word alone, asks for it with no echo, twice, or reads the next line of
	// stdin with no terminal. It is sent in a POST body, never a URL.
	passphrase, sealed := "", false
	for _, a := range args {
		if name, val, _ := strings.Cut(a, "="); name == "passphrase" {
			passphrase, sealed = val, true
			continue
		}
		switch a {
		case "verbose":
			q.Set("verbose", "yes")
		case "terse", "compact":
		case "json":
			q.Set("format", "json")
			q.Del("path")
		case "show-secrets":
			// Interactively it asks first (A-141). Over SSH with a command, or through the API, it
			// doesn't, so it can be scripted and encrypted outside the box.
			if c.o.Term != nil {
				ans, err := c.o.Term.ReadLine("write the secrets in the clear? [y/N] ", Handlers{})
				if err != nil {
					return err
				}
				if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(ans.Text)), "y") {
					c.say("not done")
					return nil
				}
			}
			q.Set("show-secrets", "yes")
		case "candidate":
			cand, err := c.c.EnsureCandidate()
			if err != nil {
				return err
			}
			q.Set("candidate", cand)
		default:
			// A menu to export, as /firewall export would (A-5520).
			if strings.HasPrefix(a, "/") {
				p := strings.TrimSuffix(a, "/")
				if p != "" && c.s.Find(p) == nil {
					return usageErr("export: no menu %s", a)
				}
				q.Del("path")
				if p != "" && q.Get("format") != "json" {
					q.Set("path", p)
				}
				continue
			}
			return usageErr("export takes %s or a menu path such as /firewall, not %q", keywordNames("export"), a)
		}
	}
	var r Response
	var err error
	if sealed {
		if q.Get("format") != "json" || q.Get("show-secrets") != "" || q.Get("candidate") != "" || q.Get("verbose") != "" {
			return usageErr("passphrase= goes with json alone: /export json passphrase= seals the whole running configuration's secrets")
		}
		if passphrase == "" {
			if passphrase, err = c.askSecret("passphrase", true); err != nil {
				return err
			}
		}
		r, err = c.c.Do(http.MethodPost, "/rest/export", map[string]any{"format": "json", "passphrase": passphrase}, false)
	} else {
		r, err = c.c.Do(http.MethodGet, "/rest/export?"+q.Encode(), nil, false)
	}
	if err != nil {
		return err
	}
	if err := fromResponse(r); err != nil {
		return err
	}
	c.out.Write(r.Body)
	return nil
}
