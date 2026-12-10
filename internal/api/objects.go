package api

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/paging"
	"flintwall.org/flintwall/internal/schema"
)

func (s *Server) onHistory(w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, r)
		return
	}
	badNumber := func(field string) {
		writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-TYPE", Rule: "type", Path: "/history", Field: field, Message: "must be a whole number"})
	}
	switch {
	case len(rest) == 0:
		// after is the revision the last page ended at: the commits older than it. A bad number is refused whichever
		// it is; it never reads from the start.
		before, limit, bad := listParams(r, defaultAuditLimit)
		if bad != "" {
			badNumber(bad)
			return
		}
		h, err := s.e.HistoryPageFor(a, int(before), limit+1, r.URL.Query().Get("session"))
		if err != nil {
			s.writeErr(w, err)
			return
		}
		doc := map[string]any{"more": false}
		if len(h) > limit {
			h = h[:limit]
			doc["more"], doc["next"] = true, strconv.Itoa(h[limit-1].Rev)
		}
		doc["commits"] = h
		writeJSON(w, http.StatusOK, doc)
	case len(rest) == 1 && rest[0] == "diff":
		from, err1 := strconv.Atoi(r.URL.Query().Get("from"))
		to, err2 := strconv.Atoi(r.URL.Query().Get("to"))
		if err1 != nil || err2 != nil {
			badNumber("from, to")
			return
		}
		d, err := s.e.HistoryDiffFor(a, from, to)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"from": from, "to": to, "rows": d})
	case len(rest) == 1 && rest[0] == "verify":
		res, err := s.e.VerifyIntegrity(a)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.OK(), "detail": res})
	case len(rest) == 1:
		rev, err := strconv.Atoi(rest[0])
		if err != nil {
			badNumber("rev")
			return
		}
		h, err := s.e.HistoryAtFor(a, rev)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, h)
	default:
		notFound(w, r)
	}
}

func (s *Server) onAudit(w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, r)
		return
	}
	if len(rest) == 1 && rest[0] == "verify" {
		res, err := s.e.VerifyIntegrity(a)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.Audit == nil, "break": res.Audit})
		return
	}
	if len(rest) != 0 {
		notFound(w, r)
		return
	}
	after, limit, bad := listParams(r, defaultAuditLimit)
	if bad != "" {
		badParam(w, "/audit", bad)
		return
	}
	q := r.URL.Query()
	args := map[string]any{"after": after, "limit": limit}
	for _, k := range []string{"user", "event", "path", "result", "via", "from", "to"} {
		if v := q.Get(k); v != "" {
			args[k] = v
		}
	}
	filter, err := commit.AuditFilterFromArgs(args)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	entries, err := s.e.AuditEntriesFiltered(a, filter)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// viewConfig returns what a read should see: running unless a candidate is named.
func (s *Server) viewConfig(w http.ResponseWriter, r *http.Request, a commit.Actor) (*schema.Config, bool) {
	if id := r.Header.Get(HeaderCandidate); id != "" {
		cfg, err := s.e.View(a, id)
		if err != nil {
			s.writeErr(w, err)
			return nil, false
		}
		return cfg, true
	}
	_, cfg := s.e.Running()
	return cfg, true
}

// encodeRow is a row as reads return it: its stored fields only (R-04), with each
// secret as is-set and never its value. A client can send this object straight back
// and it means no change.
func (s *Server) encodeRow(o *schema.Object, r schema.Row) map[string]any {
	out := map[string]any{"id": r.ID}
	if r.Pos != "" {
		out["pos"] = r.Pos
	}
	for _, name := range r.Names() {
		v := r.Get(name)
		if f := o.Field(name); f != nil && f.Secret() {
			out[name] = s.e.SecretInfo(f, v)
			continue
		}
		out[name] = v
	}
	return out
}

// effectiveField is one field in ?view=effective.
type effectiveField struct {
	Value      any               `json:"value"`
	Provenance schema.Provenance `json:"provenance"`
	// Shown is a reference's target, by name: references are stored by id and shown
	// by name.
	// Shown is a string for a reference and a list of them, in order, for a list of references.
	Shown any `json:"shown,omitempty"`
}

func (s *Server) encodeEffective(a commit.Actor, cfg *schema.Config, o *schema.Object, r schema.EffRow) map[string]any {
	fields := map[string]effectiveField{}
	for i := range o.Fields {
		f := &o.Fields[i]
		v, prov := r.Lookup(f.Name)
		if v.IsZero() {
			continue
		}
		ef := effectiveField{Value: v, Provenance: prov}
		if f.Secret() {
			ef.Value = s.e.SecretInfo(f, v)
		}
		// A reference is stored by id and shown by name, from the config the request reads (a candidate's when it
		// names one), and only for a target the actor may read: a name is the target's own data (A-3472).
		name := func(rt schema.RefType, id string) string {
			target := s.reg.Object(rt.Path)
			if target == nil || target.Key == "" || !a.CanRead(rt.Path) {
				return ""
			}
			if tr, ok := cfg.Row(rt.Path, id); ok {
				return tr.Get(target.Key).Str()
			}
			return ""
		}
		refType := f.Type
		if or, ok := refType.(schema.OrType); ok {
			refType = or.Elem
		}
		switch rt := refType.(type) {
		case schema.RefType:
			if n := name(rt, v.Str()); n != "" {
				ef.Shown = n
			}
		case schema.ListType:
			if lt, ok := rt.Elem.(schema.RefType); ok {
				var names []string
				have := false
				for _, it := range v.Items() {
					n := name(lt, it.Str())
					have = have || n != ""
					names = append(names, n)
				}
				if have {
					ef.Shown = names
				}
			}
		}
		fields[f.Name] = ef
	}
	out := map[string]any{"id": r.ID, "fields": fields}
	if r.Pos != "" {
		out["pos"] = r.Pos
	}
	if r.Owner != "" {
		out["owner"] = r.Owner
	}
	return out
}

func (s *Server) runningOrEffRow(path, id string) (schema.Row, bool) {
	_, cfg := s.e.Running()
	return cfg.Row(path, id)
}

func (s *Server) onObject(w http.ResponseWriter, r *http.Request, a commit.Actor, segs []string) {
	o, rest := s.reg.Match(segs)
	if o == nil {
		notFound(w, r)
		return
	}
	if r.Method == http.MethodGet && !a.CanRead(o.Path) {
		writeProblem(w, http.StatusForbidden, schema.Problem{Severity: schema.SevError, Code: "E-PERM", Rule: "permission", Path: o.Path,
			Message: "this user's group doesn't allow reading " + o.Path})
		return
	}
	if r.Method == http.MethodGet {
		if p := viewProblem(o, rest, r.URL.Query().Get("view")); p != nil {
			writeProblem(w, http.StatusBadRequest, *p)
			return
		}
	}
	switch {
	case o.View && len(rest) == 1:
		s.onViewRow(w, r, a, o, rest[0])
	case o.View && len(rest) == 2 && rest[1] == "status":
		s.onViewRow(w, r, a, o, rest[0])
	case o.Personal && len(rest) == 0:
		s.onPersonal(w, r, a, o)
	case len(rest) == 0 && o.Kind == schema.Singleton:
		s.onRow(w, r, a, o, "")
	case len(rest) == 0:
		s.onCollection(w, r, a, o)
	case len(rest) == 2 && rest[0] == "action":
		s.onAction(w, r, a, o, "", rest[1])
	case len(rest) == 3 && rest[1] == "action":
		s.onAction(w, r, a, o, rest[0], rest[2])
	case len(rest) == 1 && rest[0] == "status" && o.Kind == schema.Singleton:
		s.onRowStatus(w, r, a, o, "")
	case len(rest) == 1 && o.Kind != schema.Singleton:
		s.onRow(w, r, a, o, rest[0])
	case len(rest) == 2 && rest[1] == "status" && o.Kind != schema.Singleton:
		s.onRowStatus(w, r, a, o, rest[0])
	case len(rest) == 2 && rest[1] == "move" && o.Kind == schema.Ordered:
		s.onMove(w, r, a, o, rest[0])
	default:
		notFound(w, r)
	}
}

// viewProblem refuses a ?view= the target doesn't have, rather than answering as if none were asked (A-5432, lab 9
// finding 6): an unknown word is E-VIEW-UNKNOWN, and the kernel's table asked of a singleton or a menu without one
// E-VIEW-KERNEL, as on a list. A list has status, effective and, where the kernel keeps the table, kernel; a listed
// view takes the same words, all of them its own rows; a singleton and one row have effective. Other targets (an
// action, a row's status, a personal menu) read no view and are left as they are.
func viewProblem(o *schema.Object, rest []string, view string) *schema.Problem {
	if view == "" {
		return nil
	}
	var known []string
	switch {
	case o.Personal && len(rest) == 0:
		return nil
	case len(rest) == 0 && o.Kind != schema.Singleton:
		known = []string{"status", "effective"}
		if o.View || o.KernelView {
			known = append(known, "kernel")
		}
	case len(rest) == 0 || len(rest) == 1 && !o.View && rest[0] != "status":
		known = []string{"effective"}
	default:
		return nil
	}
	if slices.Contains(known, view) {
		return nil
	}
	if view == "kernel" {
		msg := schema.NoKernelView(o.Path)
		if len(rest) == 1 {
			msg = "one row has no kernel view; the kernel's table is read from the list, " + o.Path + "?view=kernel"
		}
		return &schema.Problem{Severity: schema.SevError, Code: "E-VIEW-KERNEL", Rule: "view", Path: o.Path, Field: "view", Message: msg}
	}
	return &schema.Problem{Severity: schema.SevError, Code: "E-VIEW-UNKNOWN", Rule: "view", Path: o.Path, Field: "view",
		Message: fmt.Sprintf("no view %q here; this answers %s", view, strings.Join(known, ", "))}
}

func (s *Server) onCollection(w http.ResponseWriter, r *http.Request, a commit.Actor, o *schema.Object) {
	switch r.Method {
	case http.MethodGet:
		if r.URL.Query().Get("view") == "kernel" && !o.View && !o.KernelView {
			// As the CLI's print kernel refuses there: an empty table would read as a kernel with nothing in it (A-5403).
			writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-VIEW-KERNEL", Rule: "view", Path: o.Path, Field: "view", Message: schema.NoKernelView(o.Path)})
			return
		}
		if o.View || r.URL.Query().Get("view") == "kernel" {
			query := map[string]string{}
			for k, v := range r.URL.Query() {
				if k != "view" && !pagingParam[k] && len(v) > 0 {
					query[k] = v[0]
				}
			}
			pq, ok := pageQuery(w, r, o)
			if !ok {
				return
			}
			if pq.Paged() && viewKey(o) == "" {
				// A view with no field that names one of its rows has no order that holds from one page to the
				// next, so it is refused, not paged by a made identity (A-3976).
				writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-PAGE-1", Rule: "paging", Path: o.Path, Field: "limit", Message: "this list has no field that names one of its rows, so it can't be paged"})
				return
			}
			if selfPaged[o.Path] {
				// These views keep only a page while they read, and read the page request, not the words in their
				// query: with none asked, a first page of the default size, in the order a first look wants (A-4020).
				if pq.Limit == 0 {
					pq.Limit = defaultViewRows
				}
				if pq.Sort == "" && newestFirst[o.Path] != "" {
					pq.Sort, pq.Desc = newestFirst[o.Path], true
				}
			}
			if pq.Limit > 0 {
				res, err := s.e.ViewPage(r.Context(), a, o.Path, query, pq, viewKey(o))
				var pe *paging.Error
				switch {
				case errors.As(err, &pe):
					writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-PAGE-1", Rule: "paging", Path: o.Path, Field: pe.Param, Message: pe.Msg})
				case err != nil:
					s.writeErr(w, err)
				default:
					writeJSON(w, http.StatusOK, res.Doc())
				}
				return
			}
			ctx, withheld := commit.CountWithheld(r.Context())
			rows, err := s.e.ViewRows(ctx, a, o.Path, query)
			if err != nil {
				s.writeErr(w, err)
				return
			}
			pq = capViewRows(o.Path, len(rows), pq, viewKey(o))
			writePageWithheld(w, rows, pq, viewKey(o), *withheld)
			return
		}
		if r.URL.Query().Get("view") == "status" {
			s.onStatusRows(w, r, a, o)
			return
		}
		cfg, ok := s.viewConfig(w, r, a)
		if !ok {
			return
		}
		if r.URL.Query().Get("view") == "effective" {
			eff := s.e.EffectiveView(cfg)
			rows := []map[string]any{}
			for _, row := range eff.Rows(o.Path) {
				rows = append(rows, s.encodeEffective(a, cfg, o, row))
			}
			if pq, ok := pageQuery(w, r, o); ok {
				writePage(w, rows, pq, "id")
			}
			return
		}
		rows := []map[string]any{}
		for _, row := range cfg.Rows(o.Path) {
			rows = append(rows, s.encodeRow(o, row))
		}
		if pq, ok := pageQuery(w, r, o); ok {
			writePage(w, rows, pq, "id")
		}
	case http.MethodPost:
		id, ok := candidateOf(w, r)
		if !ok {
			return
		}
		body, p := readObject(r)
		if p != nil {
			writeProblem(w, bodyStatus(p), *p)
			return
		}
		at := commit.Placement{Before: r.URL.Query().Get("before"), After: r.URL.Query().Get("after")}
		rowID, info, err := s.e.Add(a, id, o.Path, body, at)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, withRevealed(map[string]any{"id": rowID, "pending": info.Pending}, info))
	default:
		methodNotAllowed(w, r)
	}
}

// stripIdentity removes id and pos from a row a client read and sent back. They're
// not fields. Sending a different id or position is an error, because that's not what
// PATCH or PUT mean, and quietly ignoring them would be R-06.
func stripIdentity(body map[string]any, row schema.Row) *schema.Problem {
	if v, ok := body["id"]; ok {
		if s, _ := v.(string); s != row.ID {
			return &schema.Problem{Severity: schema.SevError, Code: "E-TYPE", Rule: "immutable", Field: "id", Message: "a row's id can't be changed"}
		}
		delete(body, "id")
	}
	if v, ok := body["pos"]; ok {
		if s, _ := v.(string); s != row.Pos {
			return &schema.Problem{Severity: schema.SevError, Code: "E-TYPE", Rule: "immutable", Field: "pos", Message: "use move to change a row's position"}
		}
		delete(body, "pos")
	}
	return nil
}

func (s *Server) onRow(w http.ResponseWriter, r *http.Request, a commit.Actor, o *schema.Object, selector string) {
	switch r.Method {
	case http.MethodGet:
		cfg, ok := s.viewConfig(w, r, a)
		if !ok {
			return
		}
		row, ok := schema.FindRow(o, cfg, selector)
		if !ok && r.URL.Query().Get("view") == "effective" {
			// A row an owner published, or a subsystem made at run time (a lease's address, an addon's route), is not
			// in the config, and is read by its id here: the list shows it, so its window can read it (A-5160).
			if er, found := s.e.EffectiveView(cfg).RowBySelector(o.Path, selector); found {
				writeJSON(w, http.StatusOK, s.encodeEffective(a, cfg, o, er))
				return
			}
		}
		if !ok {
			writeProblem(w, http.StatusNotFound, schema.Problem{Severity: schema.SevError, Code: "E-ROW", Rule: "row", Path: o.Path, Message: "no row " + selector})
			return
		}
		if r.URL.Query().Get("view") == "effective" {
			er, ok := s.e.EffectiveView(cfg).Row(o.Path, row.ID)
			if !ok {
				writeProblem(w, http.StatusNotFound, schema.Problem{Severity: schema.SevError, Code: "E-ROW", Rule: "row", Path: o.Path, Message: "no row " + selector})
				return
			}
			writeJSON(w, http.StatusOK, s.encodeEffective(a, cfg, o, er))
			return
		}
		writeJSON(w, http.StatusOK, s.encodeRow(o, row))
	case http.MethodPatch, http.MethodPut:
		id, ok := candidateOf(w, r)
		if !ok {
			return
		}
		body, p := readObject(r)
		if p != nil {
			writeProblem(w, bodyStatus(p), *p)
			return
		}
		cfg, err := s.e.View(a, id)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		row, found := schema.FindRow(o, cfg, selector)
		if !found {
			writeProblem(w, http.StatusNotFound, schema.Problem{Severity: schema.SevError, Code: "E-ROW", Rule: "row", Path: o.Path, Message: "no row " + selector})
			return
		}
		if p := stripIdentity(body, row); p != nil {
			p.Path = o.Path
			writeProblem(w, bodyStatus(p), *p)
			return
		}
		changed, info, err := s.e.Set(a, id, o.Path, row.ID, body, r.Method == http.MethodPut)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, withRevealed(map[string]any{"id": row.ID, "changed": changed, "pending": info.Pending}, info))
	case http.MethodDelete:
		if o.Kind == schema.Singleton {
			methodNotAllowed(w, r)
			return
		}
		id, ok := candidateOf(w, r)
		if !ok {
			return
		}
		info, err := s.e.Remove(a, id, o.Path, selector)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"pending": info.Pending})
	default:
		methodNotAllowed(w, r)
	}
}

func (s *Server) onRowStatus(w http.ResponseWriter, r *http.Request, a commit.Actor, o *schema.Object, selector string) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, r)
		return
	}
	st, err := s.e.RowStatus(r.Context(), a, o.Path, selector)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// onStatusRows answers GET /rest/<path>?view=status: every running row's live status in one
// request, {"rows": [{"id": ..., "status": {...}}, ...]}, a row that can't be read with
// "problems" in place of "status" (A-2930). Status is of the running config, so a candidate
// header is refused rather than ignored.
func (s *Server) onStatusRows(w http.ResponseWriter, r *http.Request, a commit.Actor, o *schema.Object) {
	if r.Header.Get(HeaderCandidate) != "" {
		writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-VIEW", Rule: "view", Path: o.Path,
			Message: "status is of the running config, not a candidate"})
		return
	}
	pq, ok := pageQuery(w, r, o)
	if !ok {
		return
	}
	// fields= names status fields here, whose values sit under each row's status, so it keeps those inside the
	// status map rather than the row's own keys (which would leave only the id). A name the object has no status
	// field of is refused, so a typing slip is not an empty column (A-4261).
	var want map[string]bool
	if len(pq.Fields) > 0 {
		want = map[string]bool{}
		for _, name := range pq.Fields {
			if !slices.ContainsFunc(o.Status, func(s schema.StatusField) bool { return s.Name == name }) {
				writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-PAGE-1", Rule: "paging", Path: o.Path, Field: "fields",
					Message: "no status field " + name + " here"})
				return
			}
			want[name] = true
		}
		pq.Fields = nil
	}
	answers, err := s.e.StatusRows(r.Context(), a, o.Path)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	rows := make([]map[string]any, 0, len(answers))
	for _, ans := range answers {
		row := map[string]any{"id": ans.ID}
		if ans.Err != nil {
			_, ps := s.errProblems(ans.Err)
			row["problems"] = ps
		} else {
			st := ans.Status
			if st == nil {
				st = map[string]any{}
			}
			if want != nil {
				cut := make(map[string]any, len(want))
				for k, v := range st {
					if want[k] {
						cut[k] = v
					}
				}
				st = cut
			}
			row["status"] = st
			if len(ans.Faults) > 0 {
				row["status-faults"] = ans.Faults
			}
		}
		rows = append(rows, row)
	}
	writePage(w, rows, pq, "id")
}

func (s *Server) onMove(w http.ResponseWriter, r *http.Request, a commit.Actor, o *schema.Object, selector string) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, r)
		return
	}
	var body struct {
		Before string `json:"before"`
		After  string `json:"after"`
	}
	if !readStruct(w, r, &body) {
		return
	}
	id, ok := candidateOf(w, r)
	if !ok {
		return
	}
	info, err := s.e.Move(a, id, o.Path, selector, commit.Placement{Before: body.Before, After: body.After})
	if err != nil {
		s.writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pending": info.Pending})
}

// onAction runs an action on a row, or on a whole path. Its body is the action's arguments.
func (s *Server) onAction(w http.ResponseWriter, r *http.Request, a commit.Actor, o *schema.Object, selector, name string) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, r)
		return
	}
	args := map[string]any{}
	if r.ContentLength != 0 {
		body, p := readObject(r)
		if p != nil {
			writeProblem(w, bodyStatus(p), *p)
			return
		}
		args = body
	}
	if r.URL.Query().Get("stream") == "1" {
		s.onActionStream(w, r, a, o, selector, name, args)
		return
	}
	out, err := s.e.RunAction(commit.WithJobs(r.Context()), a, o.Path, selector, name, args)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	// A long action answers with its job, which carries on and is read at /rest/job/<id>.
	if j, ok := out["job"].(commit.Job); ok {
		w.Header().Set("Location", "/rest/job/"+j.ID)
		writeJSON(w, http.StatusAccepted, out)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// onViewRow reads one row of a read-only view, by the name it goes by.
func (s *Server) onViewRow(w http.ResponseWriter, r *http.Request, a commit.Actor, o *schema.Object, selector string) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, r)
		return
	}
	// The view is told which row is wanted, and one that can answer it alone does; the rest answer every
	// row and the one with this key is picked out.
	rows, err := s.e.ViewRows(r.Context(), a, o.Path, map[string]string{"view-key": selector})
	if err != nil {
		s.writeErr(w, err)
		return
	}
	key := viewKey(o)
	if key == "" {
		key = "name"
	}
	for _, row := range rows {
		if fmt.Sprint(row[key]) == selector {
			writeJSON(w, http.StatusOK, row)
			return
		}
	}
	notFound(w, r)
}

// maxListLimit is the most entries one audit or history request returns. A reader wanting
// more pages with after=. It is policy, a constant (A-1240).
const maxListLimit = 10000

// defaultAuditLimit is what /rest/audit returns when no limit is asked for, as the print action does.
const defaultAuditLimit = 200

// listParams reads the after and limit query parameters of the audit and history routes. bad names
// the parameter that isn't a whole number of at least 0, so the route can answer 400 rather than read
// from the start. No limit gives def (a read of the whole log is never the default), which both the audit
// and the history routes set; one above maxListLimit is clamped to it.
func listParams(r *http.Request, def int) (after int64, limit int, bad string) {
	q := r.URL.Query()
	limit = def
	if v := q.Get("after"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return 0, 0, "after"
		}
		after = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return 0, 0, "limit"
		}
		limit = int(min(n, maxListLimit))
	}
	if limit == 0 {
		limit = def // 0 asked for is no limit, which the audit route does not give
	}
	return after, limit, ""
}

func badParam(w http.ResponseWriter, path, field string) {
	writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-TYPE", Rule: "type", Path: path, Field: field, Message: "must be a whole number, 0 or more"})
}

// withRevealed adds what a write generated and shows once: it is in this reply and nowhere else.
func withRevealed(m map[string]any, info commit.CandidateInfo) map[string]any {
	if len(info.Revealed) > 0 {
		m["revealed"] = info.Revealed
	}
	return m
}

// defaultViewRows is the most rows a view answers when no limit is asked for.
const defaultViewRows = 1000

// capViewRows is the query a view's read is answered under: one that asked for nothing and has more than
// defaultViewRows rows is cut to the first defaultViewRows and a cursor; a read of fewer is whole and in the
// producer's order, as it was. A reader that wants every row follows `next` (the CLI does).
func capViewRows(path string, n int, pq paging.Query, key string) paging.Query {
	if pq.Limit == 0 && n > defaultViewRows && !wholeView[path] && key != "" {
		pq.Limit = defaultViewRows
	}
	return pq
}

// selfPaged are the views that read the page request and pick the page while they read: the connection table
// (which would refuse a read of more than 10,000 rows), the lease table and the log (which is read from a store
// the page is cut from). A caller that does not page, the CLI's print, reads them with their own words.
var selfPaged = map[string]bool{"/firewall/connection": true, "/ip/dhcp-server/active": true, "/ipv6/dhcp-server/active": true, "/log": true, "/firewall/history": true}

// newestFirst is the order a self-paged view gives when none is asked for: the field, and then newest first.
var newestFirst = map[string]string{"/log": "time", "/firewall/history": "time"}

// wholeView are the views a read with no limit does not cut. The route view's pages each cost a read of the
// kernel's table, so a reader gets its refusal to list a table that big at once (and asks for pages by limit).
var wholeView = map[string]bool{"/ip/route": true, "/ipv6/route": true}

// pagingParam are the query parameters that page a list, not filter it.
var pagingParam = map[string]bool{"limit": true, "after": true, "sort": true, "fields": true}

// viewKey is the field that is a row's identity in a view.
func viewKey(o *schema.Object) string {
	switch {
	case o.ViewKey != "":
		return o.ViewKey
	case o.Key != "":
		return o.Key
	case !o.View:
		// A config collection read as the kernel's (?view=kernel) pages by its own producer, which names its rows
		// itself; the name is what a generic page would use.
		return "name"
	}
	return ""
}

// pageQuery reads the paging parameters, and answers 400 E-PAGE-1 for one that is wrong.
func pageQuery(w http.ResponseWriter, r *http.Request, o *schema.Object) (paging.Query, bool) {
	q, err := paging.Parse(r.URL.Query().Get, o.Sort)
	if err != nil {
		var pe *paging.Error
		errors.As(err, &pe)
		writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-PAGE-1", Rule: "paging", Path: o.Path, Field: pe.Param, Message: pe.Msg})
		return q, false
	}
	return q, true
}

// writePage answers a list: all of it as before when no paging was asked for, else a page with more,
// next and total.
func writePage(w http.ResponseWriter, rows []map[string]any, q paging.Query, key string) {
	writePageWithheld(w, rows, q, key, 0)
}

// writePageWithheld is writePage for a view that left out rows the caller may not read, and says how many
// So a page is not taken as all there is.
func writePageWithheld(w http.ResponseWriter, rows []map[string]any, q paging.Query, key string, withheld int) {
	if !q.Paged() {
		// The answer has the shape of a page's, so a client that reads rows learns from more that it has the
		// first of them only; a list that is whole says so.
		doc := map[string]any{"rows": rows, "more": false, "total": len(rows)}
		if withheld > 0 {
			doc["withheld"] = withheld
		}
		writeJSON(w, http.StatusOK, doc)
		return
	}
	res, err := paging.Page(rows, q, key)
	if err != nil {
		var pe *paging.Error
		errors.As(err, &pe)
		writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-PAGE-1", Rule: "paging", Field: pe.Param, Message: pe.Msg})
		return
	}
	res.Withheld = withheld
	writeJSON(w, http.StatusOK, res.Doc())
}
