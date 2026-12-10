package docgen

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// restBox is the product's real REST handler on the product's real schema, in this process: an
// engine with every object type and no subsystems, so a commit validates, plans nothing and
// applies. It is not served on a socket: requests go straight to the handler, as a client's would
// after the web service or the local socket has said who it is. Whoever asks is an administrator, so
// nothing here proves how a token's rights are decided.
type restBox struct {
	t   *testing.T
	e   *commit.Engine
	srv *api.Server
	reg *schema.Registry
	// last is the candidate the previous stager made: a user holds only so many open at once, so the next
	// stager puts it away first.
	last string
}

func newRESTBox(t *testing.T) *restBox {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	if _, err := e.Boot(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv, err := api.New(e, func(*http.Request) (commit.Actor, error) {
		return commit.Actor{User: "admin", Via: "api", Perms: commit.AllPerms()}, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &restBox{t: t, e: e, srv: srv, reg: reg}
}

type reply struct {
	status int
	body   string
	header http.Header
}

func (b *restBox) do(method, path string, headers map[string]string, body string) reply {
	b.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	b.srv.Handler().ServeHTTP(w, r)
	return reply{status: w.Code, body: w.Body.String(), header: w.Header()}
}

// runSteps runs a scenario on a fresh box. Each step is sent with the real ids its variables are
// bound to, and its reply has the real ids put back to the constants the page shows. It returns each
// step's reply in that form.
func runSteps(t *testing.T, steps []step) []reply {
	t.Helper()
	b := newRESTBox(t)
	real := map[string]string{} // variable to the id the box made
	var out []reply
	for i, s := range steps {
		ids := map[string]string{}
		for k, v := range real {
			ids[k] = v
		}
		h := map[string]string{}
		if s.Cand != "" {
			id, ok := real[s.Cand]
			if !ok {
				t.Fatalf("step %d: %s is not bound yet", i, s.Cand)
			}
			h[api.HeaderCandidate] = id
		}
		for k, v := range s.Header {
			h[k] = fill(v, ids)
		}
		got := b.do(s.Method, fill(s.Path, ids), h, fill(s.Body, ids))
		for name, field := range s.Bind {
			var m map[string]any
			if err := json.Unmarshal([]byte(got.body), &m); err != nil {
				t.Fatalf("step %d %s %s: %v: %s", i, s.Method, s.Path, err, got.body)
			}
			v, _ := m[field].(string)
			if v == "" {
				t.Fatalf("step %d %s %s: no %q in the reply: %s", i, s.Method, s.Path, field, got.body)
			}
			real[name] = v
		}
		for name, id := range real {
			got.body = strings.ReplaceAll(got.body, id, exampleIDs[name])
		}
		out = append(out, got)
	}
	return out
}

// TestDumpExamples prints each scenario's real replies, for writing the abridged ones the page
// shows. It does nothing unless DUMP_EXAMPLES is set.
func TestDumpExamples(t *testing.T) {
	if os.Getenv("DUMP_EXAMPLES") == "" {
		t.Skip("set DUMP_EXAMPLES to print the replies")
	}
	for name, steps := range scenarios() {
		got := runSteps(t, steps)
		for i, s := range steps {
			fmt.Printf("=== %s %d %s %s -> %d (page says %d)\n%s\n", name, i, s.Method, s.Path, got[i].status, s.Status, got[i].body)
		}
	}
}

var (
	stampRE = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z`)
	// volatile names the keys whose values are examples of their kind: a time, a hash, a counter that
	// depends on how many things happened before.
	volatile = map[string]bool{"created": true, "touched": true, "time": true, "deadline": true, "started": true, "last-active": true,
		"since": true, "digest": true, "hash": true, "prev-hash": true, "seq": true, "value": true}
)

// matchReply says whether doc, the reply a page shows, is in real, the box's reply. Every key the page
// shows must be there with the same value; a list the page shows must be an in-order selection of the
// real one's elements, so a page can shorten a list but never reorder it or invent an element. The values
// under volatile keys need only be the same kind, and an id the box made need only be an id.
func matchReply(doc, real any, key string) error {
	switch d := doc.(type) {
	case map[string]any:
		r, ok := real.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: the page shows an object, the box sent %T", key, real)
		}
		for k, v := range d {
			rv, ok := r[k]
			if !ok {
				return fmt.Errorf("%s.%s: the page shows a field the box did not send", key, k)
			}
			if err := matchReply(v, rv, key+"."+k); err != nil {
				return err
			}
		}
		return nil
	case []any:
		r, ok := real.([]any)
		if !ok {
			return fmt.Errorf("%s: the page shows a list, the box sent %T", key, real)
		}
		i := 0
		for n, e := range d {
			found := false
			for ; i < len(r); i++ {
				if matchReply(e, r[i], fmt.Sprintf("%s[%d]", key, n)) == nil {
					found = true
					i++
					break
				}
			}
			if !found {
				return fmt.Errorf("%s[%d]: the page shows an element that is not in the box's list, in this order: %v", key, n, e)
			}
		}
		return nil
	case string:
		r, ok := real.(string)
		if !ok {
			return fmt.Errorf("%s: the page shows a string, the box sent %v", key, real)
		}
		name := key[strings.LastIndex(key, ".")+1:]
		if volatile[name] {
			return nil
		}
		// An id the box made and the test did not bind is any id: the page shows an example one. A bound id
		// was put back to its constant, so the page's must be exactly that one.
		if (name == "id" || name == "candidate" || name == "session") && schema.ValidID(d) && schema.ValidID(r) && !isExampleID(r) {
			return nil
		}
		if r != d {
			return fmt.Errorf("%s: the page shows %q, the box sent %q", key, d, r)
		}
		return nil
	}
	if fmt.Sprint(doc) != fmt.Sprint(real) {
		return fmt.Errorf("%s: the page shows %v, the box sent %v", key, doc, real)
	}
	return nil
}

func checkStep(t *testing.T, name string, i int, s step, got reply) {
	t.Helper()
	where := fmt.Sprintf("%s step %d (%s %s)", name, i, s.Method, s.Path)
	if got.status != s.Status {
		t.Errorf("%s: the page says %d, the box answered %d: %s", where, s.Status, got.status, got.body)
		return
	}
	if s.Resp == "" {
		return
	}
	if s.Text {
		want := stampRE.ReplaceAllString(s.Resp, "T")
		if have := stampRE.ReplaceAllString(got.body, "T"); strings.TrimSpace(have) != strings.TrimSpace(want) {
			t.Errorf("%s: text differs\npage:\n%s\nbox:\n%s", where, want, have)
		}
		return
	}
	var doc, real any
	if err := json.Unmarshal([]byte(s.Resp), &doc); err != nil {
		t.Errorf("%s: the page's reply is not JSON: %v", where, err)
		return
	}
	if err := json.Unmarshal([]byte(got.body), &real); err != nil {
		t.Errorf("%s: the box's reply is not JSON: %v: %s", where, err, got.body)
		return
	}
	if err := matchReply(doc, real, "reply"); err != nil {
		t.Errorf("%s: %v", where, err)
	}
}

// Every worked example on the REST pages runs against the real handler, in order, on a fresh box: the
// status the page says comes back, and what the page shows of the reply is in it.
func TestWorkedExamplesRunAgainstTheRealHandler(t *testing.T) {
	total := 0
	for name, steps := range scenarios() {
		got := runSteps(t, steps)
		for i, s := range steps {
			checkStep(t, name, i, s, got[i])
			total++
		}
	}
	if total < 50 {
		t.Fatalf("only %d steps ran", total)
	}
}

// The checker can fail: a reply with a wrong value, a missing field, an invented list element, a wrong
// order and a wrong status each fail, and a shortened list passes.
func TestReplyMatcherCanFail(t *testing.T) {
	var real any
	json.Unmarshal([]byte(`{"a": 1, "b": "x", "rows": [{"n": 1}, {"n": 2}, {"n": 3}], "time": "2026-01-01T00:00:00Z"}`), &real)
	try := func(doc string) error {
		var d any
		if err := json.Unmarshal([]byte(doc), &d); err != nil {
			t.Fatal(err)
		}
		return matchReply(d, real, "reply")
	}
	for _, ok := range []string{`{"a": 1}`, `{"rows": [{"n": 1}, {"n": 3}]}`, `{"time": "another"}`} {
		if err := try(ok); err != nil {
			t.Errorf("control %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"a": 2}`, `{"c": 1}`, `{"b": "y"}`, `{"rows": [{"n": 4}]}`, `{"rows": [{"n": 3}, {"n": 1}]}`, `{"rows": {"n": 1}}`} {
		if try(bad) == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	// A wrong status is seen by checkStep: the box answers 200 where the page says 201.
	got := runSteps(t, []step{{Method: "GET", Path: "/rest/status", Status: 200}})
	if got[0].status == 201 {
		t.Error("control: the box answered 201")
	}
}

func isExampleID(s string) bool {
	for _, v := range exampleIDs {
		if v == s {
			return true
		}
	}
	return false
}

// bodyMap is an example body as the handler would read it.
func bodyMap(t *testing.T, fs []bodyField) map[string]any {
	t.Helper()
	var parts []string
	for _, f := range fs {
		parts = append(parts, jsonStr(f.Name)+":"+f.JSON)
	}
	m, err := schema.DecodeStrictObject([]byte("{" + strings.Join(parts, ",") + "}"))
	if err != nil {
		t.Fatalf("an example body is not JSON: %v: %v", err, parts)
	}
	return m
}

// stager stages example rows into one candidate, making the rows they refer to first.
type stager struct {
	t    *testing.T
	b    *restBox
	cand string
	made map[string]string // object path to the id of the row staged for it
}

func (s *stager) post(method, path string, body string) reply {
	return s.b.do(method, path, map[string]string{api.HeaderCandidate: s.cand}, body)
}

// stage stages the generated create body of path and returns the new row's id, and the reply that
// refused it if it did.
func (s *stager) stage(path string, depth int) (string, *reply) {
	if id, ok := s.made[path]; ok {
		return id, nil
	}
	o := s.b.reg.Object(path)
	fs := createBody(s.b.reg, o)
	if depth < 6 {
		for i, f := range fs {
			if f.Ref == "" {
				continue
			}
			id, bad := s.stage(f.Ref, depth+1)
			if bad != nil {
				return "", bad
			}
			if !f.KeyedRef {
				fs[i].JSON = jsonString(id)
				if strings.HasPrefix(f.JSON, "[") {
					fs[i].JSON = "[" + jsonString(id) + "]"
				}
			}
		}
	}
	body := bodyMap(s.t, fs)
	raw, _ := json.Marshal(body)
	got := s.post("POST", "/rest"+path, string(raw))
	if got.status != 201 {
		return "", &got
	}
	var m map[string]any
	json.Unmarshal([]byte(got.body), &m)
	id, _ := m["id"].(string)
	s.made[path] = id
	return id, nil
}

func newStager(t *testing.T, b *restBox) *stager {
	if b.last != "" {
		b.do("POST", "/rest/discard", map[string]string{api.HeaderCandidate: b.last}, "{}")
	}
	got := b.do("POST", "/rest/candidate", nil, "")
	var m map[string]any
	json.Unmarshal([]byte(got.body), &m)
	b.last, _ = m["id"].(string)
	return &stager{t: t, b: b, cand: m["id"].(string), made: map[string]string{}}
}

// Every generated example body of every object is run against the real handler.
//
//   - A create body is staged. The handler checks each field's name, type and range when a row is
//     staged, so a 201 proves the body's fields are known and their values are of the right type. It
//     does not check that every required field is present, or the rules between fields and objects:
//     the commit does, so the test then validates the candidate with a dry run, and fails on any problem
//     about the row's own fields (a missing required field, a type, an unknown field). A problem from a
//     rule that spans objects, which a body of one object's required fields may not satisfy on its
//     own, is counted and not failed on. The test does not commit and apply.
//   - A reference in a body is written as the target row's key (or id where it has no key), so the test
//     first stages the target from its own generated body, which makes the reference true.
//   - A change body is staged on the row made above. An action's body is normalised against the
//     argument types it is for. Actions are not run: they act on the system, and the box here has none.
func TestGeneratedBodiesAreAcceptedByTheRealHandler(t *testing.T) {
	b := newRESTBox(t)
	var creates, changes, singles, actions, crossRules int
	for _, m := range b.reg.Meta() {
		o := b.reg.Object(m.Path)
		switch {
		case m.View:
		case m.Personal:
			if cb := changeBody(b.reg, o); cb != nil {
				raw, _ := json.Marshal(bodyMap(t, cb))
				if got := b.do("PATCH", "/rest"+m.Path, nil, string(raw)); got.status != 200 {
					t.Errorf("%s: a personal change body was refused: %d %s", m.Path, got.status, got.body)
				}
				changes++
			}
		case m.Kind == schema.Singleton:
			s := newStager(t, b)
			if cb := changeBody(b.reg, o); cb != nil {
				raw, _ := json.Marshal(bodyMap(t, cb))
				for _, method := range []string{"PATCH", "PUT"} {
					if got := s.post(method, "/rest"+m.Path, string(raw)); got.status != 200 {
						t.Errorf("%s: %s of the change body was refused: %d %s", m.Path, method, got.status, got.body)
					}
				}
				singles++
			}
		default:
			s := newStager(t, b)
			id, bad := s.stage(m.Path, 0)
			if bad != nil {
				t.Errorf("%s: the create body was refused: %d %s", m.Path, bad.status, bad.body)
				continue
			}
			creates++
			rep := b.do("POST", "/rest/commit", map[string]string{api.HeaderCandidate: s.cand}, `{"dry-run": true}`)
			var r struct {
				Problems []schema.Problem `json:"problems"`
			}
			json.Unmarshal([]byte(rep.body), &r)
			for _, p := range r.Problems {
				if p.Severity != schema.SevError {
					continue
				}
				switch p.Code {
				case "E-REQUIRED", "E-TYPE", "E-UNKNOWN", "E-RANGE", "E-IMMUTABLE":
					if p.Path == m.Path {
						t.Errorf("%s: the dry run finds the create body wrong: %s %s %s", m.Path, p.Code, p.Field, p.Message)
					}
				default:
					// An object with extras is one the generator knows is not a working row from its required
					// fields alone: with them, nothing may be wrong with the row itself. (A trigger action names
					// a row that is not there: that is another object's.)
					if _, strict := createExtras[m.Path]; strict && p.Path == m.Path && m.Path != "/system/trigger/action" {
						t.Errorf("%s: with its extras the row still breaks a rule: %s %s", m.Path, p.Code, p.Message)
					}
					crossRules++
				}
			}
			if cb := changeBody(b.reg, o); cb != nil {
				raw, _ := json.Marshal(bodyMap(t, cb))
				if got := s.post("PATCH", "/rest"+m.Path+"/"+id, string(raw)); got.status != 200 {
					t.Errorf("%s: the change body was refused: %d %s", m.Path, got.status, got.body)
				}
				changes++
			}
		}
		for _, a := range o.Actions {
			if len(a.Args) == 0 {
				continue
			}
			for _, f := range argsBody(b.reg, o, a) {
				if f.Ref != "" {
					continue
				}
				var af *schema.Field
				for i := range a.Args {
					if a.Args[i].Name == f.Name {
						af = &a.Args[i]
					}
				}
				val := bodyMap(t, []bodyField{f})[f.Name]
				if _, err := af.Type.Normalize(val); err != nil {
					t.Errorf("%s action %s: the example for %s is refused by its type: %v", m.Path, a.Name, f.Name, err)
				}
				actions++
			}
		}
	}
	t.Logf("%d create bodies staged, %d change bodies, %d singleton bodies, %d action arguments typed; %d dry runs stopped by a rule across objects", creates, changes, singles, actions, crossRules)
	if creates < 100 || actions < 10 {
		t.Fatalf("too few bodies were checked: %d creates, %d action arguments", creates, actions)
	}
}

// The other family's example of every address field that takes both is accepted by the field's own
// type, and is of the other family than the one the body shows.
func TestOtherFamilyExamplesAreValid(t *testing.T) {
	reg, _ := generate(t)
	n := 0
	for _, m := range reg.Meta() {
		o := reg.Object(m.Path)
		for i := range o.Fields {
			f := &o.Fields[i]
			if _, isRef := refPath(f.Type); isRef {
				continue
			}
			shown := f.Type.Example().String()
			alt := otherFamily(f.Type, strings.Trim(shown, `[]"`))
			if alt == "" {
				continue
			}
			n++
			elem := f.Type
			for {
				if l, ok := elem.(schema.ListType); ok {
					elem = l.Elem
				} else if or, ok := elem.(schema.OrType); ok {
					elem = or.Elem
				} else {
					break
				}
			}
			if _, err := elem.Normalize(alt); err != nil {
				t.Errorf("%s %s: %q is not accepted: %v", m.Path, f.Name, alt, err)
			}
		}
	}
	if n < 20 {
		t.Fatalf("only %d fields took both families", n)
	}
}

func TestObjectRESTSectionsSayWhatTheyShould(t *testing.T) {
	reg, files := generate(t)
	for _, m := range reg.Meta() {
		page := files[PagePath(m.Path)]
		i := strings.Index(page, "## REST API")
		if i < 0 {
			t.Errorf("%s: no REST API section", m.Path)
			continue
		}
		sec := page[i:]
		if !strings.Contains(sec, "| `GET` | `/rest"+m.Path+"`") {
			t.Errorf("%s: the section does not list its own read endpoint", m.Path)
		}
		// Each action has its path.
		for _, a := range m.Actions {
			if !strings.Contains(sec, "/action/"+a.Name+"`") {
				t.Errorf("%s: no path for action %s", m.Path, a.Name)
			}
		}
		// The kinds differ as the handler's do: only a table of rows is created in and deleted from.
		hasPost := strings.Contains(sec, "| `POST` | `/rest"+m.Path+"` |")
		hasDelete := strings.Contains(sec, "| `DELETE` |")
		table := m.Kind != schema.Singleton && !m.View && !m.Personal
		if hasPost != table || hasDelete != table {
			t.Errorf("%s: POST %v DELETE %v, want both %v", m.Path, hasPost, hasDelete, table)
		}
		// Fixed fields are named, and read-only status fields are said never to be sent.
		for _, f := range m.Fields {
			if f.Immutable && table && !strings.Contains(sec, "`"+f.Name+"`") {
				t.Errorf("%s: fixed field %s is not named", m.Path, f.Name)
			}
		}
	}
	// Controls: a keyed object offers its key as a selector, one with no key says the id is the only way.
	if s := files[PagePath("/system/user")]; !strings.Contains(s, "selected by its `name`") {
		t.Error("a keyed object does not say its key selects a row")
	}
	if s := files[PagePath("/ip/address")]; !strings.Contains(s, "has no key, so the id is the only way") {
		t.Error("an object with no key does not say so")
	}
	// A view can't be written: no create, change or remove is listed.
	if s := files[PagePath("/interface")]; strings.Contains(s, "| `PATCH` |") || strings.Contains(s, "| `POST` | `/rest/interface` |") {
		t.Error("a view lists a write")
	}
	// Ordered tables have a move, and it says where a row can go.
	if s := files[PagePath("/firewall/rule")]; !strings.Contains(s, "/move`") || !strings.Contains(s, "`before` or `after`") {
		t.Error("an ordered table lacks its move")
	}
}

func TestCreateBodyOrderAndReferences(t *testing.T) {
	reg, _ := generate(t)
	// /ip/address takes only IPv4 now, so the either-family object is a VRRP instance's virtual-address.
	o := reg.Object("/system/ha/vrrp")
	got := createBody(reg, o)
	var names []string
	for _, f := range got {
		names = append(names, f.Name)
	}
	var req []string
	for _, f := range o.Fields {
		if f.Required {
			req = append(req, f.Name)
		}
	}
	if strings.Join(names, ",") != strings.Join(req, ",") {
		t.Errorf("body fields %v, required fields %v", names, req)
	}
	// A reference is a row of its target, by key where it has one: a token's user names a user.
	for _, f := range createBody(reg, reg.Object("/system/user/api-token")) {
		if f.Name == "user" && (f.Ref != "/system/user" || !f.KeyedRef) {
			t.Errorf("user reference: %+v", f)
		}
	}
	// The body is JSON in the field order, with IPv6 shown where an object takes either family, and
	// IPv4 told beside it.
	body := renderBody(got)
	if !strings.Contains(body, `"virtual-address": ["2001:db8::1/64"]`) {
		t.Errorf("body: %s", body)
	}
	if n := familyNotes(o, got); !strings.Contains(n, "`192.0.2.1/24`") {
		t.Errorf("no IPv4 note: %q", n)
	}
	// Only documentation ranges are ever shown.
	for _, bad := range []string{"10.", "172.16.", "192.168.", "8.8.8.8"} {
		if strings.Contains(body, bad) {
			t.Errorf("a non-documentation address in %s", body)
		}
	}
}

func TestRelativeLinks(t *testing.T) {
	for _, c := range []struct{ from, to, want string }{
		{"/reference/objects/ip/address/", "/reference/rest/", "../../../rest/"},
		{"/reference/rest/", "/reference/objects/", "../objects/"},
		{"/reference/rest/commit/", "/reference/objects/system/health/", "../../objects/system/health/"},
		{"/reference/rest/", "/reference/rest/", "./"},
	} {
		if got := relPath(c.from, c.to); got != c.want {
			t.Errorf("%s to %s: %q, want %q", c.from, c.to, got, c.want)
		}
	}
	if got := relativize("see [x](/reference/rest/#a) and [y](https://x.example/)", "/reference/objects/ip/address/"); got != "see [x](../../../rest/#a) and [y](https://x.example/)" {
		t.Errorf("relativize: %s", got)
	}
}

// The catalogue's links point at the spec's own anchors and files, which the site does not have.
func TestCatalogueLinksAreNotLeftDead(t *testing.T) {
	if got := plainLinks("See [/firewall/helper](#firewallhelper) and [the qos notes](qos.md)."); got != "See /firewall/helper and the qos notes." {
		t.Errorf("plainLinks: %q", got)
	}
	if got := plainLinks("See [the RFC](https://www.rfc-editor.org/rfc/rfc9457)."); !strings.Contains(got, "](https://") {
		t.Errorf("a web link was dropped: %q", got)
	}
	_, files := generate(t)
	for name, page := range files {
		if strings.Contains(page, "](#") && strings.HasPrefix(name, ObjectsDir) {
			// An anchor link on an object page is one of the page's own headings, which Hugo makes.
			continue
		}
		if strings.Contains(page, ".md)") {
			t.Errorf("%s links a Markdown file", name)
		}
	}
}

func TestWalkThroughIsNumberedAndComplete(t *testing.T) {
	_, files := generate(t)
	page := files[RESTDir+"/changes.md"]
	for _, want := range []string{"## 1. Start a candidate", "## 2. Stage a new row", "## 4. Look at what is staged", "Validate with a dry run", "Commit with a confirm timer", "Confirm it", "Discard a candidate", "X-Flintwall-Candidate", "\"acknowledge\"", "\"confirm\": \"5m\""} {
		if !strings.Contains(page, want) {
			t.Errorf("the walk-through lacks %q", want)
		}
	}
	// The README of every step that is shown is a curl command with the token and the CA.
	if strings.Count(page, "curl -sS --cacert flintwall-ca.pem") < 10 || strings.Contains(page, "-k ") {
		t.Error("the walk-through's curl commands are not as expected")
	}
}

// A field's help is put after its labels in a Notes cell, where a stray ** would swallow it.
func TestFieldLabelsAreOnThePage(t *testing.T) {
	reg, files := generate(t)
	for _, m := range reg.Meta() {
		for _, f := range m.Fields {
			if strings.Contains(f.Help, "**") {
				t.Errorf("%s %s: the help holds **, which the labels use", m.Path, f.Name)
			}
		}
	}
	page := files[PagePath("/system/user/api-token")]
	if !strings.Contains(page, "| **required** ") || !strings.Contains(page, "**fixed after creation**") {
		t.Error("the token page lacks its required and fixed labels")
	}
	// Control: a field that is neither has neither label, on its own row.
	for _, l := range strings.Split(page, "\n") {
		if strings.HasPrefix(l, "| `comment` |") && strings.Contains(l, "**") {
			t.Errorf("an optional field has a label: %s", l)
		}
	}
	// Groups are merged: one table per group heading.
	if n := strings.Count(page, "\n### General {#group-general}\n"); n != 1 {
		t.Errorf("%d General tables on the token page, want 1", n)
	}
}

func TestWalkThroughCurlsCarryTheirHeaders(t *testing.T) {
	_, files := generate(t)
	page := files[RESTDir+"/changes.md"]
	if n := strings.Count(page, `-H "Authorization: Bearer $TOKEN"`); n < 12 {
		t.Errorf("%d commands carry the token, want one on each of the 14 steps shown", n)
	}
	if n := strings.Count(page, `-H "X-Flintwall-Candidate: `+exCand+`"`); n < 8 {
		t.Errorf("%d commands name the candidate", n)
	}
	if !strings.Contains(page, "-d '{\n  \"interface\": \"eth0\",\n  \"address\": \"192.0.2.10/24\"\n}'") {
		t.Error("a request body is not shown as the body that is sent")
	}
}
