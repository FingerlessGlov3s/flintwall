package api_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

type jobSub struct{ release, started chan struct{} }

func (*jobSub) Name() string                                      { return "jobsub" }
func (*jobSub) DependsOn() []string                               { return nil }
func (*jobSub) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (*jobSub) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (*jobSub) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (*jobSub) Check(context.Context, []recon.Op) error           { return nil }
func (*jobSub) Apply(context.Context, []recon.Op) error           { return nil }
func (*jobSub) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (*jobSub) ActionPaths() []string                             { return []string{"/test/jobs"} }
func (s *jobSub) Action(ctx context.Context, _, _ string, _ *schema.EffRow, _ string, _ map[string]any) (map[string]any, error) {
	recon.Emit(ctx, map[string]any{"text": "first line"})
	recon.Report(ctx, 2, 8, "files", "copying")
	s.started <- struct{}{}
	select {
	case <-s.release:
		recon.Emit(ctx, map[string]any{"text": "last line"})
		return map[string]any{"ok": true}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

var jobsObject = schema.Object{Path: "/test/jobs", Title: "Jobs", Kind: schema.Singleton, Help: "A test.", Actions: []schema.Action{
	{Name: "go", Scope: schema.ScopeObject, Run: schema.RunJob, Cancel: true, Help: "Runs a while."},
}}

// A job action answers 202 with the job and where to read it; the job is read by its user and by no one
// else (404 E-JOB-2, the control being its own user's read), watched as lines until it ends with the job,
// and cancelled.
func TestJobRoutes(t *testing.T) {
	sub := &jobSub{release: make(chan struct{}), started: make(chan struct{}, 4)}
	b := newBoxWith(t, testbox.With{Objects: []*schema.Object{&jobsObject}, Subsystems: []recon.Subsystem{sub}})
	alice, bob := hdr{"X-Test-User": "alice"}, hdr{"X-Test-User": "bob"}
	r := b.call("POST", "/rest/test/jobs/action/go", nil, alice)
	if r.status != http.StatusAccepted {
		t.Fatalf("%d %s", r.status, r.body)
	}
	job := r.json(t)["job"].(map[string]any)
	id := job["id"].(string)
	if r.header.Get("Location") != "/rest/job/"+id || job["state"] != "running" || job["cancellable"] != true {
		t.Fatalf("answer %v, Location %q", job, r.header.Get("Location"))
	}
	<-sub.started
	if g := b.call("GET", "/rest/job/"+id, nil, alice); g.status != 200 || g.json(t)["job"].(map[string]any)["id"] != id {
		t.Errorf("the owner: %d %s", g.status, g.body)
	}
	if g := b.call("GET", "/rest/job/"+id, nil, bob); g.status != 404 || !strings.Contains(string(g.body), "E-JOB-2") {
		t.Errorf("another user: %d %s", g.status, g.body)
	}
	if l := b.call("GET", "/rest/job", nil, bob); strings.Contains(string(l.body), id) {
		t.Error("another user's list shows it")
	}
	if l := b.call("GET", "/rest/job", nil, alice); !strings.Contains(string(l.body), id) {
		t.Errorf("the owner's list: %s", l.body)
	}
	// Watch it through its end: the lines as they come, how far it is, then the job.
	req, _ := http.NewRequest("GET", "http://flintwall/rest/job/"+id+"/watch", nil)
	req.Header.Set("X-Test-User", "alice")
	res, err := b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	sc := bufio.NewScanner(res.Body)
	var got []map[string]any
	go func() { time.Sleep(100 * time.Millisecond); close(sub.release) }()
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err, sc.Text())
		}
		got = append(got, m)
	}
	if len(got) < 3 || got[len(got)-1]["job"] == nil {
		t.Fatalf("watch: %v", got)
	}
	var texts []string
	sawProgress := false
	for _, m := range got {
		if s, ok := m["text"].(string); ok {
			texts = append(texts, s)
		}
		if p, ok := m["progress"].(map[string]any); ok && p["done"] == float64(2) {
			sawProgress = true
		}
	}
	if strings.Join(texts, "|") != "first line|last line" || !sawProgress {
		t.Errorf("lines %v, progress seen %v", texts, sawProgress)
	}
	if fin := got[len(got)-1]["job"].(map[string]any); fin["state"] != "done" {
		t.Errorf("final %v", fin)
	}
	// A watch of another's job is refused before it starts.
	if w := b.call("GET", "/rest/job/"+id+"/watch", nil, bob); w.status != 404 {
		t.Errorf("another user's watch: %d", w.status)
	}
	// Cancel a second one.
	sub.release = make(chan struct{})
	r2 := b.call("POST", "/rest/test/jobs/action/go", nil, alice)
	id2 := r2.json(t)["job"].(map[string]any)["id"].(string)
	<-sub.started
	if c := b.call("POST", "/rest/job/"+id2+"/cancel", nil, bob); c.status != 404 {
		t.Errorf("another user's cancel: %d", c.status)
	}
	if c := b.call("POST", "/rest/job/"+id2+"/cancel", nil, alice); c.status != 200 || c.json(t)["job"].(map[string]any)["state"] != "cancelled" {
		t.Errorf("cancel: %d %s", c.status, c.body)
	}
	if d := b.call("DELETE", "/rest/job/"+id2, nil, alice); d.status != 204 {
		t.Errorf("remove: %d", d.status)
	}
	if g := b.call("GET", "/rest/job/"+id2, nil, alice); g.status != 404 {
		t.Errorf("after remove: %d", g.status)
	}
}

// A config collection pages with limit and the cursor it gave: each row once, more on every page but the
// last, a bad limit and a cursor that isn't one are 400 E-PAGE-1; without limit the list is whole, as it was.
func TestCollectionPaging(t *testing.T) {
	b := newBox(t)
	c := b.candidate("alice")
	for _, n := range []string{"eth3", "eth1", "eth5", "eth2", "eth4"} {
		if r := b.call("POST", "/rest/test/link", map[string]any{"name": n}, ch(c)); r.status != http.StatusCreated {
			t.Fatalf("%d %s", r.status, r.body)
		}
	}
	b.commit(c)
	var ids []string
	next := ""
	for page := 0; ; page++ {
		path := "/rest/test/link?limit=2"
		if next != "" {
			path += "&after=" + next
		}
		r := b.call("GET", path, nil, nil)
		if r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
		doc := r.json(t)
		for _, row := range doc["rows"].([]any) {
			ids = append(ids, row.(map[string]any)["id"].(string))
		}
		if doc["total"] != float64(5) {
			t.Errorf("total %v", doc["total"])
		}
		if doc["more"] != true {
			if page != 2 || doc["next"] != nil {
				t.Errorf("the last page: %v at page %d", doc, page)
			}
			break
		}
		next = doc["next"].(string)
	}
	if len(ids) != 5 {
		t.Errorf("%v", ids)
	}
	for _, bad := range []string{"limit=0", "limit=x", "limit=2&after=garbage", "limit=10001"} {
		if r := b.call("GET", "/rest/test/link?"+bad, nil, nil); r.status != 400 || !strings.Contains(string(r.body), "E-PAGE-1") {
			t.Errorf("%s: %d %s", bad, r.status, r.body)
		}
	}
	if r := b.call("GET", "/rest/test/link", nil, nil); len(r.json(t)["rows"].([]any)) != 5 || r.json(t)["more"] != false || r.json(t)["total"] != float64(5) {
		t.Errorf("unpaged: %s", r.body)
	}
}

// Sorted by a field, in either direction, the pages follow that order.
func TestCollectionSort(t *testing.T) {
	b := newBox(t)
	c := b.candidate("alice")
	for _, n := range []string{"eth3", "eth1", "eth2"} {
		b.call("POST", "/rest/test/link", map[string]any{"name": n}, ch(c))
	}
	b.commit(c)
	names := func(q string) string {
		var out []string
		for _, row := range b.call("GET", "/rest/test/link?"+q, nil, nil).json(t)["rows"].([]any) {
			out = append(out, row.(map[string]any)["name"].(string))
		}
		return strings.Join(out, ",")
	}
	if got := names("sort=name&limit=10"); got != "eth1,eth2,eth3" {
		t.Errorf("ascending: %s", got)
	}
	if got := names("sort=-name&limit=10"); got != "eth3,eth2,eth1" {
		t.Errorf("descending: %s", got)
	}
}

var bundleObject = schema.Object{Path: "/test/bundle", Title: "Bundles", Kind: schema.Collection, Key: "name", Help: "A test.", Fields: []schema.Field{
	{Name: "name", Type: schema.String(32), Required: true, Immutable: true, Help: "Its name."},
	{Name: "links", Type: schema.List(schema.Ref("/test/link"), 8), Help: "The links it holds."},
}}

// A list of references is shown by name, in order, in the effective view, from the config the request reads
// and only for a target the actor may read: the control is the same row for an actor who may read it.
func TestEffectiveShowsListReferences(t *testing.T) {
	b := newBoxWith(t, testbox.With{Objects: []*schema.Object{&bundleObject}})
	c := b.candidate("alice")
	var ids []string
	for _, n := range []string{"eth7", "eth8"} {
		r := b.call("POST", "/rest/test/link", map[string]any{"name": n}, ch(c))
		ids = append(ids, r.json(t)["id"].(string))
	}
	if r := b.call("POST", "/rest/test/bundle", map[string]any{"name": "b1", "links": ids}, ch(c)); r.status != 201 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	b.commit(c)
	shown := func(h hdr) any {
		r := b.call("GET", "/rest/test/bundle/b1?view=effective", nil, h)
		if r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
		f := r.json(t)["fields"].(map[string]any)["links"].(map[string]any)
		return f["shown"]
	}
	got, _ := shown(hdr{"X-Test-User": "alice"}).([]any)
	if len(got) != 2 || got[0] != "eth7" || got[1] != "eth8" {
		t.Errorf("shown: %v", got)
	}
	if s := shown(hdr{"X-Test-User": "alice", "X-Test-Deny-Path": "/test/link"}); s != nil {
		t.Errorf("shown for a target the actor may not read: %v", s)
	}
}
