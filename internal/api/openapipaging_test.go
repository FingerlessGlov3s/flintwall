package api_test

import (
	"encoding/json"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// T-PAGE-2: the document describes the list contract the web UI is built on, from the product's own registry:
// every list takes limit, after, sort and fields and answers a Page; a view's own filters are query parameters;
// a job, a file and a page have a schema; a long action answers a job. Controls: the document is read as JSON
// (not the Go value), and a path that is not a list has none of the words.
func TestOpenAPIDescribesTheListContract(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	raw, err := json.Marshal(api.BuildOpenAPI(reg))
	if err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(raw, &d)
	paths := d["paths"].(map[string]any)
	comps := d["components"].(map[string]any)
	schemas := comps["schemas"].(map[string]any)
	for _, n := range []string{"Page", "Job", "FileResult", "JobAccepted"} {
		if schemas[n] == nil {
			t.Errorf("no schema %s", n)
		}
	}
	for _, n := range []string{"Limit", "After", "Fields"} {
		if comps["parameters"].(map[string]any)[n] == nil {
			t.Errorf("no parameter %s", n)
		}
	}
	paramNames := func(op map[string]any) map[string]bool {
		out := map[string]bool{}
		for _, p := range op["parameters"].([]any) {
			pm := p.(map[string]any)
			if ref, ok := pm["$ref"].(string); ok {
				out[strings.ToLower(ref[strings.LastIndex(ref, "/")+1:])] = true
			} else {
				out[pm["name"].(string)] = true
			}
		}
		return out
	}
	lists, views := 0, 0
	for _, path := range reg.Paths() {
		o := reg.Object(path)
		if o.Kind == schema.Singleton {
			continue
		}
		op := paths["/rest"+o.Path].(map[string]any)["get"].(map[string]any)
		names := paramNames(op)
		for _, w := range []string{"limit", "after", "sort", "fields"} {
			if !names[w] {
				t.Errorf("%s: the list has no %s", o.Path, w)
			}
		}
		lists++
		if o.View {
			views++
			for _, f := range o.Query {
				if !names[f.Name] {
					t.Errorf("%s: the view's filter %s is not a parameter", o.Path, f.Name)
				}
			}
		}
		if body, _ := json.Marshal(op["responses"]); !strings.Contains(string(body), "#/components/schemas/Page") {
			t.Errorf("%s: the list does not answer a Page", o.Path)
		}
		// A sort the list offers is in the document in both directions.
		if len(o.Sort) > 0 {
			sortOK := false
			for _, p := range op["parameters"].([]any) {
				if pm := p.(map[string]any); pm["name"] == "sort" {
					enum, _ := pm["schema"].(map[string]any)["enum"].([]any)
					sortOK = len(enum) == 2*len(o.Sort)
				}
			}
			if !sortOK {
				t.Errorf("%s: the sorts it offers are not in the document", o.Path)
			}
		}
	}
	if lists < 100 || views < 25 {
		t.Errorf("only %d lists and %d views were checked", lists, views)
	}
	// Control: a route that is not a list takes no paging words.
	if names := paramNames(paths["/rest/status"].(map[string]any)["get"].(map[string]any)); names["limit"] || names["after"] {
		t.Error("the status route has paging words: the check cannot tell a list from anything else")
	}
	// Long actions answer a job, actions that make a file answer one.
	jobs, files := 0, 0
	for p, item := range paths {
		post, ok := item.(map[string]any)["post"].(map[string]any)
		if !ok || !strings.Contains(p, "/action/") {
			continue
		}
		body, _ := json.Marshal(post["responses"])
		if strings.Contains(string(body), "JobAccepted") {
			jobs++
		}
		if strings.Contains(string(body), "FileResult") {
			files++
		}
	}
	if jobs < 20 || files < 3 {
		t.Errorf("%d actions answer a job and %d a file", jobs, files)
	}
	for _, path := range reg.Paths() {
		o := reg.Object(path)
		for _, a := range o.Actions {
			if a.Run == "job" {
				p := "/rest" + o.Path + "/{selector}/action/" + a.Name
				if o.Kind == schema.Singleton {
					p = "/rest" + o.Path + "/action/" + a.Name
				}
				if item, ok := paths[p]; ok {
					if body, _ := json.Marshal(item); !strings.Contains(string(body), "JobAccepted") {
						t.Errorf("%s is a job and does not answer one", p)
					}
				}
			}
		}
	}
}
