package mcp

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/mcp/catalog"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// The drift tests (A-5604): MCP holds no copy of the API, and these hold it to that, over the product's
// whole registry. A new object, action or route that MCP can't reach fails the build here.

func productRegistry(t *testing.T) *schema.Registry {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

// Every object is reachable by the generic tools (its path is one fw_get and the rest accept), every
// action is found by fw_action, and fw_schema's index and object documents describe each of them.
func TestEveryObjectAndActionIsReachable(t *testing.T) {
	reg := productRegistry(t)
	b := &Backend{reg: reg, actions: indexActions(reg)}
	metas := reg.Meta()
	if len(metas) < 100 {
		t.Fatalf("only %d objects: not the product's registry", len(metas))
	}
	// fw_schema's index is made from /rest/schema, which is this encoding of the registry.
	served, err := schema.Encode(map[string]any{"schema-version": schema.Version, "objects": metas})
	if err != nil {
		t.Fatal(err)
	}
	var full servedSchema
	if err := json.Unmarshal(served, &full); err != nil {
		t.Fatal(err)
	}
	indexed := map[string]bool{}
	for _, e := range schemaIndex(full.Version, full.Objects, "")["objects"].([]indexEntry) {
		indexed[e.Path] = true
	}
	actions := 0
	for _, m := range metas {
		o, r := b.object(m.Path)
		if r != nil || o == nil || o.Path != m.Path {
			t.Errorf("%s: the generic tools refuse its path", m.Path)
			continue
		}
		if !indexed[m.Path] {
			t.Errorf("%s: not in fw_schema's index", m.Path)
		}
		// fw_schema with a path is /rest/schema/<path>, this document, with each action's hints added.
		one, err := schema.Encode(map[string]any{"schema-version": schema.Version, "object": m})
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(one, &doc); err != nil {
			t.Fatal(err)
		}
		addActionHints(doc)
		served, _ := doc["object"].(map[string]any)["actions"].([]any)
		if len(served) != len(m.Actions) {
			t.Errorf("%s: fw_schema shows %d actions, the registry has %d", m.Path, len(served), len(m.Actions))
		}
		for i, am := range m.Actions {
			actions++
			if _, ok := b.actionMeta(o, am.Name); !ok {
				t.Errorf("%s %s: fw_action does not find it", m.Path, am.Name)
			}
			if i >= len(served) {
				continue
			}
			sa := served[i].(map[string]any)
			want := catalog.ActionHints(am)
			h, ok := sa["mcp-hints"]
			if !ok {
				t.Errorf("%s %s: fw_schema gives no hints", m.Path, am.Name)
				continue
			}
			if hw, _ := json.Marshal(h); string(hw) != mustJSON(want) {
				t.Errorf("%s %s: hints %s, want %s", m.Path, am.Name, hw, mustJSON(want))
			}
			if sa["asks-to-confirm"] != catalog.ActionNeedsConfirm(am) {
				t.Errorf("%s %s: asks-to-confirm %v", m.Path, am.Name, sa["asks-to-confirm"])
			}
		}
	}
	// fw_action's own definition counts what the registry holds.
	st := catalog.Actions(reg)
	if st.Actions != actions {
		t.Errorf("fw_action counts %d actions, the registry has %d", st.Actions, actions)
	}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

var httpMethods = map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true}

// Every REST operation in the OpenAPI document is served by a tool or excluded with a reason, nothing
// excluded is missing from the document, and every route a tool names is in it.
func TestEveryRESTRouteHasAToolOrAReason(t *testing.T) {
	reg := productRegistry(t)
	data, err := schema.Encode(api.BuildOpenAPI(reg))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	specs := catalog.Tools(reg)
	inDoc := map[string]bool{}
	served := map[catalog.Route]bool{}
	n := 0
	for path, item := range doc.Paths {
		for m := range item {
			if !httpMethods[m] {
				continue
			}
			method := strings.ToUpper(m)
			inDoc[method+" "+path] = true
			n++
			tool, reason := catalog.ToolForRoute(reg, specs, method, path)
			switch {
			case tool == "" && reason == "":
				t.Errorf("%s %s: no MCP tool serves it and it is not on catalog.Excluded with a reason", method, path)
			case tool != "" && reason != "":
				t.Errorf("%s %s: both served by %s and excluded", method, path, tool)
			}
			if tool != "" {
				for _, s := range specs {
					if s.Tool.Name != tool {
						continue
					}
					for _, r := range s.Routes {
						if g, ok := genericOf(reg, method, path); ok && r == g || r == (catalog.Route{Method: method, Path: path}) {
							served[r] = true
						}
					}
				}
			}
		}
	}
	if n < 500 {
		t.Fatalf("only %d operations: not the product's document", n)
	}
	var stale []string
	for k := range catalog.Excluded {
		if !inDoc[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(stale)
	for _, k := range stale {
		t.Errorf("catalog.Excluded names %s, which the OpenAPI document does not have", k)
	}
	for _, s := range specs {
		for _, r := range s.Routes {
			if !served[r] {
				t.Errorf("%s names %s, which matches nothing in the OpenAPI document", s.Tool.Name, r)
			}
		}
	}
}

func genericOf(reg *schema.Registry, method, path string) (catalog.Route, bool) {
	return catalog.GenericRoute(reg, method, path)
}
