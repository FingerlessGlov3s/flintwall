package api_test

import (
	"encoding/json"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// registry adapts the schema registry for generated tests.
type registry = schema.Registry

// exampleValue returns the JSON for a field's example.
func exampleValue(v schema.Value) json.RawMessage { return json.RawMessage(v.String()) }

// exampleBody builds a valid new row for a path, creating what it refers to along the
// way, so generated tests work for any object type without being told about it.
func exampleBody(t *testing.T, b *box, reg *schema.Registry, path, cand string) map[string]any {
	t.Helper()
	o := reg.Object(path)
	body := map[string]any{}
	vals := schema.ExampleRow(o, func(target string) (string, bool) {
		rows := b.call("GET", "/rest"+target, nil, ch(cand)).json(t)["rows"].([]any)
		if len(rows) > 0 {
			return rows[0].(map[string]any)["id"].(string), true
		}
		inner := exampleBody(t, b, reg, target, cand)
		r := b.call("POST", "/rest"+target, inner, ch(cand))
		if r.status != 201 {
			t.Fatalf("making a %s to refer to: %d %s", target, r.status, r.body)
		}
		return r.json(t)["id"].(string), true
	})
	for k, v := range vals {
		body[k] = exampleValue(v)
	}
	return body
}
