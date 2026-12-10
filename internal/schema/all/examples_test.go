package all

import (
	"bytes"
	"encoding/json"
	"sort"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// exampleRefused is why a type refuses its own example, or "" when it takes it. The example goes through
// JSON as a client sends it, so a number is a json.Number and a list is a list.
func exampleRefused(typ schema.Type) string {
	dec := json.NewDecoder(bytes.NewReader([]byte(typ.Example().String())))
	dec.UseNumber()
	var in any
	if err := dec.Decode(&in); err != nil {
		return "the example is not JSON: " + err.Error()
	}
	if _, err := typ.Normalize(in); err != nil {
		return err.Error()
	}
	return ""
}

// examplesRefused lists "path field: why" for every field, status-free, whose type refuses its own
// example, and for the element of a list or an or-type, which is what a form's placeholder shows one
// item of.
func examplesRefused(objs []*schema.Object) []string {
	var out []string
	seen := map[string]bool{}
	check := func(where string, f schema.Field) {
		if f.Secret() || f.SecretText {
			return // a secret has no example
		}
		for t, depth := f.Type, 0; t != nil && depth < 4; depth++ {
			if why := exampleRefused(t); why != "" {
				k := where + " " + f.Name + " (" + t.Kind() + ")"
				if !seen[k] {
					seen[k] = true
					out = append(out, k+": "+why)
				}
			}
			switch x := t.(type) {
			case schema.ListType:
				t = x.Elem
			case schema.OrType:
				t = x.Elem
			default:
				t = nil
			}
		}
	}
	for _, o := range objs {
		for _, f := range o.Fields {
			check(o.Path, f)
		}
		for _, f := range o.Query {
			check(o.Path+" query", f)
		}
		for _, a := range o.Actions {
			for _, f := range a.Args {
				check(o.Path+" "+a.Name, f)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Every type's example is a value the type takes, with no list of exceptions (M8-2-EXAMPLES): a pattern
// string with no sample used to fall back to the word "example", which its own rule refused, and the form's
// placeholder then misled. A new field with a pattern and no sample fails here.
func TestEveryFieldsExampleIsTakenByItsOwnType(t *testing.T) {
	for _, line := range examplesRefused(Objects()) {
		t.Error(line)
	}
}

// The control: the check can fail. A pattern string with no sample is refused by its own rule, and the
// same type given a sample is not.
func TestExampleCheckCanFail(t *testing.T) {
	bad := schema.Object{Path: "/test/bad", Title: "t", Kind: schema.Singleton, Fields: []schema.Field{
		{Name: "code", Type: schema.Matching(8, `^[A-Z]{2}[0-9]$`, "must be two capital letters and a digit"), Help: "h"},
	}}
	if got := examplesRefused([]*schema.Object{&bad}); len(got) != 1 {
		t.Fatalf("a pattern string with no sample passed: %v", got)
	}
	good := bad
	good.Fields = []schema.Field{{Name: "code", Type: schema.Matching(8, `^[A-Z]{2}[0-9]$`, "must be two capital letters and a digit").WithSample("GB1"), Help: "h"}}
	if got := examplesRefused([]*schema.Object{&good}); len(got) != 0 {
		t.Fatalf("a pattern string with a sample was refused: %v", got)
	}
	wrong := bad
	wrong.Fields = []schema.Field{{Name: "code", Type: schema.Matching(8, `^[A-Z]{2}[0-9]$`, "must be two capital letters and a digit").WithSample("gb1"), Help: "h"}}
	if got := examplesRefused([]*schema.Object{&wrong}); len(got) != 1 {
		t.Fatalf("a wrong sample passed: %v", got)
	}
}
