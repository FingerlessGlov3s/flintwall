package schema

import "encoding/json"

// ExampleRow returns a value for every required field: enough to create a working
// row. Generated tests and OpenAPI examples use it, so a new object type is
// exercised without writing a test by hand. Reference fields come from pick, which supplies a real row's id,
// because a reference can only be valid against rows that exist.
func ExampleRow(o *Object, pick func(path string) (string, bool)) map[string]Value {
	out := map[string]Value{}
	for i := range o.Fields {
		f := &o.Fields[i]
		if !f.Required {
			continue
		}
		if target, ok := refTarget(f.Type); ok {
			id, found := pick(target)
			if !found {
				continue
			}
			v, err := f.Type.Normalize(id)
			if _, isList := f.Type.(ListType); isList {
				v, err = f.Type.Normalize([]any{id})
			}
			if err == nil {
				out[f.Name] = v
			}
			continue
		}
		out[f.Name] = f.Type.Example()
	}
	return out
}

// ExampleChange returns a non-default value for a field that a row can change
// freely, or the zero Value and false if the object has none. It's what a generated
// PATCH test sets.
func ExampleChange(o *Object) (*Field, Value, bool) {
	for i := range o.Fields {
		f := &o.Fields[i]
		// The uniform disabled leads General now, and turning a row off is not a free change: it can be the
		// last administrator or an interface the example is made on.
		if f.Name == "disabled" || f.Immutable || f.Secret() || f.When != nil || len(f.WhenAll) > 0 || f.Required {
			continue
		}
		if _, isRef := refTarget(f.Type); isRef {
			continue
		}
		v := f.Type.Example()
		// An example the type itself refuses (a list of OIDs made of plain text) is no example of a change.
		_, errJSON := f.Type.Normalize(json.RawMessage(v.String()))
		_, errText := f.Type.Normalize(v.String())
		if errJSON != nil && errText != nil {
			continue
		}
		if v != f.def {
			return f, v, true
		}
	}
	return nil, Value{}, false
}
