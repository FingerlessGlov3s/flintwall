package schema

import (
	"encoding/json"
	"strings"
	"testing"
)

// A-4500: a value of an enum limited to rows where another field holds. The form reads the condition from the
// schema (value-when), and a row that sets the value anyway is refused (E-WHEN); one that is Own is left to the
// object's Validate. Each refusal has its near miss.

func optionObject() *Object {
	o := &Object{Path: "/test/opt", Title: "t", Help: "h", Kind: Collection, Fields: []Field{
		{Name: "family", Type: Enum("both", "ipv4", "ipv6"), Default: "both", Impact: Live, Help: "h"},
		{Name: "mode", Type: Enum("plain", "six", "own"), Impact: Live, Help: "h"},
		{Name: "modes", Type: List(Enum("plain", "six"), 4), Impact: Live, Help: "h"},
	}}
	OptionWhenIs(o, "mode", "family", []any{"ipv6"}, "six")
	OptionWhenIs(o, "modes", "family", []any{"ipv6"}, "six")
	OptionWhenIsOwn(o, "mode", "family", []any{"ipv4"}, "own")
	return o
}

func optionProblemsFor(t *testing.T, fields map[string]any) []Problem {
	t.Helper()
	o := optionObject()
	reg, err := NewRegistry([]*Object{o})
	if err != nil {
		t.Fatal(err)
	}
	ro := reg.Object(o.Path)
	r := NewRow("01J00000000000000000000001", "")
	for k, v := range fields {
		val, err := ro.Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatalf("%s=%v: %v", k, v, err)
		}
		r = r.With(k, val)
	}
	b := EmptyConfig().Edit()
	b.Put(o.Path, r)
	return ValidateRows(reg, b.Done())
}

func whenOn(ps []Problem, field string) bool {
	for _, p := range ps {
		if p.Code == "E-WHEN" && p.Field == field {
			return true
		}
	}
	return false
}

func TestOptionWhenRefusesAValueWhereItsConditionFails(t *testing.T) {
	// six needs family=ipv6: refused on ipv4 and on the default (both); ipv6 is the control.
	for _, fam := range []string{"ipv4", ""} {
		f := map[string]any{"mode": "six"}
		if fam != "" {
			f["family"] = fam
		}
		if ps := optionProblemsFor(t, f); !whenOn(ps, "mode") {
			t.Errorf("mode=six with family %q: not refused: %v", fam, ps)
		}
	}
	if ps := optionProblemsFor(t, map[string]any{"mode": "six", "family": "ipv6"}); whenOn(ps, "mode") {
		t.Errorf("mode=six with family=ipv6 refused (the control): %v", ps)
	}
	// Another value of the field has no condition (the control).
	if ps := optionProblemsFor(t, map[string]any{"mode": "plain", "family": "ipv4"}); whenOn(ps, "mode") {
		t.Errorf("mode=plain refused: %v", ps)
	}
	// In a list, item by item.
	if ps := optionProblemsFor(t, map[string]any{"modes": []any{"plain", "six"}, "family": "ipv4"}); !whenOn(ps, "modes") {
		t.Errorf("modes with six on ipv4 not refused: %v", ps)
	}
	if ps := optionProblemsFor(t, map[string]any{"modes": []any{"plain"}, "family": "ipv4"}); whenOn(ps, "modes") {
		t.Errorf("modes without six refused (the control): %v", ps)
	}
	// An Own condition is the object's Validate's to refuse, not the general check's.
	if ps := optionProblemsFor(t, map[string]any{"mode": "own", "family": "ipv6"}); whenOn(ps, "mode") {
		t.Errorf("an Own value condition was refused by the general check: %v", ps)
	}
}

func TestOptionWhenIsServedAndChecked(t *testing.T) {
	reg, err := NewRegistry([]*Object{optionObject()})
	if err != nil {
		t.Fatal(err)
	}
	var got string
	for _, m := range reg.Meta() {
		for _, f := range m.Fields {
			if f.Name == "mode" {
				b, _ := json.Marshal(f.ValueWhen)
				got = string(b)
			}
		}
	}
	if !strings.Contains(got, `"six":[{"field":"family","is":["ipv6"]}]`) || !strings.Contains(got, `"own":[{"field":"family","is":["ipv4"]}]`) || strings.Contains(got, "plain") {
		t.Errorf("value-when served as %s", got)
	}
	// A condition naming a value the field does not have, or the field itself, is a mistake in the declaration.
	bad := optionObject()
	bad.Fields[1].OptionWhen = append(bad.Fields[1].OptionWhen, OptionWhen{Value: "seven", When: When{Field: "family", Is: []any{"ipv6"}}})
	if _, err := NewRegistry([]*Object{bad}); err == nil || !strings.Contains(err.Error(), "seven") {
		t.Errorf("an unknown value was taken: %v", err)
	}
	self := optionObject()
	self.Fields[1].OptionWhen = []OptionWhen{{Value: "six", When: When{Field: "mode", Is: []any{"plain"}}}}
	if _, err := NewRegistry([]*Object{self}); err == nil {
		t.Error("a condition on the field itself was taken")
	}
	// The control: the object as declared is taken.
	if _, err := NewRegistry([]*Object{optionObject()}); err != nil {
		t.Errorf("the declared object was refused: %v", err)
	}
}
