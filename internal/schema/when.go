package schema

import "fmt"

// WhenIs gives the named fields of an object declaration the condition that another field is one of
// the values, so a setting that only means something for one type or mode says so as data, and a row
// that sets it where it does not apply is refused. A field that already has a condition gets this one
// as a further condition that must also hold. It is for a declaration's own package to call from init:
// an unknown name is a mistake in the declaration and panics, so a test run finds it.
func WhenIs(o *Object, field string, is []any, names ...string) {
	addWhen(o, When{Field: field, Is: is}, names)
}

// WhenIsNot is WhenIs for a field that applies to every value but the ones given.
func WhenIsNot(o *Object, field string, isNot []any, names ...string) {
	addWhen(o, When{Field: field, IsNot: isNot}, names)
}

// WhenIsOwn is WhenIs for a condition the object's Validate already refuses with its own code.
func WhenIsOwn(o *Object, field string, is []any, names ...string) {
	addWhen(o, When{Field: field, Is: is, Own: true}, names)
}

func addWhen(o *Object, w When, names []string) {
	for _, n := range names {
		var f *Field
		for i := range o.Fields {
			if o.Fields[i].Name == n {
				f = &o.Fields[i]
			}
		}
		if f == nil {
			panic(fmt.Sprintf("schema: %s: a condition names the field %s, which it does not have", o.Path, n))
		}
		if f.When == nil {
			c := w
			f.When = &c
		} else {
			f.WhenAll = append(f.WhenAll, w)
		}
	}
}

// WhenIsNotOwn is WhenIsNot for a condition the object's Validate already refuses with its own code.
func WhenIsNotOwn(o *Object, field string, isNot []any, names ...string) {
	addWhen(o, When{Field: field, IsNot: isNot, Own: true}, names)
}

// OptionWhenIs limits values of the named enum field to rows where another field is one of is: the form
// offers them disabled elsewhere, and a row that sets one anyway is refused (E-WHEN) (A-4500).
func OptionWhenIs(o *Object, name, condField string, is []any, values ...string) {
	addOptionWhen(o, name, When{Field: condField, Is: is}, values)
}

// OptionWhenIsOwn is OptionWhenIs for a condition the object's Validate already refuses with its own code.
func OptionWhenIsOwn(o *Object, name, condField string, is []any, values ...string) {
	addOptionWhen(o, name, When{Field: condField, Is: is, Own: true}, values)
}

// OptionWhenIsNotOwn is OptionWhenIsOwn for values allowed on every value of the other field but the ones given.
func OptionWhenIsNotOwn(o *Object, name, condField string, isNot []any, values ...string) {
	addOptionWhen(o, name, When{Field: condField, IsNot: isNot, Own: true}, values)
}

// ShowWhenIs gives the named fields a condition for showing them only: the field does nothing where it fails,
// so a form hides it and a list shows a blank, but a row that sets it anyway is taken (A-4544).
func ShowWhenIs(o *Object, field string, is []any, names ...string) {
	for _, n := range names {
		f := o.Field(n)
		if f == nil {
			panic(fmt.Sprintf("schema: %s: a show condition names the field %s, which it does not have", o.Path, n))
		}
		f.ShowWhen = append(f.ShowWhen, When{Field: field, Is: is})
	}
}

func addOptionWhen(o *Object, name string, w When, values []string) {
	for i := range o.Fields {
		if o.Fields[i].Name == name {
			for _, v := range values {
				o.Fields[i].OptionWhen = append(o.Fields[i].OptionWhen, OptionWhen{Value: v, When: w})
			}
			return
		}
	}
	panic(fmt.Sprintf("schema: %s: a value condition names the field %s, which it does not have", o.Path, name))
}
