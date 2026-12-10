package schema

import "strings"

// Every type's Meta is its own description, the field's example, and for text its rule and where a
// form offers choices from (A-3464). The type's own part is meta; the example is added here, in one
// place, so a type can't leave it out.
//
// A secret has no example.

// exampleText is a type's example as text, the way a form shows it: a string as itself, a list as
// its items joined by commas, and anything else as its canonical JSON.
func exampleText(t Type) string {
	return valueText(t.Example())
}

func valueText(v Value) string {
	if items := v.Items(); items != nil {
		parts := make([]string, len(items))
		for i, it := range items {
			parts[i] = valueText(it)
		}
		return strings.Join(parts, ",")
	}
	if s := v.Str(); s != "" || v.String() == `""` {
		return s
	}
	return v.String()
}

func (t IntType) Meta() TypeMeta       { m := t.meta(); m.Example = exampleText(t); return m }
func (t BoolType) Meta() TypeMeta      { m := t.meta(); m.Example = exampleText(t); return m }
func (t StringType) Meta() TypeMeta    { m := t.meta(); m.Example = exampleText(t); return m }
func (t LabelType) Meta() TypeMeta     { m := t.meta(); m.Example = exampleText(t); return m }
func (t EnumType) Meta() TypeMeta      { m := t.meta(); m.Example = exampleText(t); return m }
func (t DurationType) Meta() TypeMeta  { m := t.meta(); m.Example = exampleText(t); return m }
func (t SizeType) Meta() TypeMeta      { m := t.meta(); m.Example = exampleText(t); return m }
func (t RateType) Meta() TypeMeta      { m := t.meta(); m.Example = exampleText(t); return m }
func (t IPType) Meta() TypeMeta        { m := t.meta(); m.Example = exampleText(t); return m }
func (t PrefixType) Meta() TypeMeta    { m := t.meta(); m.Example = exampleText(t); return m }
func (t RangeType) Meta() TypeMeta     { m := t.meta(); m.Example = exampleText(t); return m }
func (t EndpointType) Meta() TypeMeta  { m := t.meta(); m.Example = exampleText(t); return m }
func (t RefType) Meta() TypeMeta       { m := t.meta(); m.Example = exampleText(t); return m }
func (t ListType) Meta() TypeMeta      { m := t.meta(); m.Example = exampleText(t); return m }
func (t SecretType) Meta() TypeMeta    { return t.meta() }
func (t OrType) Meta() TypeMeta        { m := t.meta(); m.Example = exampleText(t); return m }
func (t MACType) Meta() TypeMeta       { m := t.meta(); m.Example = exampleText(t); return m }
func (t HostType) Meta() TypeMeta      { m := t.meta(); m.Example = exampleText(t); return m }
func (t GatewayType) Meta() TypeMeta   { m := t.meta(); m.Example = exampleText(t); return m }
func (t AddrMatchType) Meta() TypeMeta { m := t.meta(); m.Example = exampleText(t); return m }
func (t NATTargetType) Meta() TypeMeta { m := t.meta(); m.Example = exampleText(t); return m }
func (t GaugeType) Meta() TypeMeta     { m := t.meta(); m.Example = exampleText(t); return m }
func (t CounterType) Meta() TypeMeta   { m := t.meta(); m.Example = exampleText(t); return m }
func (t IDType) Meta() TypeMeta        { m := t.meta(); m.Example = exampleText(t); return m }
func (t TimespanType) Meta() TypeMeta  { m := t.meta(); m.Example = exampleText(t); return m }
func (t TimeType) Meta() TypeMeta      { m := t.meta(); m.Example = exampleText(t); return m }
func (t StateType) Meta() TypeMeta     { m := t.meta(); m.Example = exampleText(t); return m }
func (t JSONType) Meta() TypeMeta      { m := t.meta(); m.Example = exampleText(t); return m }
func (t RecordType) Meta() TypeMeta    { return t.meta() }
