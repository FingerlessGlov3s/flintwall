package schema

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The types a status field is declared with (A-3462). Status keeps using Type, so StatusField and
// StatusMeta do not change: a unit or a list of tones travels in the type's TypeMeta, and a client
// can format, sort and colour a value from the type alone.
//
// A typed value that is not known, or does not apply, is left out of the status map. It is never
// "", 0 standing for "none", or "-".

// StatusUnits is the closed list of units a gauge, counter or timespan may name. A new unit is a
// reviewed change to this list.
var StatusUnits = []string{
	"bytes", "bits", "packets", "bit/s", "byte/s", "packet/s", "s", "ms", "us",
	"percent", "count", "count/s", "count/min", "celsius", "rpm", "volt", "watt", "hz",
	// ratio is one amount over another, written with an x: a dataset's compression, 1.31x (A-4664).
	"ratio",
	// bytes-whole is a size that is never scaled: an MTU, an MSS, a frame or packet size, which people say as 1500 or
	// 9000, never 1.46 KiB (A-4880).
	"bytes-whole",
}

// Tone says how a client colours a state value.
type Tone string

// The tones. Off is a row turned off on purpose; Unknown is "can't be read".
const (
	ToneOK      Tone = "ok"
	ToneInfo    Tone = "info"
	ToneWarning Tone = "warning"
	ToneError   Tone = "error"
	ToneOff     Tone = "off"
	ToneUnknown Tone = "unknown"
)

// Tones lists every tone.
var Tones = []Tone{ToneOK, ToneInfo, ToneWarning, ToneError, ToneOff, ToneUnknown}

// StateValue is one word a State may take, and its tone.
type StateValue struct {
	Value string `json:"value"`
	Tone  Tone   `json:"tone"`
}

// Unlimited is the word a timespan that may have no end holds in place of a number.
const Unlimited = "unlimited"

// GaugeType is a current amount: memory in use, sessions now, a rate, a temperature.
type GaugeType struct {
	Unit   string
	Digits int // fraction digits a value may carry; 0 is whole numbers only
}

// Gauge returns a gauge type in unit.
func Gauge(unit string) GaugeType { return GaugeType{Unit: unit} }

// Places returns a copy of t whose values may carry up to n fraction digits.
func (t GaugeType) Places(n int) GaugeType { t.Digits = n; return t }

func (GaugeType) Kind() string { return "gauge" }
func (GaugeType) sealed()      {}
func (t GaugeType) Normalize(in any) (Value, error) {
	if err := checkGauge(t, in); err != nil {
		return Value{}, err
	}
	n, _ := statusInt(in)
	return intValue(n), nil
}
func (t GaugeType) meta() TypeMeta { return TypeMeta{Kind: "gauge", Unit: t.Unit, Places: t.Digits} }
func (GaugeType) Example() Value   { return intValue(1) }

// IDType is a whole number that names something: a session id, a process id, a user id, a subnet
// number, a tunnel id. It is shown as the number it is, sorted and compared as a number, and never
// summed, averaged or drawn as an amount (R8-RUNNING-ID-1, A-4031).
type IDType struct{}

// ID is the type of a number that names something rather than counts it.
var ID = IDType{}

func (IDType) Kind() string { return "id" }
func (IDType) sealed()      {}
func (IDType) Normalize(in any) (Value, error) {
	n, ok := statusInt(in)
	if !ok || n < 0 {
		return Value{}, errors.New("must be a whole number, 0 or more")
	}
	return intValue(n), nil
}
func (IDType) meta() TypeMeta { return TypeMeta{Kind: "id"} }
func (IDType) Example() Value { return intValue(7) }

// CounterType is a running total since a reset: bytes, packets, drops, errors.
type CounterType struct{ Unit string }

// Counter returns a counter type in unit.
func Counter(unit string) CounterType { return CounterType{Unit: unit} }

func (CounterType) Kind() string { return "counter" }
func (CounterType) sealed()      {}
func (t CounterType) Normalize(in any) (Value, error) {
	n, ok := statusInt(in)
	if !ok || n < 0 {
		return Value{}, errors.New("must be a whole number, 0 or more")
	}
	return intValue(n), nil
}
func (t CounterType) meta() TypeMeta { return TypeMeta{Kind: "counter", Unit: t.Unit} }
func (CounterType) Example() Value   { return intValue(1) }

// TimespanType is a length of time: uptime, age, time left, a lifetime, an interval.
type TimespanType struct {
	Unit      string // "s" or "ms"
	Unlimited bool
}

// Timespan returns a timespan type counted in unit, "s" or "ms".
func Timespan(unit string) TimespanType { return TimespanType{Unit: unit} }

// OrUnlimited returns a copy of t that may also say unlimited, where the backend can say "no end".
func (t TimespanType) OrUnlimited() TimespanType { t.Unlimited = true; return t }

func (TimespanType) Kind() string { return "timespan" }
func (TimespanType) sealed()      {}
func (t TimespanType) Normalize(in any) (Value, error) {
	if s, ok := in.(string); ok && t.Unlimited && s == Unlimited {
		return strValue(s), nil
	}
	n, ok := statusInt(in)
	if !ok || n < 0 {
		return Value{}, errors.New("must be a whole length of time, 0 or more")
	}
	return intValue(n), nil
}
func (t TimespanType) meta() TypeMeta {
	m := TypeMeta{Kind: "timespan", Unit: t.Unit}
	if t.Unlimited {
		m.Values = []string{Unlimited}
	}
	return m
}
func (TimespanType) Example() Value { return intValue(90) }

// TimeType is when something happened or will: RFC 3339 in UTC with Z, whole seconds.
type TimeType struct{ Millis bool }

// Time is the instant type, to the second.
var Time = TimeType{}

// TimeMillis is the instant type, to the millisecond, where a field is declared so.
var TimeMillis = TimeType{Millis: true}

func (TimeType) Kind() string { return "time" }
func (TimeType) sealed()      {}
func (t TimeType) Normalize(in any) (Value, error) {
	s, ok := in.(string)
	if !ok || checkTime(t, s) != nil {
		return Value{}, errors.New("must be a time such as 2026-11-24T10:00:00Z")
	}
	return strValue(s), nil
}
func (t TimeType) meta() TypeMeta {
	if t.Millis {
		return TypeMeta{Kind: "time", Precision: "ms"}
	}
	return TypeMeta{Kind: "time", Precision: "s"}
}
func (t TimeType) Example() Value {
	if t.Millis {
		return strValue("2026-11-24T10:00:00.123Z")
	}
	return strValue("2026-11-24T10:00:00Z")
}

// FormatTime writes an instant in the form a time field holds: UTC, whole seconds.
func FormatTime(t time.Time) string { return t.UTC().Truncate(time.Second).Format(time.RFC3339) }

// FormatTimeMillis writes an instant in the form a TimeMillis field holds.
func FormatTimeMillis(t time.Time) string {
	return t.UTC().Truncate(time.Millisecond).Format("2006-01-02T15:04:05.000Z07:00")
}

// StateType is one of a fixed set of words, each with a tone.
type StateType struct {
	States []StateValue
	// Detail says a value may be one of the words followed by free text, as in "failed: no route" or
	// "waiting for its first fetch": the word carries the tone, and the rest is the producer's own.
	Detail bool
}

// StateWords returns a state type from a list of words and their tones, "running=ok,stopped=off": each
// word is followed by = and one of ok, info, warning, error, off or unknown. It panics on a tone it does
// not know, so a bad declaration fails at start-up and in every test.
func StateWords(spec string) StateType {
	var out []StateValue
	for _, part := range strings.Split(spec, ",") {
		w, tone, ok := strings.Cut(part, "=")
		if !ok || !slices.Contains(Tones, Tone(tone)) || w == "" {
			panic("schema.StateWords: bad state " + part)
		}
		out = append(out, StateValue{Value: w, Tone: Tone(tone)})
	}
	return StateType{States: out}
}

// Detailed returns a copy of t whose values may carry free text after the word.
func (t StateType) Detailed() StateType { t.Detail = true; return t }

// State returns a state type taking the given words.
func State(states ...StateValue) StateType { return StateType{States: states} }

func (StateType) Kind() string { return "state" }
func (StateType) sealed()      {}
func (t StateType) Normalize(in any) (Value, error) {
	s, ok := in.(string)
	if !ok || !t.accepts(s) {
		return Value{}, errors.New("must be one of the declared states")
	}
	return strValue(s), nil
}
func (t StateType) has(s string) bool {
	return slices.ContainsFunc(t.States, func(v StateValue) bool { return v.Value == s })
}
// accepts says s is one of the words, or with Detail a word followed by a space, a colon, a comma or a bracket and more text.
func (t StateType) accepts(s string) bool {
	if t.has(s) {
		return true
	}
	if !t.Detail {
		return false
	}
	for _, v := range t.States {
		if rest, ok := strings.CutPrefix(s, v.Value); ok && rest != "" && strings.ContainsRune(" :,(;", rune(rest[0])) {
			return true
		}
	}
	return false
}

func (t StateType) meta() TypeMeta {
	m := TypeMeta{Kind: "state", States: slices.Clone(t.States), Detail: t.Detail}
	for _, s := range t.States {
		m.Values = append(m.Values, s.Value)
	}
	return m
}
func (t StateType) Example() Value { return strValue(t.States[0].Value) }

// TextTable marks a list of strings as lines of a sub-table held as text, which a client shows in a
// monospace box rather than as chips (A-3494).
func TextTable(maxLen int) ListType {
	return ListType{Elem: String(512), MaxLen: maxLen, Format: "lines"}
}

// untrustedType wraps a status type whose text came from outside the box.
type untrustedType struct{ Type }

// FromNetwork marks a status type's values as text that came from outside the box: a neighbour, a
// DHCP client, a PPP server, a container, a feed. The core sends what was received, marked; a
// client strips what could mislead before it shows the text.
func FromNetwork(t Type) Type { return untrustedType{t} }

func (u untrustedType) Meta() TypeMeta {
	m := u.Type.Meta()
	m.Untrusted = true
	return m
}

// statusInt reads a whole number from any shape a producer or a decoded reply holds one in.
func statusInt(in any) (int64, bool) {
	switch n := in.(type) {
	case int:
		return int64(n), true
	case int8:
		return int64(n), true
	case int16:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case uint:
		return int64(n), n <= math.MaxInt64
	case uint8:
		return int64(n), true
	case uint16:
		return int64(n), true
	case uint32:
		return int64(n), true
	case uint64:
		return int64(n), n <= math.MaxInt64
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case float64:
		if n == math.Trunc(n) && math.Abs(n) < 1<<53 {
			return int64(n), true
		}
	case float32:
		f := float64(n)
		if f == math.Trunc(f) && math.Abs(f) < 1<<24 {
			return int64(f), true
		}
	}
	return 0, false
}

func statusFloat(in any) (float64, bool) {
	switch n := in.(type) {
	case float64:
		return n, !math.IsNaN(n) && !math.IsInf(n, 0)
	case float32:
		f := float64(n)
		return f, !math.IsNaN(f) && !math.IsInf(f, 0)
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

func checkGauge(t GaugeType, in any) error {
	if _, ok := statusInt(in); ok {
		return nil
	}
	if t.Digits > 0 {
		if f, ok := statusFloat(in); ok {
			scale := math.Pow(10, float64(t.Digits))
			if math.Abs(f*scale-math.Round(f*scale)) < 1e-6*math.Max(1, math.Abs(f*scale)) {
				return nil
			}
			return fmt.Errorf("has more than %d fraction digits", t.Digits)
		}
	}
	return errors.New("must be a whole number")
}

func checkTime(t TimeType, s string) error {
	p, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return errors.New("not an RFC 3339 time")
	}
	want := FormatTime(p)
	if t.Millis {
		want = FormatTimeMillis(p)
	}
	if s != want {
		return errors.New("not the canonical form: UTC with Z and the declared precision")
	}
	return nil
}

// CheckStatusValue says whether v, a JSON-shaped value from a subsystem, fits the declared type t:
// the kind, a state word in its list, a time that parses and is canonical, an address in its one
// form, the elements of a list. A JSON null never fits. Units are not checked. The error never
// quotes the value, which may be text from the network.
func CheckStatusValue(t Type, v any) error {
	if v == nil {
		return errors.New("is null")
	}
	if u, ok := t.(untrustedType); ok {
		return CheckStatusValue(u.Type, v)
	}
	switch tt := t.(type) {
	case GaugeType:
		return checkGauge(tt, v)
	case CounterType, IDType:
		if n, ok := statusInt(v); !ok || n < 0 {
			return errors.New("is not a whole number, 0 or more")
		}
	case TimespanType:
		if s, ok := v.(string); ok {
			if tt.Unlimited && s == Unlimited {
				return nil
			}
			return errors.New("is text where a length of time is declared")
		}
		if n, ok := statusInt(v); !ok || n < 0 {
			return errors.New("is not a whole length of time, 0 or more")
		}
	case TimeType:
		s, ok := v.(string)
		if !ok {
			return errors.New("is not text where a time is declared")
		}
		return checkTime(tt, s)
	case StateType:
		s, ok := v.(string)
		if !ok || !tt.accepts(s) {
			return errors.New("is not one of the declared states")
		}
	case BoolType:
		if _, ok := v.(bool); !ok {
			return errors.New("is not true or false")
		}
	case IntType, SizeType, RateType:
		if _, ok := statusInt(v); !ok {
			return errors.New("is not a whole number")
		}
	case EnumType:
		s, ok := v.(string)
		if !ok || !slices.Contains(tt.Values, s) {
			return errors.New("is not one of the declared words")
		}
	case IPType, PrefixType, MACType:
		s, ok := v.(string)
		if !ok {
			return errors.New("is not text where an address is declared")
		}
		n, err := t.Normalize(s)
		if err != nil || n.Str() != s {
			return errors.New("is not an address in its one canonical form")
		}
	case ListType:
		var elems []any
		switch x := v.(type) {
		case []any:
			elems = x
		case []string:
			for _, e := range x {
				elems = append(elems, e)
			}
		case []map[string]any:
			for _, e := range x {
				elems = append(elems, e)
			}
		default:
			return errors.New("is not a list")
		}
		for i, e := range elems {
			if err := CheckStatusValue(tt.Elem, e); err != nil {
				return fmt.Errorf("element %d %w", i, err)
			}
		}
	case StringType:
		// Free text takes any scalar: a number or a yes in a text field is untyped, not wrong, until
		// the field is given a kind. A list, a map and null are none of them text.
		switch v.(type) {
		case string, bool, json.Number, float32, float64, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		default:
			return errors.New("is not text")
		}
	case LabelType, RefType, HostType, GatewayType, RangeType, EndpointType, AddrMatchType, NATTargetType, OrType, DurationType:
		if _, ok := v.(string); !ok {
			return errors.New("is not text")
		}
	case RecordType:
		m, ok := v.(map[string]any)
		if !ok {
			return errors.New("is not a record")
		}
		for k, x := range m {
			f, ok := tt.field(k)
			if !ok {
				return errors.New("has a part the record does not declare")
			}
			if err := CheckStatusValue(f.Type, x); err != nil {
				return fmt.Errorf("part %s %w", k, err)
			}
		}
	}
	return nil
}

// StatusKindIsLegacy says a status type is one of the untyped numbers the typed vocabulary replaces.
func StatusKindIsLegacy(t Type) bool {
	switch Unwrap(t).(type) {
	case IntType, SizeType, RateType:
		return true
	}
	return false
}

// Unwrap returns the type under a FromNetwork mark.
func Unwrap(t Type) Type {
	if u, ok := t.(untrustedType); ok {
		return u.Type
	}
	return t
}

// StatusUnitKnown says a unit is on the closed list.
func StatusUnitKnown(u string) bool { return slices.Contains(StatusUnits, u) }

// JSONType is a status value that is structured data rather than a scalar, such as a list of
// samples for a graph. Its only check is that it is present.
type JSONType struct{ MaxLen int }

// JSON returns a structured-data status type of about maxLen bytes encoded.
func JSON(maxLen int) JSONType { return JSONType{MaxLen: maxLen} }

func (JSONType) Kind() string { return "json" }
func (JSONType) sealed()      {}
func (JSONType) Normalize(in any) (Value, error) {
	return Value{}, errors.New("is reported by the system and can't be set")
}
func (JSONType) meta() TypeMeta { return TypeMeta{Kind: "json"} }
func (JSONType) Example() Value { return listValue(nil) }

// RecordType is one structured status value made of named parts, each with a status type of its own: a disk of
// the pool with its state and error counts, a dataset with its space, a core with its clock (A-4660). A list of
// records is a small table a client shows with named, typed columns. A part not known is left out of the record,
// as a field is left out of the status map.
type RecordType struct{ Fields []StatusField }

// Record returns a record type with the given parts, in the order a client shows them.
func Record(fields ...StatusField) RecordType { return RecordType{Fields: fields} }

func (RecordType) Kind() string { return "record" }
func (RecordType) sealed()      {}
func (RecordType) Normalize(in any) (Value, error) {
	return Value{}, errors.New("is reported by the system and can't be set")
}
func (t RecordType) meta() TypeMeta {
	m := TypeMeta{Kind: "record"}
	for _, f := range t.Fields {
		m.Fields = append(m.Fields, StatusMeta{Name: f.Name, Type: f.Type.Meta(), Help: f.Help})
	}
	return m
}
func (RecordType) Example() Value { return listValue(nil) }

// field is the part named n, if the record has one.
func (t RecordType) field(n string) (StatusField, bool) {
	for _, f := range t.Fields {
		if f.Name == n {
			return f, true
		}
	}
	return StatusField{}, false
}

// NormalizeStatusValue brings a value a producer still sends in its older text form to the form its
// declared type holds, so a status field can be typed before every producer is rewritten: a time in any
// common layout becomes RFC 3339 in UTC, a length of time written 4d2h or 1m30s becomes seconds, an
// address is made canonical, yes and no become a bool, and a number written as text becomes a number.
// A value that is empty, or says never or unknown, for a kind that has no such value is reported as
// absent (keep is false), because a typed value that is not known is left out. A value it cannot bring
// to the type is returned as it is, for CheckStatusValue to refuse.
func NormalizeStatusValue(t Type, v any) (out any, keep bool) {
	t = Unwrap(t)
	if _, isJSON := t.(JSONType); isJSON && isNil(v) {
		return nil, false
	}
	if s, ok := v.(string); ok {
		switch tt := t.(type) {
		case TimeType, TimespanType:
			// A length of time that may have no end says so with never: that is the unlimited
			// word, not a value that is not known.
			if ts, isSpan := tt.(TimespanType); isSpan && ts.Unlimited && strings.EqualFold(strings.TrimSpace(s), "never") {
				return Unlimited, true
			}
			switch strings.ToLower(strings.TrimSpace(s)) {
			case "", "never", "none", "unknown", "-", "n/a":
				return nil, false
			}
		case GaugeType, CounterType, IDType, IPType, PrefixType, MACType, BoolType:
			// A daemon that cannot read a value says unknown, and a zero address prints as invalid.
			switch strings.ToLower(strings.TrimSpace(s)) {
			case "", "unknown", "invalid ip", "invalid prefix":
				return nil, false
			}
		case StateType, EnumType:
			if strings.TrimSpace(s) == "" {
				return nil, false
			}
		}
	}
	switch tt := t.(type) {
	case TimeType:
		switch x := v.(type) {
		case time.Time:
			if x.IsZero() {
				return nil, false
			}
			return formatTimeAs(tt, x), true
		case string:
			if p, ok := parseLooseTime(x); ok {
				return formatTimeAs(tt, p), true
			}
		}
	case TimespanType:
		switch x := v.(type) {
		case time.Duration:
			return durationIn(tt, x), true
		case string:
			x = strings.TrimSpace(x)
			if tt.Unlimited && (x == Unlimited || strings.EqualFold(x, "never") || x == "forever" || x == "infinity" || x == "infinite") {
				return Unlimited, true
			}
			if n, err := strconv.ParseInt(x, 10, 64); err == nil {
				return n, true
			}
			if d, err := ParseDuration(x); err == nil {
				return durationIn(tt, d), true
			}
			if d, err := time.ParseDuration(x); err == nil {
				return durationIn(tt, d), true
			}
			if f, err := strconv.ParseFloat(x, 64); err == nil && f >= 0 && f < 1<<53 {
				return durationIn(tt, time.Duration(f*float64(time.Second))), true
			}
		}
	case GaugeType, CounterType, IDType:
		if s, ok := v.(string); ok {
			s = strings.TrimSpace(s)
			if n, err := strconv.ParseInt(s, 10, 64); err == nil {
				return n, true
			}
			// A count with its unit, as a daemon prints it: 0 bytes.
			if num, unit, ok := strings.Cut(s, " "); ok && (unit == "bytes" || unit == "byte" || unit == "packets" || unit == "B") {
				if n, err := strconv.ParseInt(num, 10, 64); err == nil {
					return n, true
				}
			}
		}
	case BoolType:
		if s, ok := v.(string); ok {
			switch strings.ToLower(strings.TrimSpace(s)) {
			case "yes", "true", "on":
				return true, true
			case "no", "false", "off":
				return false, true
			}
		}
	case IPType, PrefixType, MACType:
		if s, ok := v.(string); ok {
			if n, err := t.Normalize(strings.TrimSpace(s)); err == nil {
				return n.Str(), true
			}
		}
	case RecordType:
		m, ok := v.(map[string]any)
		if !ok {
			return v, true
		}
		res := make(map[string]any, len(m))
		for k, x := range m {
			f, declared := tt.field(k)
			if !declared {
				res[k] = x // for CheckStatusValue to refuse
				continue
			}
			if nx, keepX := NormalizeStatusValue(f.Type, x); keepX && !isNil(nx) {
				res[k] = nx
			}
		}
		return res, true
	case ListType:
		var elems []any
		switch x := v.(type) {
		case []any:
			elems = x
		case []string:
			for _, e := range x {
				elems = append(elems, e)
			}
		case []map[string]any:
			for _, e := range x {
				elems = append(elems, e)
			}
		default:
			return v, true
		}
		res := make([]any, 0, len(elems))
		for _, e := range elems {
			if ne, keepE := NormalizeStatusValue(tt.Elem, e); keepE {
				res = append(res, ne)
			}
		}
		return res, true
	}
	return v, true
}

// NormalizeStatusValueOnly is NormalizeStatusValue's value, for a test that checks what the view hands on.
func NormalizeStatusValueOnly(t Type, v any) any {
	out, _ := NormalizeStatusValue(t, v)
	return out
}

func formatTimeAs(t TimeType, x time.Time) string {
	if t.Millis {
		return FormatTimeMillis(x)
	}
	return FormatTime(x)
}

func durationIn(t TimespanType, d time.Duration) int64 {
	if t.Unit == "ms" {
		return d.Milliseconds()
	}
	return int64(d / time.Second)
}

// parseLooseTime reads the layouts producers write a time in: RFC 3339 with any offset, the same with
// no zone, and the date and time with a space, which is read as the box's local time.
func parseLooseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if p, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return p, true
	}
	for _, layout := range []string{"2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05"} {
		if p, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return p, true
		}
	}
	for _, layout := range []string{"2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
		if p, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return p, true
		}
	}
	return time.Time{}, false
}

// isNil says v is nil, or a nil map or slice, which a JSON encoder writes as null.
func isNil(v any) bool {
	if v == nil {
		return true
	}
	switch r := reflect.ValueOf(v); r.Kind() {
	case reflect.Map, reflect.Slice, reflect.Pointer:
		return r.IsNil()
	}
	return false
}
