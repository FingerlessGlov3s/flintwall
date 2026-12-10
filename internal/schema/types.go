package schema

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Type checks and canonicalises one field's values. The set of types is closed:
// every consumer (CLI, UI, OpenAPI, catalogue check) needs to know them all, so a
// new one is a deliberate change here rather than something a config area invents.
//
// Errors from Normalize state the rule and never quote the input, because the
// input could be a secret typed into the wrong field.
type Type interface {
	Kind() string
	Normalize(in any) (Value, error)
	Meta() TypeMeta
	Example() Value
	sealed()
}

// TypeMeta is a type's description for generated surfaces.
type TypeMeta struct {
	Kind      string    `json:"kind"`
	Min       *int64    `json:"min,omitempty"`
	Max       *int64    `json:"max,omitempty"`
	MinText   string    `json:"min-text,omitempty"` // durations
	MaxText   string    `json:"max-text,omitempty"`
	MinLen    int       `json:"min-len,omitempty"`
	MaxLen    int       `json:"max-len,omitempty"`
	Pattern   string    `json:"pattern,omitempty"`
	Values    []string  `json:"values,omitempty"`
	Unit      string    `json:"unit,omitempty"`
	Family    string    `json:"family,omitempty"`
	AllowZone bool      `json:"allow-zone,omitempty"`
	AllowHost bool      `json:"allow-host,omitempty"`
	Ref       string    `json:"ref,omitempty"`
	Elem      *TypeMeta `json:"elem,omitempty"`
	Unique    bool      `json:"unique,omitempty"`
	// ValueHelp is an enum's help for each of its values, where the type has it (M8-2-ENUMHELP): a form
	// offers it beside the value, in place of the sentences of the field's help that name the value.
	ValueHelp map[string]string `json:"value-help,omitempty"`
	// The status kinds' description (A-3462) and the type description of A-3464.
	Places    int          `json:"places,omitempty"`
	States    []StateValue `json:"states,omitempty"`
	Precision string       `json:"precision,omitempty"`
	Format    string       `json:"format,omitempty"`
	Untrusted bool         `json:"untrusted,omitempty"`
	Detail    bool         `json:"detail,omitempty"`
	// Rule is the sentence that says what a pattern means, Example the field's placeholder in a form
	// as text, and Suggest where a form offers choices from.
	Rule    string      `json:"rule,omitempty"`
	Example string      `json:"example,omitempty"`
	Suggest *Suggestion `json:"suggest,omitempty"`
	// Offer is words a form offers for a text field that also takes others, such as protocols by name,
	// where a number is as good (A-4501).
	Offer []string `json:"offer,omitempty"`
	// OfferHelp says what an offered word is, for a word a reader could take for something else: the form
	// shows it beside the word.
	OfferHelp map[string]string `json:"offer-help,omitempty"`
	// Fields are a record's parts, each with its own status type (A-4660): a client shows one record as named
	// values and a list of them as a table with these columns.
	Fields []StatusMeta `json:"fields,omitempty"`
}

// Suggestion says where a form offers choices for a text field that names something else: the
// path of the object and the field of it that holds the names.
type Suggestion struct {
	Path  string `json:"path"`
	Field string `json:"field"`
	// Action, if set, is a read-only action of path whose answer's rows name more choices, such as the
	// built-in services (A-4501).
	Action string `json:"action,omitempty"`
}

func asInt(in any) (int64, error) {
	switch n := in.(type) {
	case int:
		return int64(n), nil
	case int64:
		return n, nil
	case json.Number:
		i, err := strconv.ParseInt(string(n), 10, 64)
		if err != nil {
			return 0, errors.New("must be a whole number")
		}
		return i, nil
	}
	return 0, errors.New("must be a whole number")
}

func asString(in any) (string, error) {
	if s, ok := in.(string); ok {
		return s, nil
	}
	return "", errors.New("must be a string")
}

// IntType is a bounded integer.
type IntType struct {
	Min, Max int64
	Unit     string
}

// Int returns an integer type, inclusive at both ends.
func Int(min, max int64) IntType { return IntType{Min: min, Max: max} }

// In returns a copy of t with a display unit.
func (t IntType) In(unit string) IntType { t.Unit = unit; return t }

func (IntType) Kind() string { return "int" }
func (IntType) sealed()      {}
func (t IntType) Normalize(in any) (Value, error) {
	n, err := asInt(in)
	if err != nil {
		return Value{}, err
	}
	if n < t.Min || n > t.Max {
		return Value{}, fmt.Errorf("must be between %d and %d", t.Min, t.Max)
	}
	return intValue(n), nil
}
func (t IntType) meta() TypeMeta {
	return TypeMeta{Kind: "int", Min: &t.Min, Max: &t.Max, Unit: t.Unit}
}
func (t IntType) Example() Value { return intValue(t.Min) }

// BoolType is yes or no: true or false in JSON.
type BoolType struct{}

// Bool is the boolean type.
var Bool = BoolType{}

func (BoolType) Kind() string { return "bool" }
func (BoolType) sealed()      {}
func (BoolType) Normalize(in any) (Value, error) {
	b, ok := in.(bool)
	if !ok {
		return Value{}, errors.New("must be true or false")
	}
	return boolValue(b), nil
}
func (BoolType) meta() TypeMeta { return TypeMeta{Kind: "bool"} }
func (BoolType) Example() Value { return boolValue(true) }

// StringType is a single line of text. Control characters are always refused:
// these strings reach terminals and log lines.
type StringType struct {
	MaxLen  int
	Pattern *regexp.Regexp
	Rule    string // what Pattern means, in words
	// Canon, if set, checks the text and returns its one stored form, such as a public key
	// without its comment. Its error must not quote the value.
	Canon func(string) (string, error)
	// Sample is an example that passes Canon, for generated docs and tests.
	Sample string
	// Multiline allows line breaks and tabs, for text such as a login banner.
	Multiline bool
	// Suggest says where a form offers choices from, for a name that points at another object's.
	Suggest *Suggestion
	// Offer is words a form offers beside whatever else the pattern takes (A-4501).
	Offer []string
	// OfferHelp says what some of the offered words are (a registry check refuses a word not offered).
	OfferHelp map[string]string
	// Format names a control a form draws for text of a known kind: "timezone" is a time zone name, chosen by
	// city, country, abbreviation or name. It changes no check: Pattern and Canon still decide what is accepted.
	Format string
}

// AsTimezone returns a copy of t whose form offers a picker for time zone names.
func (t StringType) AsTimezone() StringType {
	t.Format = "timezone"
	return t
}

// OfferingHelp returns a copy of t with help for some of the words it offers.
func (t StringType) OfferingHelp(help map[string]string) StringType {
	t.OfferHelp = help
	return t
}

// Offering returns a copy of t whose form offers these words, and still takes anything else the type takes.
func (t StringType) Offering(words ...string) StringType {
	t.Offer = slices.Clone(words)
	return t
}

// SuggestingWith is Suggesting, with a read-only action of path whose rows name more choices.
func (t StringType) SuggestingWith(path, field, action string) StringType {
	t.Suggest = &Suggestion{Path: path, Field: field, Action: action}
	return t
}

// Suggesting returns a copy of t whose form offers the names in path's field.
func (t StringType) Suggesting(path, field string) StringType {
	t.Suggest = &Suggestion{Path: path, Field: field}
	return t
}

// Text returns a string type of up to maxLen bytes that may hold line breaks and tabs.
func Text(maxLen int) StringType { return StringType{MaxLen: maxLen, Multiline: true} }

// WithSample returns a copy of t whose example is sample, which the type must take (a registry test checks).
func (t StringType) WithSample(sample string) StringType { t.Sample = sample; return t }

// Canonical returns a string type whose values are checked and rewritten by canon.
func Canonical(maxLen int, canon func(string) (string, error)) StringType {
	return StringType{MaxLen: maxLen, Canon: canon}
}

// String returns a string type with a maximum length in bytes.
func String(maxLen int) StringType { return StringType{MaxLen: maxLen} }

// Matching returns a string type that must also match pattern, with rule saying
// what that means for someone who got it wrong.
func Matching(maxLen int, pattern, rule string) StringType {
	return StringType{MaxLen: maxLen, Pattern: regexp.MustCompile(pattern), Rule: rule}
}

func (StringType) Kind() string { return "string" }
func (StringType) sealed()      {}
func (t StringType) Normalize(in any) (Value, error) {
	s, err := asString(in)
	if err != nil {
		return Value{}, err
	}
	if len(s) > t.MaxLen {
		return Value{}, fmt.Errorf("must be at most %d bytes", t.MaxLen)
	}
	for _, r := range s {
		if t.Multiline && (r == '\n' || r == '\t') {
			continue
		}
		if isControlRune(r) {
			return Value{}, errors.New("must not contain control characters")
		}
	}
	if !utf8.ValidString(s) {
		return Value{}, errors.New("must be valid UTF-8")
	}
	if t.Pattern != nil && !t.Pattern.MatchString(s) {
		return Value{}, errors.New(t.Rule)
	}
	if t.Canon != nil {
		if s, err = t.Canon(s); err != nil {
			return Value{}, err
		}
	}
	return strValue(s), nil
}
func (t StringType) meta() TypeMeta {
	m := TypeMeta{Kind: "string", MaxLen: t.MaxLen, Rule: t.Rule, Suggest: t.Suggest, Offer: t.Offer, OfferHelp: t.OfferHelp, Format: t.Format}
	if t.Pattern != nil {
		m.Pattern = t.Pattern.String()
	}
	return m
}
func (t StringType) Example() Value {
	if t.Sample != "" {
		return strValue(t.Sample)
	}
	return strValue("example")
}

// LabelType is a DNS label.
type LabelType struct{}

// Label is the DNS label type: 1 to 63 letters, digits and hyphens, with no
// hyphen at either end.
var Label = LabelType{}

func (LabelType) Kind() string { return "label" }
func (LabelType) sealed()      {}
func (LabelType) Normalize(in any) (Value, error) {
	s, err := asString(in)
	if err != nil {
		return Value{}, err
	}
	if !validLabel(s) {
		return Value{}, errors.New("must be a DNS label: 1 to 63 letters, digits and hyphens, not starting or ending with a hyphen")
	}
	return strValue(s), nil
}
func (LabelType) meta() TypeMeta { return TypeMeta{Kind: "label", MinLen: 1, MaxLen: 63} }
func (LabelType) Example() Value { return strValue("example") }

func validLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// EnumType is one of a fixed set of words.
type EnumType struct {
	Values []string
	// Aliases maps another accepted word to the value stored.
	Aliases map[string]string
	// Help says what each value does, in a sentence or two, by value. It need not name every value, but
	// every key must be one (a registry check refuses a misspelt one).
	Help map[string]string
}

// Described returns a copy of t with help for its values.
func (t EnumType) Described(help map[string]string) EnumType { t.Help = help; return t }

// CheckValueHelp refuses an enum's help for a word that is not one of its values, or an empty text, in t and
// in the element of a list or an or-type.
func CheckValueHelp(t Type) error {
	switch x := t.(type) {
	case EnumType:
		for _, k := range slices.Sorted(maps.Keys(x.Help)) {
			if !slices.Contains(x.Values, k) {
				return fmt.Errorf("value help for %q, which is not one of the values", k)
			}
			if strings.TrimSpace(x.Help[k]) == "" {
				return fmt.Errorf("value help for %q is empty", k)
			}
		}
	case StringType:
		for _, k := range slices.Sorted(maps.Keys(x.OfferHelp)) {
			if !slices.Contains(x.Offer, k) {
				return fmt.Errorf("offer help for %q, which is not an offered word", k)
			}
			if strings.TrimSpace(x.OfferHelp[k]) == "" {
				return fmt.Errorf("offer help for %q is empty", k)
			}
		}
	case ListType:
		return CheckValueHelp(x.Elem)
	case OrType:
		return CheckValueHelp(x.Elem)
	}
	return nil
}

// Enum returns an enumerated type.
func Enum(values ...string) EnumType { return EnumType{Values: values} }

func (EnumType) Kind() string { return "enum" }
func (EnumType) sealed()      {}

// maxListedValues is how many values an enum's error lists before it only counts them.
const maxListedValues = 24

func (t EnumType) Normalize(in any) (Value, error) {
	s, err := asString(in)
	if err != nil {
		return Value{}, err
	}
	if v, ok := t.Aliases[s]; ok {
		s = v
	}
	if !slices.Contains(t.Values, s) {
		if len(t.Values) > maxListedValues {
			// A list this long hides the one wrong value in it, so say how many there are and which is nearest.
			// The input is never quoted: it could be a secret typed into the wrong field.
			if near := nearestValue(s, t.Values); near != "" {
				return Value{}, fmt.Errorf("that is none of the %d values this takes; the nearest is %s", len(t.Values), near)
			}
			return Value{}, fmt.Errorf("that is none of the %d values this takes", len(t.Values))
		}
		return Value{}, fmt.Errorf("must be one of %s", strings.Join(t.Values, ", "))
	}
	return strValue(s), nil
}
func (t EnumType) meta() TypeMeta {
	return TypeMeta{Kind: "enum", Values: t.Values, ValueHelp: t.Help}
}
func (t EnumType) Example() Value { return strValue(t.Values[0]) }

// DurationType is a length of time, stored canonically as text like "1h30m", so
// 90m and 1h30m are one value and a re-save of either isn't a change.
type DurationType struct{ Min, Max time.Duration }

// Duration returns a duration type, inclusive at both ends.
func Duration(min, max time.Duration) DurationType { return DurationType{Min: min, Max: max} }

func (DurationType) Kind() string { return "duration" }
func (DurationType) sealed()      {}
func (t DurationType) Normalize(in any) (Value, error) {
	s, err := asString(in)
	if err != nil {
		return Value{}, errors.New("must be a duration such as 30s, 5m or 1d")
	}
	d, err := ParseDuration(s)
	if err != nil {
		return Value{}, errors.New("must be a duration such as 30s, 5m or 1d")
	}
	if d < t.Min || d > t.Max {
		return Value{}, fmt.Errorf("must be between %s and %s", FormatDuration(t.Min), FormatDuration(t.Max))
	}
	return strValue(FormatDuration(d)), nil
}
func (t DurationType) meta() TypeMeta {
	return TypeMeta{Kind: "duration", MinText: FormatDuration(t.Min), MaxText: FormatDuration(t.Max)}
}
func (t DurationType) Example() Value { return strValue(FormatDuration(t.Min)) }

var durationUnits = []struct {
	suffix string
	d      time.Duration
}{
	{"d", 24 * time.Hour},
	{"h", time.Hour},
	{"m", time.Minute},
	{"s", time.Second},
	{"ms", time.Millisecond},
}

// ParseDuration reads durations written like 5m, 1h30m or 7d.
func ParseDuration(s string) (time.Duration, error) {
	bad := errors.New("not a duration")
	if s == "" {
		return 0, bad
	}
	if s == "0" {
		return 0, nil
	}
	var total time.Duration
	for rest := s; rest != ""; {
		i := 0
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		if i == 0 {
			return 0, bad
		}
		n, err := strconv.ParseInt(rest[:i], 10, 64)
		if err != nil {
			return 0, bad
		}
		rest = rest[i:]
		j := 0
		for j < len(rest) && rest[j] >= 'a' && rest[j] <= 'z' {
			j++
		}
		unit := rest[:j]
		rest = rest[j:]
		var scale time.Duration
		for _, u := range durationUnits {
			if u.suffix == unit {
				scale = u.d
			}
		}
		if scale == 0 || n > math.MaxInt64/int64(scale) {
			return 0, bad
		}
		if total > math.MaxInt64-time.Duration(n)*scale {
			return 0, bad
		}
		total += time.Duration(n) * scale
	}
	return total, nil
}

// FormatDuration writes the canonical form of a duration.
func FormatDuration(d time.Duration) string {
	if d == 0 {
		return "0s"
	}
	var b strings.Builder
	for _, u := range durationUnits {
		if n := d / u.d; n > 0 {
			b.WriteString(strconv.FormatInt(int64(n), 10))
			b.WriteString(u.suffix)
			d -= n * u.d
		}
	}
	return b.String()
}

// SizeType is a quantity of bytes, stored as an integer. Text forms use binary
// multiples: 64M is 67108864.
type SizeType struct{ Min, Max int64 }

// Size returns a size type, inclusive at both ends.
func Size(min, max int64) SizeType { return SizeType{Min: min, Max: max} }

func (SizeType) Kind() string { return "size" }
func (SizeType) sealed()      {}
func (t SizeType) Normalize(in any) (Value, error) {
	return scaled(in, t.Min, t.Max, 1024, "must be a size such as 1500, 64K or 10M")
}
func (t SizeType) meta() TypeMeta {
	return TypeMeta{Kind: "size", Min: &t.Min, Max: &t.Max, Unit: "bytes"}
}
func (t SizeType) Example() Value { return intValue(t.Min) }

// RateType is bits per second, stored as an integer. Text forms use decimal
// multiples, as line rates do: 890M is 890000000.
type RateType struct{ Min, Max int64 }

// Rate returns a rate type, inclusive at both ends.
func Rate(min, max int64) RateType { return RateType{Min: min, Max: max} }

func (RateType) Kind() string { return "rate" }
func (RateType) sealed()      {}
func (t RateType) Normalize(in any) (Value, error) {
	return scaled(in, t.Min, t.Max, 1000, "must be a rate such as 1000, 100k or 890M")
}
func (t RateType) meta() TypeMeta {
	return TypeMeta{Kind: "rate", Min: &t.Min, Max: &t.Max, Unit: "bit/s"}
}
func (t RateType) Example() Value { return intValue(t.Min) }

func scaled(in any, min, max, base int64, rule string) (Value, error) {
	var n int64
	if s, ok := in.(string); ok {
		s = strings.TrimSpace(s)
		mult := int64(1)
		if s != "" {
			switch s[len(s)-1] {
			case 'k', 'K':
				mult = base
			case 'm', 'M':
				mult = base * base
			case 'g', 'G':
				mult = base * base * base
			case 't', 'T':
				mult = base * base * base * base
			}
			if mult != 1 {
				s = s[:len(s)-1]
			}
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil || v < 0 || v > math.MaxInt64/mult {
			return Value{}, errors.New(rule)
		}
		n = v * mult
	} else {
		v, err := asInt(in)
		if err != nil {
			return Value{}, errors.New(rule)
		}
		n = v
	}
	if n < min || n > max {
		return Value{}, fmt.Errorf("must be between %d and %d", min, max)
	}
	return intValue(n), nil
}

// Addresses have one stored form, RFC 5952, whatever spelling came in, so
// 2001:DB8::1 and 2001:db8:0::1 are the same value: never a diff, never a merge
// conflict, and never two rows with the same key. An IPv4-mapped address stays
// mapped, as ::ffff:192.0.2.1, the form RFC 5952 section 5 recommends: it isn't
// folded into 192.0.2.1, because the family decides which ruleset and which socket
// it belongs to.

// IPType is a single address.
type IPType struct {
	Family string // "", "ipv4" or "ipv6"
	// AllowZone accepts a zone on a link-local address, as in fe80::1%eth0. Only a
	// next hop or peer on a named link means anything with one.
	AllowZone bool
}

// IP accepts either family, with no zone.
var IP = IPType{}

// LinkIP also accepts a zone on a link-local address.
var LinkIP = IPType{AllowZone: true}

func (IPType) Kind() string { return "ip" }
func (IPType) sealed()      {}
func (t IPType) Normalize(in any) (Value, error) {
	s, err := asString(in)
	if err != nil {
		return Value{}, err
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !familyMatches(t.Family, a) {
		return Value{}, errors.New("must be an " + familyWord(t.Family) + " address")
	}
	if err := checkZone(a, t.AllowZone); err != nil {
		return Value{}, err
	}
	return strValue(a.String()), nil
}
func (t IPType) meta() TypeMeta {
	return TypeMeta{Kind: "ip", Family: t.Family, AllowZone: t.AllowZone}
}
func (t IPType) Example() Value { return strValue(exampleAddr(t.Family)) }

func exampleAddr(family string) string {
	if family == "ipv4" {
		return "192.0.2.1"
	}
	return "2001:db8::1"
}

func checkZone(a netip.Addr, allow bool) error {
	if a.Zone() == "" {
		return nil
	}
	if !allow {
		return errors.New("must not have a zone: this address isn't tied to one link")
	}
	if !a.IsLinkLocalUnicast() {
		return errors.New("only a link-local address can have a zone")
	}
	// netip takes any text after the % as the zone, and the zone is written into daemon configs and
	// firewall rules: it is held to what an interface can be called, so the type carries nothing else.
	if _, err := IfName.Normalize(a.Zone()); err != nil {
		return errors.New("the zone must be an interface name: 1 to 15 letters, digits, dots, dashes and underscores, starting with a letter or digit")
	}
	return nil
}

// ValidZone says whether a zone is one an address type accepts: an interface name. A generator that
// has an address from somewhere other than a typed field asks this before it writes the zone out.
func ValidZone(z string) bool {
	_, err := IfName.Normalize(z)
	return err == nil
}

// PrefixType is an address and length. A network prefix must have no host bits
// set. An interface address keeps them, since they're the address. Neither has a
// zone: a prefix names addresses, not a link.
type PrefixType struct {
	Family    string
	AllowHost bool
	// AllowBare takes an address with no length, as a /32 or /128.
	AllowBare bool
}

// Prefix is a network prefix of either family, such as 2001:db8::/32.
var Prefix = PrefixType{}

// InterfaceAddress is an address and its network length, such as 2001:db8::1/64.
var InterfaceAddress = PrefixType{AllowHost: true}

func (PrefixType) Kind() string { return "prefix" }
func (PrefixType) sealed()      {}
func (t PrefixType) Normalize(in any) (Value, error) {
	s, err := asString(in)
	if err != nil {
		return Value{}, err
	}
	if a, err := netip.ParseAddr(s); t.AllowBare && err == nil && a.Zone() == "" {
		s = netip.PrefixFrom(a, a.BitLen()).String()
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || !familyMatches(t.Family, p.Addr()) {
		return Value{}, errors.New("must be an " + familyWord(t.Family) + " prefix with no zone, such as " + familyExample(t.Family, "192.0.2.0/24", "2001:db8::/32"))
	}
	if !t.AllowHost && p.Masked() != p {
		return Value{}, errors.New("must have no bits set beyond the prefix length")
	}
	return strValue(p.String()), nil
}
func (t PrefixType) meta() TypeMeta {
	return TypeMeta{Kind: "prefix", Family: t.Family, AllowHost: t.AllowHost}
}
func (t PrefixType) Example() Value {
	if t.Family == "ipv4" {
		if t.AllowHost {
			return strValue("192.0.2.1/24")
		}
		return strValue("192.0.2.0/24")
	}
	if t.AllowHost {
		return strValue("2001:db8::1/64")
	}
	return strValue("2001:db8::/32")
}

// RangeType is an inclusive range of addresses in one family, written first-last.
type RangeType struct{ Family string }

// Range is an address range of either family, such as 2001:db8::1-2001:db8::ff.
var Range = RangeType{}

func (RangeType) Kind() string { return "range" }
func (RangeType) sealed()      {}
func (t RangeType) Normalize(in any) (Value, error) {
	s, err := asString(in)
	if err != nil {
		return Value{}, err
	}
	bad := errors.New("must be an " + familyWord(t.Family) + " range with no zone, such as " + familyExample(t.Family, "192.0.2.1-192.0.2.9", "2001:db8::1-2001:db8::ff"))
	first, last, ok := strings.Cut(s, "-")
	if !ok {
		return Value{}, bad
	}
	a, err1 := netip.ParseAddr(first)
	b, err2 := netip.ParseAddr(last)
	if err1 != nil || err2 != nil || a.Zone() != "" || b.Zone() != "" ||
		!familyMatches(t.Family, a) || !familyMatches(t.Family, b) {
		return Value{}, bad
	}
	// Is4 is false for a mapped address, so a range can't quietly span a plain IPv4
	// address and an IPv6 one.
	if a.Is4() != b.Is4() {
		return Value{}, errors.New("both ends of a range must be the same family")
	}
	if b.Less(a) {
		return Value{}, errors.New("the first address of a range must not be above the last")
	}
	return strValue(a.String() + "-" + b.String()), nil
}
func (t RangeType) meta() TypeMeta { return TypeMeta{Kind: "range", Family: t.Family} }
func (t RangeType) Example() Value {
	if t.Family == "ipv4" {
		return strValue("192.0.2.1-192.0.2.9")
	}
	return strValue("2001:db8::1-2001:db8::ff")
}

// EndpointType is an address and port. IPv6 is always written [addr]:port, because
// addr:port is ambiguous there: 2001:db8::1:51820 is itself an address.
type EndpointType struct {
	Family    string
	AllowZone bool
}

// Endpoint is an address and port of either family, with no zone.
var Endpoint = EndpointType{}

func (EndpointType) Kind() string { return "endpoint" }
func (EndpointType) sealed()      {}
func (t EndpointType) Normalize(in any) (Value, error) {
	s, err := asString(in)
	if err != nil {
		return Value{}, err
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil || !familyMatches(t.Family, ap.Addr()) {
		return Value{}, errors.New("must be an address and port, such as 192.0.2.1:51820 or [2001:db8::1]:51820")
	}
	if ap.Port() == 0 {
		return Value{}, errors.New("the port must be between 1 and 65535")
	}
	if err := checkZone(ap.Addr(), t.AllowZone); err != nil {
		return Value{}, err
	}
	return strValue(ap.String()), nil
}
func (t EndpointType) meta() TypeMeta {
	return TypeMeta{Kind: "endpoint", Family: t.Family, AllowZone: t.AllowZone}
}
func (t EndpointType) Example() Value {
	if t.Family == "ipv4" {
		return strValue("192.0.2.1:51820")
	}
	return strValue("[2001:db8::1]:51820")
}

func familyMatches(family string, a netip.Addr) bool {
	switch family {
	case "ipv4":
		return a.Is4()
	case "ipv6":
		return a.Is6()
	}
	return true
}

func familyWord(family string) string {
	switch family {
	case "ipv4":
		return "IPv4"
	case "ipv6":
		return "IPv6"
	}
	return "IP"
}

// familyExample is the example a refusal gives for a family: an IPv4 field's never shows an IPv6 value, and an
// IPv6 field's never an IPv4 one (A-4271).
func familyExample(family, v4, v6 string) string {
	switch family {
	case "ipv4":
		return v4
	case "ipv6":
		return v6
	}
	return v4 + " or " + v6
}

// RefType refers to a row of another object type. It stores the target's
// permanent id, so renaming the target needs no cascade.
type RefType struct{ Path string }

// Ref returns a reference to rows at path.
func Ref(path string) RefType { return RefType{Path: path} }

func (RefType) Kind() string { return "ref" }
func (RefType) sealed()      {}
func (t RefType) Normalize(in any) (Value, error) {
	s, err := asString(in)
	if err != nil {
		return Value{}, err
	}
	if !ValidID(s) {
		return Value{}, fmt.Errorf("must refer to a row of %s", t.Path)
	}
	return strValue(s), nil
}
func (t RefType) meta() TypeMeta { return TypeMeta{Kind: "ref", Ref: t.Path} }

// Example returns a placeholder id. Generated examples replace it with a real
// row, because a reference can only be valid against existing rows.
func (t RefType) Example() Value { return strValue(zeroID) }

// ListType is an ordered list of another type.
type ListType struct {
	Elem   Type
	MinLen int
	MaxLen int
	Unique bool
	// Format is "lines" for a sub-table held as text (see TextTable).
	Format string
	// OneAsList takes a single value as a list of one, for a field that held one value before it held a
	// list: a stored config, a staged change or an API client that sends the one value still means what
	// it meant, and the stored form is a list from the next write (A-5171).
	OneAsList bool
}

// List returns a list type with at most maxLen elements.
func List(elem Type, maxLen int) ListType { return ListType{Elem: elem, MaxLen: maxLen} }

// Set returns a list type that refuses repeated elements.
func Set(elem Type, maxLen int) ListType { return ListType{Elem: elem, MaxLen: maxLen, Unique: true} }

func (ListType) Kind() string { return "list" }
func (ListType) sealed()      {}
func (t ListType) Normalize(in any) (Value, error) {
	raw, ok := in.([]any)
	if !ok && t.OneAsList && in != nil {
		raw, ok = []any{in}, true
	}
	if !ok {
		return Value{}, errors.New("must be a list")
	}
	if len(raw) < t.MinLen || (t.MaxLen > 0 && len(raw) > t.MaxLen) {
		return Value{}, fmt.Errorf("must have %d to %d elements", t.MinLen, t.MaxLen)
	}
	items := make([]Value, len(raw))
	for i, e := range raw {
		v, err := t.Elem.Normalize(e)
		if err != nil {
			return Value{}, fmt.Errorf("element %d: %w", i, err)
		}
		if t.Unique && slices.Contains(items[:i], v) {
			return Value{}, fmt.Errorf("element %d repeats an earlier one", i)
		}
		items[i] = v
	}
	return listValue(items), nil
}
func (t ListType) meta() TypeMeta {
	e := t.Elem.Meta()
	return TypeMeta{Kind: "list", Elem: &e, MinLen: t.MinLen, MaxLen: t.MaxLen, Unique: t.Unique, Format: t.Format}
}
func (t ListType) Example() Value {
	// One element, or as many as the list must have: a pair of ports is two.
	items := make([]Value, max(1, t.MinLen))
	for i := range items {
		items[i] = t.Elem.Example()
	}
	return listValue(items)
}

// SecretType holds only a reference to a value in the secret store. Normalize
// refuses anything else, so plaintext can't enter a config even through a bug in
// a caller: it has to go through the store and come back as a reference.
type SecretType struct {
	// Fingerprint gives a safe public form of the value, such as a WireGuard
	// public key. Leave it nil unless the form really reveals nothing: a plain
	// hash of a low-entropy password can be reversed.
	Fingerprint func(plain []byte) string
	// Check refuses a value that can never work, such as a key of the wrong length. Its
	// error must not quote the value.
	Check func(plain []byte) error
	// Canon, if set, gives a checked value's one spelling, which is what's stored, so the same
	// value written another way, as an address can be, is no change.
	Canon func(plain []byte) []byte
	// Generate makes a value when the word auto is written, and when AutoOnAdd is set
	// and a new row leaves the field out.
	Generate  func() ([]byte, error)
	AutoOnAdd bool
	// AllowNone takes the word none to clear the secret.
	AllowNone bool
	// Hash, if set, is what's stored in place of the value, such as a password's argon2id
	// hash, and Verify then says whether a value matches what's stored, so writing the same
	// password again is no change.
	Hash   func(plain []byte) ([]byte, error)
	Verify func(stored, plain []byte) bool
	// CarryHash, set beside Hash, lets an export made with show-secrets write the stored hash, after
	// HashedSecretPrefix, and its import store that hash as it is; it checks a hash read back from a
	// file. A user's password is carried so (exp-secrets, A-5730): its argon2id hash is what a login
	// checks against, and the same backup-secrets permission guards it. An API token's stored
	// sha256 is carried so too (A-5712): it is no bearer credential and can't be reversed, and a
	// restored token keeps working with its original secret. Left nil, no text export carries the hash.
	CarryHash func(stored []byte) error
	// KeepLocal: an import whose reference for this field has no value on this box keeps the value
	// this box holds for the row of the same key, and says so, as a user's password does (A-5732):
	// the installer's administrator keeps the password the person restoring logs in with.
	KeepLocal bool
	// Reveal shows a generated value once, on the reply to the write that made it, such as a
	// named secret's auto or an API token's secret (A-1489, A-1492). It is in no read after.
	Reveal bool
	// RevealAs, if set, gives the form that is shown: a token is fwt_<id>_<secret>, not the secret.
	RevealAs func(row Row, plain []byte) string
	// CheckConfig refuses a value against the config it's going into, such as a password
	// shorter than the configured minimum. row is the row being written. Its error must not
	// quote the value.
	CheckConfig func(cfg *Config, row Row, plain []byte) error
}

// Secret is the secret type with no fingerprint.
var Secret = SecretType{}

func (SecretType) Kind() string { return "secret" }
func (SecretType) sealed()      {}
func (t SecretType) Normalize(in any) (Value, error) {
	s, ok := in.(string)
	if ok && t.Hash == nil && ValidSecretName(s) {
		return strValue(s), nil // a named secret: a hashed field, a password, never takes one
	}
	if !ok || !ValidSecretRef(s) {
		return Value{}, errors.New("must be a secret reference")
	}
	return strValue(s), nil
}
func (t SecretType) meta() TypeMeta {
	m := TypeMeta{Kind: "secret"}
	if t.Generate != nil {
		m.Values = append(m.Values, "auto")
	}
	if t.AllowNone {
		m.Values = append(m.Values, "none")
	}
	return m
}

// Example returns a placeholder reference.
func (SecretType) Example() Value { return strValue(SecretRefPrefix + zeroID) }

// SecretRefPrefix starts every secret reference.
const SecretRefPrefix = "secret:"

// HashedSecretPrefix starts a stored hash in an export made with show-secrets, so its import stores
// the hash as it is rather than hashing it again as a value (A-5730).
const HashedSecretPrefix = "hash:"

// ValidSecretRef reports whether s has the form of a secret reference.
func ValidSecretRef(s string) bool {
	id, ok := strings.CutPrefix(s, SecretRefPrefix)
	return ok && ValidID(id)
}

// OrType is a value of another type, or one of a few words, such as "an MTU, or auto".
// Most of the kernel's tunables are like this: a number that also has a special case.
type OrType struct {
	Elem  Type
	Words []string
}

// Or returns a type taking any value of elem, or one of the words.
func Or(elem Type, words ...string) OrType { return OrType{Elem: elem, Words: words} }

func (OrType) Kind() string { return "or" }
func (OrType) sealed()      {}
func (t OrType) Normalize(in any) (Value, error) {
	if s, ok := in.(string); ok && slices.Contains(t.Words, s) {
		return strValue(s), nil
	}
	v, err := t.Elem.Normalize(in)
	if err != nil {
		return Value{}, fmt.Errorf("must be %s, or: %w", strings.Join(t.Words, ", "), err)
	}
	return v, nil
}
func (t OrType) meta() TypeMeta {
	e := t.Elem.Meta()
	return TypeMeta{Kind: "or", Values: t.Words, Elem: &e}
}
func (t OrType) Example() Value { return t.Elem.Example() }

// IsWord reports whether a value is the given word of an OrType.
func (v Value) IsWord(word string) bool { return v.Str() == word && !v.IsZero() }

// MACType is an Ethernet unicast address, stored in lower case with colons.
type MACType struct{}

// MAC is the MAC address type. Multicast and all-zero addresses are refused, as no
// interface can use one.
var MAC = MACType{}

func (MACType) Kind() string { return "mac" }
func (MACType) sealed()      {}
func (MACType) Normalize(in any) (Value, error) {
	s, err := asString(in)
	if err != nil {
		return Value{}, err
	}
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return Value{}, errors.New("must be a MAC address, such as 02:00:00:00:00:01")
	}
	if hw[0]&1 != 0 {
		return Value{}, errors.New("must be a unicast MAC address, not a multicast one")
	}
	if slices.Equal(hw, make(net.HardwareAddr, 6)) {
		return Value{}, errors.New("must not be all zeroes")
	}
	return strValue(hw.String()), nil
}
func (MACType) meta() TypeMeta { return TypeMeta{Kind: "mac"} }
func (MACType) Example() Value { return strValue("02:00:00:00:00:01") }

// IfName is a kernel interface name. References between interfaces use names rather
// than row ids, because an interface may not exist yet, may not be a row at all, as a
// plain NIC or a PPP session isn't, and has to survive going away (A-27).
var IfName = func() StringType {
	t := Matching(15, `^[A-Za-z0-9][A-Za-z0-9._-]*$`, "must be an interface name: 1 to 15 letters, digits, dots, dashes and underscores, starting with a letter or digit")
	// The kernel keeps a conf/all and a conf/default under every sysctl path, so no interface can
	// have either name, and a path built from one would reach the box-wide settings.
	// lo is a real interface and is named here by rules that mean it.
	t.Canon = func(s string) (string, error) {
		if s == "all" || s == "default" {
			return "", errors.New("must not be all or default, which are the kernel's own names for every interface and for new ones")
		}
		return s, nil
	}
	return t.Suggesting("/interface", "name")
}()

// HostAddress is an interface address as /ip/address takes it: a prefix, or a bare
// address meaning /32 or /128.
var HostAddress = PrefixType{AllowHost: true, AllowBare: true}

// HostOrIP is an address of either family or a hostname, as a tunnel's far end can be.
// An address is canonicalised, so its spellings are one value. A hostname is folded to
// lower case, as DNS is case-insensitive.
var HostOrIP = HostType{}

// HostOrIPv4 is the same, for a tunnel with an IPv4 outer header.
var HostOrIPv4 = HostType{Family: "ipv4"}

// HostType is an address or a hostname.
type HostType struct{ Family string }

func (HostType) Kind() string { return "host" }
func (HostType) sealed()      {}
func (t HostType) Normalize(in any) (Value, error) {
	s, err := asString(in)
	if err != nil {
		return Value{}, err
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if !familyMatches(t.Family, a) {
			return Value{}, errors.New("must be an " + familyWord(t.Family) + " address or a hostname")
		}
		if err := checkZone(a, false); err != nil {
			return Value{}, err
		}
		return strValue(a.String()), nil
	}
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if len(s) == 0 || len(s) > 253 {
		return Value{}, errors.New("must be an address or a hostname")
	}
	for _, l := range strings.Split(s, ".") {
		if !validLabel(l) {
			return Value{}, errors.New("must be an address or a hostname")
		}
	}
	// A name made only of digits and dots would be a mistyped address.
	if strings.Trim(s, "0123456789.") == "" {
		return Value{}, errors.New("must be an address or a hostname")
	}
	return strValue(s), nil
}
func (t HostType) meta() TypeMeta { return TypeMeta{Kind: "host", Family: t.Family} }
func (t HostType) Example() Value { return strValue(exampleAddr(t.Family)) }

// VLANRange is a VLAN id or a range of them, stored as 10 or 20-29.
var VLANRange = Matching(9, `^[0-9]{1,4}(-[0-9]{1,4})?$`, "must be a VLAN id or range, such as 10 or 20-29").WithSample("10")

// MemberValue is a per-member number, such as eth0=10.
var MemberValue = Matching(32, `^[A-Za-z0-9][A-Za-z0-9._-]*=[0-9]{1,5}$`, "must be member=number, such as eth0=10").WithSample("eth0=10")

// GatewayType is one next hop: an address, an interface, or both as addr%interface. The
// address keeps one form, RFC 5952, as any other does, and the interface follows a percent
// sign whichever family it is, as IPv4 has no zone of its own to write it in.
type GatewayType struct{}

// Gateway is a next hop.
var Gateway = GatewayType{}

func (GatewayType) Kind() string { return "gateway" }
func (GatewayType) sealed()      {}
func (GatewayType) Normalize(in any) (Value, error) {
	s, err := asString(in)
	if err != nil {
		return Value{}, err
	}
	addr, dev, hasDev := strings.Cut(s, "%")
	bad := errors.New("must be an address, an interface, or address%interface")
	a, addrErr := netip.ParseAddr(addr)
	switch {
	case hasDev:
		if addrErr != nil {
			return Value{}, bad
		}
		if _, err := IfName.Normalize(dev); err != nil {
			return Value{}, bad
		}
		return strValue(a.String() + "%" + dev), nil
	case addrErr == nil:
		return strValue(a.String()), nil
	}
	if _, err := IfName.Normalize(s); err != nil {
		return Value{}, bad
	}
	return strValue(s), nil
}
func (GatewayType) meta() TypeMeta { return TypeMeta{Kind: "gateway"} }
func (GatewayType) Example() Value { return strValue("2001:db8::1") }

// SplitGateway reads a gateway's parts. Either can be empty.
func SplitGateway(s string) (addr netip.Addr, dev string) {
	left, right, has := strings.Cut(s, "%")
	if a, err := netip.ParseAddr(left); err == nil {
		return a, right
	}
	if has {
		return netip.Addr{}, right
	}
	return netip.Addr{}, s
}

// AddrMatchType is what a firewall rule matches an address against: an address, a prefix or a
// range, with a leading ! to negate it. Whatever the spelling, one RFC 5952 form is stored, so
// two spellings of one address are never a diff (D-76). No zone: a rule matches what's in the
// packet, which has no zone.
type AddrMatchType struct{}

// AddrMatch is an address match.
var AddrMatch = AddrMatchType{}

func (AddrMatchType) Kind() string { return "addr-match" }
func (AddrMatchType) sealed()      {}
func (AddrMatchType) Normalize(in any) (Value, error) {
	s, err := asString(in)
	if err != nil {
		return Value{}, err
	}
	neg, rest := "", s
	if strings.HasPrefix(s, "!") {
		neg, rest = "!", s[1:]
	}
	bad := errors.New("must be an address, a prefix or a range, optionally with a leading !")
	if strings.Contains(rest, "-") {
		v, err := Range.Normalize(rest)
		if err != nil {
			return Value{}, err
		}
		return strValue(neg + v.Str()), nil
	}
	if strings.Contains(rest, "/") {
		// A host part beyond the mask is cleared, as a rule can only mean the network.
		p, err := netip.ParsePrefix(rest)
		if err != nil || p.Addr().Zone() != "" {
			return Value{}, bad
		}
		return strValue(neg + p.Masked().String()), nil
	}
	v, err := IP.Normalize(rest)
	if err != nil {
		return Value{}, bad
	}
	return strValue(neg + v.Str()), nil
}
func (AddrMatchType) meta() TypeMeta { return TypeMeta{Kind: "addr-match"} }
func (AddrMatchType) Example() Value { return strValue("192.0.2.0/24") }

// SplitAddrMatch reads an address match. Its range is the first and last address covered, and
// the family is by what was written, so an IPv4-mapped address counts as IPv6 (D-76).
// NATTargetType is a NAT rule's to-addresses: an address, a prefix or a range, never negated. Unlike
// AddrMatch, a prefix keeps its host bits and a range keeps its order, so the check can name what was
// meant (E-FW-42) rather than the value quietly becoming something nobody wrote.
type NATTargetType struct{}

// NATTarget is the one instance.
var NATTarget = NATTargetType{}

func (NATTargetType) Kind() string { return "nat-target" }
func (NATTargetType) sealed()      {}
func (NATTargetType) Normalize(in any) (Value, error) {
	s, err := asString(in)
	if err != nil {
		return Value{}, err
	}
	bad := errors.New("must be an address, a prefix or a range, such as 203.0.113.5, 203.0.113.0/29 or 203.0.113.5-203.0.113.9")
	if a, b, isRange := strings.Cut(s, "-"); isRange {
		x, err1 := netip.ParseAddr(a)
		y, err2 := netip.ParseAddr(b)
		if err1 != nil || err2 != nil || x.Zone() != "" || y.Zone() != "" {
			return Value{}, bad
		}
		if x.Is4() != y.Is4() {
			return Value{}, errors.New("both ends of a range must be the same family")
		}
		return strValue(x.String() + "-" + y.String()), nil
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" {
			return Value{}, bad
		}
		return strValue(p.String()), nil
	}
	v, err := IP.Normalize(s)
	if err != nil {
		return Value{}, bad
	}
	return strValue(v.Str()), nil
}
func (NATTargetType) meta() TypeMeta { return TypeMeta{Kind: "nat-target"} }
func (NATTargetType) Example() Value { return strValue("203.0.113.0/29") }

func SplitAddrMatch(s string) (neg bool, first, last netip.Addr, ok bool) {
	if strings.HasPrefix(s, "!") {
		neg, s = true, s[1:]
	}
	if a, b, isRange := strings.Cut(s, "-"); isRange {
		x, err1 := netip.ParseAddr(a)
		y, err2 := netip.ParseAddr(b)
		return neg, x, y, err1 == nil && err2 == nil
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return neg, netip.Addr{}, netip.Addr{}, false
		}
		return neg, p.Masked().Addr(), PrefixLast(p), true
	}
	a, err := netip.ParseAddr(s)
	return neg, a, a, err == nil
}

// PrefixLast returns the last address of a prefix.
func PrefixLast(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// isControlRune says whether a rune can drive a terminal, break a log line or reorder the text
// around it: ASCII's controls, C1 (CSI is U+009B), the line and paragraph separators and the
// bidirectional embeddings, overrides and isolates.
func isControlRune(r rune) bool {
	switch {
	case r < 0x20, r >= 0x7f && r <= 0x9f:
		return true
	case r == 0x2028, r == 0x2029, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}

// nearestValue is the choice closest to w by edit distance, when it is close, or "".
func nearestValue(w string, choices []string) string {
	// The distance is at least the difference of the lengths, so a word longer than every choice by
	// more than the allowed distance has no near one: say so without the cost of its length times the
	// list. The answer is the one the full comparison gives.
	longest := 0
	for _, c := range choices {
		longest = max(longest, len(c))
	}
	if len(w)-longest > max(2, len(w)/3) {
		return ""
	}
	best, bestD := "", 1<<30
	for _, c := range choices {
		if d := editDistance(w, c); d < bestD {
			best, bestD = c, d
		}
	}
	if bestD <= max(2, len(w)/3) {
		return best
	}
	return ""
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}
