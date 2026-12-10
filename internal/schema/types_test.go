package schema

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

// Expected forms here are written by hand from RFC 5952, not produced by the code
// under test, so a change in how they're computed can't quietly move the goalposts.
func TestAddressSpellingsHaveOneForm(t *testing.T) {
	cases := []struct {
		name string
		typ  Type
		in   string
		want string
	}{
		{"lower case", IP, "2001:DB8::1", "2001:db8::1"},
		{"zero group spelt out", IP, "2001:db8:0::1", "2001:db8::1"},
		{"all groups", IP, "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
		{"leading zeros", IP, "2001:0DB8::0001", "2001:db8::1"},
		{"mixed case hex", IP, "2001:Db8:aBcD::F", "2001:db8:abcd::f"},
		{"one zero group stays", IP, "2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"},
		{"longest run compressed", IP, "2001:0:0:1:0:0:0:1", "2001:0:0:1::1"},
		{"first of equal runs compressed", IP, "2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"},
		{"unspecified", IP, "0:0:0:0:0:0:0:0", "::"},
		{"loopback", IP, "0:0:0:0:0:0:0:1", "::1"},
		{"mapped dotted stays mapped", IP, "::ffff:192.0.2.1", "::ffff:192.0.2.1"},
		{"mapped hex", IP, "::ffff:c000:201", "::ffff:192.0.2.1"},
		{"mapped upper case", IP, "::FFFF:192.0.2.1", "::ffff:192.0.2.1"},
		{"mapped spelt out", IP, "0:0:0:0:0:ffff:c000:0201", "::ffff:192.0.2.1"},
		{"ipv4 unchanged", IP, "192.0.2.1", "192.0.2.1"},
		{"zone kept where allowed", LinkIP, "FE80::1%eth0", "fe80::1%eth0"},
		{"zone is case sensitive", LinkIP, "fe80::1%ETH0", "fe80::1%ETH0"},
		{"no zone where allowed", LinkIP, "2001:DB8::1", "2001:db8::1"},

		{"prefix case", Prefix, "2001:DB8::/32", "2001:db8::/32"},
		{"prefix zero group", Prefix, "2001:db8:0::/48", "2001:db8::/48"},
		{"prefix all groups", Prefix, "2001:0db8:0000::/48", "2001:db8::/48"},
		{"default route", Prefix, "0:0:0:0:0:0:0:0/0", "::/0"},
		{"host prefix", Prefix, "2001:DB8::1/128", "2001:db8::1/128"},
		{"ipv4 prefix", Prefix, "192.0.2.0/24", "192.0.2.0/24"},
		{"mapped prefix", Prefix, "::FFFF:192.0.2.0/120", "::ffff:192.0.2.0/120"},
		{"interface address keeps host bits", InterfaceAddress, "2001:DB8::1/64", "2001:db8::1/64"},

		{"range", Range, "2001:DB8::1-2001:db8:0::FF", "2001:db8::1-2001:db8::ff"},
		{"range of one", Range, "2001:db8::1-2001:DB8::1", "2001:db8::1-2001:db8::1"},
		{"ipv4 range", Range, "192.0.2.1-192.0.2.9", "192.0.2.1-192.0.2.9"},
		{"mapped range", Range, "::ffff:c000:201-::FFFF:192.0.2.9", "::ffff:192.0.2.1-::ffff:192.0.2.9"},

		{"endpoint brackets stay", Endpoint, "[2001:DB8::1]:51820", "[2001:db8::1]:51820"},
		{"endpoint zero group", Endpoint, "[2001:db8:0::1]:80", "[2001:db8::1]:80"},
		{"endpoint mapped", Endpoint, "[::FFFF:192.0.2.1]:80", "[::ffff:192.0.2.1]:80"},
		{"endpoint ipv4", Endpoint, "192.0.2.1:51820", "192.0.2.1:51820"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, err := c.typ.Normalize(c.in)
			if err != nil {
				t.Fatalf("refused %q: %v", c.in, err)
			}
			if v.Str() != c.want {
				t.Fatalf("%q became %q, want %q", c.in, v.Str(), c.want)
			}
			// Normalising the canonical form must change nothing.
			again, err := c.typ.Normalize(v.Str())
			if err != nil || again != v {
				t.Fatalf("canonical form isn't stable: %q gave %q, %v", v.Str(), again.Str(), err)
			}
		})
	}
}

func TestSpellingsCompareEqual(t *testing.T) {
	a, _ := IP.Normalize("2001:DB8::1")
	b, _ := IP.Normalize("2001:db8:0::1")
	c, _ := IP.Normalize("2001:0db8:0:0:0:0:0:1")
	if a != b || b != c {
		t.Fatalf("spellings differ as values: %s %s %s", a, b, c)
	}
	other, _ := IP.Normalize("2001:db8::2")
	if a == other {
		t.Fatal("positive control failed: different addresses compare equal")
	}
}

func TestMappedAddressIsNotItsIPv4(t *testing.T) {
	mapped, _ := IP.Normalize("::ffff:192.0.2.1")
	plain, _ := IP.Normalize("192.0.2.1")
	if mapped == plain {
		t.Fatal("a mapped address was folded into IPv4: the family decides which ruleset it belongs to")
	}
}

func TestBadAddressesRefused(t *testing.T) {
	cases := []struct {
		name string
		typ  Type
		in   any
	}{
		{"zone on a plain IP", IP, "fe80::1%eth0"},
		{"zone on a prefix", Prefix, "fe80::%eth0/64"},
		{"zone on an interface address", InterfaceAddress, "fe80::1%eth0/64"},
		{"zone on a range", Range, "fe80::1%eth0-fe80::2"},
		{"zone at the end of a range", Range, "fe80::1-fe80::2%eth0"},
		{"zone on an endpoint", Endpoint, "[fe80::1%eth0]:80"},
		{"zone on a global address", LinkIP, "2001:db8::1%eth0"},
		{"two compressions", IP, "2001::db8::1"},
		{"too many groups", IP, "1:2:3:4:5:6:7:8:9"},
		{"group too long", IP, "2001:db8::12345"},
		{"not hex", IP, "2001:db8::g"},
		{"brackets on an address", IP, "[2001:db8::1]"},
		{"leading zero in ipv4", IP, "192.0.2.01"},
		{"ipv4 out of range", IP, "192.0.2.256"},
		{"empty", IP, ""},
		{"a number", IP, json.Number("5")},
		{"host bits in a prefix", Prefix, "2001:db8::1/64"},
		{"prefix too long", Prefix, "2001:db8::/129"},
		{"ipv4 prefix too long", Prefix, "192.0.2.0/33"},
		{"no length", Prefix, "2001:db8::"},
		{"signed length", Prefix, "2001:db8::/+32"},
		{"leading zero length", Prefix, "2001:db8::/032"},
		{"mapped prefix cut short", Prefix, "::ffff:192.0.2.0/64"},
		{"backwards range", Range, "2001:db8::ff-2001:db8::1"},
		{"mixed family range", Range, "192.0.2.1-2001:db8::1"},
		{"mapped to plain range", Range, "::ffff:192.0.2.1-192.0.2.9"},
		{"half a range", Range, "2001:db8::1-"},
		{"no range", Range, "2001:db8::1"},
		{"spaces in a range", Range, "2001:db8::1 - 2001:db8::2"},
		{"bare ipv6 with a port", Endpoint, "2001:db8::1:51820"},
		{"brackets with no port", Endpoint, "[2001:db8::1]"},
		{"ipv4 in brackets", Endpoint, "[192.0.2.1]:80"},
		{"port zero", Endpoint, "[2001:db8::1]:0"},
		{"port too big", Endpoint, "[2001:db8::1]:65536"},
		{"no port", Endpoint, "192.0.2.1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if v, err := c.typ.Normalize(c.in); err == nil {
				t.Fatalf("%v was accepted as %s", c.in, v)
			}
		})
	}
}

func TestFamilyLimits(t *testing.T) {
	if _, err := (IPType{Family: "ipv6"}).Normalize("192.0.2.1"); err == nil {
		t.Fatal("ipv6-only type took IPv4")
	}
	if _, err := (IPType{Family: "ipv4"}).Normalize("2001:db8::1"); err == nil {
		t.Fatal("ipv4-only type took IPv6")
	}
	if _, err := (IPType{Family: "ipv4"}).Normalize("::ffff:192.0.2.1"); err == nil {
		t.Fatal("ipv4-only type took a mapped address")
	}
	if _, err := (IPType{Family: "ipv6"}).Normalize("2001:db8::1"); err != nil {
		t.Fatalf("positive control: %v", err)
	}
}

func TestListSpellingsAreOneElement(t *testing.T) {
	s := Set(IP, 8)
	if _, err := s.Normalize([]any{"2001:DB8::1", "2001:db8:0::1"}); err == nil {
		t.Fatal("two spellings of one address counted as different elements")
	}
	v, err := s.Normalize([]any{"2001:DB8::1", "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	if v.String() != `["2001:db8::1","192.0.2.1"]` {
		t.Fatalf("got %s", v)
	}
}

func TestIntRange(t *testing.T) {
	ty := Int(1280, 65456)
	for _, bad := range []any{json.Number("1279"), json.Number("65457"), json.Number("1500.5"), json.Number("1e3"), "1500", true} {
		if _, err := ty.Normalize(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	for _, ok := range []any{json.Number("1280"), json.Number("65456"), 1500} {
		if _, err := ty.Normalize(ok); err != nil {
			t.Errorf("%v refused: %v", ok, err)
		}
	}
}

func TestDurationCanonical(t *testing.T) {
	ty := Duration(time.Second, 7*24*time.Hour)
	for in, want := range map[string]string{"90m": "1h30m", "1h30m": "1h30m", "5400s": "1h30m", "30s": "30s", "7d": "7d", "1d1h": "1d1h"} {
		v, err := ty.Normalize(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if v.Str() != want {
			t.Errorf("%s became %s, want %s", in, v.Str(), want)
		}
	}
	for _, bad := range []string{"", "5", "5x", "m", "-5s", "1h 30m", "8d", "500ms", "99999999999999999999s"} {
		if _, err := ty.Normalize(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSizeAndRateText(t *testing.T) {
	sz := Size(0, 1<<40)
	if v, err := sz.Normalize("64M"); err != nil || v.Int() != 64<<20 {
		t.Fatalf("64M: %v %v", v, err)
	}
	r := Rate(0, 1<<40)
	if v, err := r.Normalize("890M"); err != nil || v.Int() != 890_000_000 {
		t.Fatalf("890M: %v %v", v, err)
	}
	for _, bad := range []any{"M", "-1K", "1.5M", "99999999999999T"} {
		if _, err := sz.Normalize(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestLabel(t *testing.T) {
	long := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" // 63
	for _, ok := range []string{"fw1", "a", "A-b-9", long} {
		if _, err := Label.Normalize(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-a", "a-", "a.b", "a b", "a_b", long + "a"} {
		if _, err := Label.Normalize(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestStringRefusesControlCharacters(t *testing.T) {
	ty := String(32)
	for _, bad := range []string{"a\nb", "a\x1b[2Jb", "a\x7fb", "a\tb"} {
		if _, err := ty.Normalize(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := ty.Normalize("a plain line"); err != nil {
		t.Fatal(err)
	}
}

func TestSecretTypeTakesOnlyReferences(t *testing.T) {
	if _, err := Secret.Normalize("hunter2hunter2"); err == nil {
		t.Fatal("plaintext reached a secret field's value")
	}
	ref := SecretRefPrefix + NewID()
	v, err := Secret.Normalize(ref)
	if err != nil || v.Str() != ref {
		t.Fatalf("a real reference was refused: %v", err)
	}
}

func TestNormalizeErrorsNeverQuoteTheInput(t *testing.T) {
	const planted = "planted-value-9f3a"
	types := []Type{Int(0, 1), Bool, String(4), Label, Enum("a"), Duration(0, time.Hour), Size(0, 1), Rate(0, 1),
		IP, Prefix, Range, Endpoint, Ref("/x"), List(IP, 2), Secret}
	for _, ty := range types {
		_, err := ty.Normalize(planted)
		if err == nil {
			continue
		}
		if contains(err.Error(), planted) {
			t.Errorf("%s: error quotes its input: %v", ty.Kind(), err)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestULID(t *testing.T) {
	prev := NewID()
	for range 2000 {
		id := NewID()
		if !ValidID(id) {
			t.Fatalf("%q isn't valid", id)
		}
		if id <= prev {
			t.Fatalf("ids out of order: %s then %s", prev, id)
		}
		prev = id
	}
	for _, bad := range []string{"", "x", "8ZZZZZZZZZZZZZZZZZZZZZZZZZ", "01ARZ3NDEKTSV4RRFFQ69G5FAI", "01ARZ3NDEKTSV4RRFFQ69G5FAU", "01arz3ndektsv4rrffq69g5fav"} {
		if ValidID(bad) {
			t.Errorf("%q passed as an id", bad)
		}
	}
}

func TestPosBetweenOrders(t *testing.T) {
	keys := []string{}
	k, err := PosBetween("", "")
	if err != nil {
		t.Fatal(err)
	}
	keys = append(keys, k)
	// Always insert into the tightest gap we have, the way repeated inserts at the
	// top of a list would, so keys get long and the edge cases come up.
	for i := range 300 {
		var lo, hi string
		switch i % 3 {
		case 0:
			hi = keys[0]
		case 1:
			lo = keys[len(keys)-1]
		default:
			lo, hi = keys[0], keys[1%len(keys)]
			if lo == hi {
				hi = ""
			}
		}
		n, err := PosBetween(lo, hi)
		if err != nil {
			t.Fatalf("between %q and %q: %v", lo, hi, err)
		}
		if !ValidPos(n) {
			t.Fatalf("%q isn't valid", n)
		}
		if lo != "" && n <= lo || hi != "" && n >= hi {
			t.Fatalf("%q isn't between %q and %q", n, lo, hi)
		}
		keys = append(keys, n)
		sortStrings(keys)
	}
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func TestPosBetweenEdges(t *testing.T) {
	cases := [][2]string{{"a", "a1"}, {"a", "b"}, {"a0001", "a0002"}, {"z", ""}, {"", "1"}, {"zzzz", ""}, {"", "0001"}}
	for _, c := range cases {
		k, err := PosBetween(c[0], c[1])
		if err != nil {
			t.Fatalf("%v: %v", c, err)
		}
		if k <= c[0] || (c[1] != "" && k >= c[1]) {
			t.Errorf("%q isn't between %q and %q", k, c[0], c[1])
		}
	}
	if _, err := PosBetween("b", "a"); err == nil {
		t.Fatal("reversed keys accepted")
	}
}

func TestTwoInsertsIntoOneGapDiffer(t *testing.T) {
	a, _ := PosBetween("a", "b")
	b, _ := PosBetween("a", "b")
	if a == b {
		t.Fatal("two sessions choosing one gap got one key: their order would depend on the tie-break")
	}
}

func TestDecodeStrict(t *testing.T) {
	for name, in := range map[string]string{
		"repeated key":   `{"a":1,"a":2}`,
		"nested repeat":  `{"x":{"a":1,"a":2}}`,
		"repeat in list": `{"x":[{"a":1,"a":2}]}`,
		"trailing data":  `{"a":1} {"b":2}`,
		"trailing junk":  `{"a":1}x`,
		"not json":       `{a:1}`,
		"cut short":      `{"a":`,
		"nothing at all": ``,
	} {
		if _, err := DecodeStrict([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	v, err := DecodeStrictObject([]byte(`{"a":[1,"b",true,null,{"c":1.5}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := v["a"].([]any)[0].(json.Number); !ok || n != "1" {
		t.Fatalf("numbers should stay json.Number, got %#v", v["a"])
	}
	if _, err := DecodeStrictObject([]byte(`[1]`)); err == nil {
		t.Fatal("a list passed as an object")
	}
}

func TestMigrate(t *testing.T) {
	// The case that matters: a release changes a default from 1420 to 1380, so existing
	// rows that were relying on the old default get it pinned.
	pin := Migration{From: 1, Apply: func(objects map[string]any) error {
		rows, _ := objects["/a/b"].([]any)
		for _, r := range rows {
			fields := r.(map[string]any)["fields"].(map[string]any)
			if _, set := fields["mtu"]; !set {
				fields["mtu"] = json.Number("1420")
			}
		}
		return nil
	}}
	objects := map[string]any{"/a/b": []any{
		map[string]any{"id": "x", "fields": map[string]any{}},
		map[string]any{"id": "y", "fields": map[string]any{"mtu": json.Number("9000")}},
	}}
	if err := Migrate(objects, 1, 2, []Migration{pin}); err != nil {
		t.Fatal(err)
	}
	rows := objects["/a/b"].([]any)
	if got := rows[0].(map[string]any)["fields"].(map[string]any)["mtu"]; got != json.Number("1420") {
		t.Errorf("the old default wasn't pinned: %v", got)
	}
	if got := rows[1].(map[string]any)["fields"].(map[string]any)["mtu"]; got != json.Number("9000") {
		t.Errorf("an explicit value was changed: %v", got)
	}
	if err := Migrate(objects, 3, 2, nil); err == nil {
		t.Error("a newer config should be refused")
	}
	if err := Migrate(objects, 1, 3, []Migration{pin}); err == nil {
		t.Error("a gap in the migrations should be refused")
	}
	stop := Migration{From: 1, Apply: func(map[string]any) error { return errInvalidForTest }}
	if err := Migrate(objects, 1, 2, []Migration{stop}); err == nil {
		t.Error("a migration that can't be automatic should stop, and say why")
	}
	if err := Migrate(objects, 2, 2, nil); err != nil {
		t.Errorf("the current version needs nothing: %v", err)
	}
}

var errInvalidForTest = errors.New("needs a person")

func TestDecodeConfigVersions(t *testing.T) {
	reg, err := NewRegistry(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodeConfig(reg, []byte(`{"schema-version":99,"objects":{}}`)); err == nil {
		t.Error("a config from a newer build should be refused")
	}
	if _, _, err := DecodeConfig(reg, []byte(`{"objects":{}}`)); err == nil {
		t.Error("a config with no version should be refused")
	}
	if _, ps, err := DecodeConfig(reg, []byte(`{"schema-version":1,"objects":{"/no/such":[]}}`)); err != nil || len(ps) != 1 || ps[0].Rule != "unknown-object" {
		t.Errorf("%v %+v", err, ps)
	}
	if _, ps, err := DecodeConfig(reg, []byte(`{"schema-version":1,"objects":{},"extra":1}`)); err != nil || len(ps) != 1 || ps[0].Rule != "unknown-field" {
		t.Errorf("%v %+v", err, ps)
	}
}

// A string field refuses every control character that can drive a terminal or hide text,
// not only ASCII's: C1 (CSI is U+009B), line and paragraph separators, and bidi overrides.
func TestStringTypeRefusesUnicodeControls(t *testing.T) {
	typ := String(64)
	for _, bad := range []string{"a\u009bb", "a\u0085b", "a\u0080b", "a\u009fb", "a\u2028b", "a\u2029b", "a\u202eb", "a\u202ab", "a\u2066b", "a\u2069b", "a\x00b", "a\x7fb", "a\xffb"} {
		if _, err := typ.Normalize(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	// Controls: text that is not control, in other scripts, with accents, emoji and the non-breaking space.
	for _, ok := range []string{"plain", "caf\u00e9", "\u65e5\u672c\u8a9e", "a\u00a0b", "\U0001F600", "\u00a1hola"} {
		if _, err := typ.Normalize(ok); err != nil {
			t.Errorf("%q was refused: %v", ok, err)
		}
	}
}

// A type's error never quotes its input, an enum with a long list included. The control is a
// value near one of the choices, which is named as the nearest.
func TestLongEnumErrorDoesNotQuoteTheInput(t *testing.T) {
	var vals []string
	for i := 0; i < maxListedValues+6; i++ {
		vals = append(vals, fmt.Sprintf("choice-%02d", i))
	}
	e := Enum(vals...)
	if _, err := e.Normalize("choice-03"); err != nil {
		t.Fatalf("control: %v", err)
	}
	_, err := e.Normalize("hunter2-secret")
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("the error quotes the input or is missing: %v", err)
	}
	_, err = e.Normalize("choice-3x")
	if err == nil || !strings.Contains(err.Error(), "choice-") || strings.Contains(err.Error(), "choice-3x") {
		t.Errorf("a near value is not met with the nearest choice alone: %v", err)
	}
}

// T-COMMIT-7. A row placed next to the one placed before it, again and again, keeps a key of about the same length
// (A-2803): rows added at the end, at the start, each after the row added before it with a row above
// them all, each before one row (so after the row added before it), and each after one row (so before
// the row added before it). 20,000 of each. Every key sorts
// strictly between its neighbours and is valid. The control is the gap split in half each time, as every
// key was made before, which grows past a thousand characters in the same runs.
func TestPosKeysStayShortAtOneEnd(t *testing.T) {
	const n = 20_000
	type pattern struct {
		name string
		next func(keys []string, last string) (lo, hi string)
	}
	var top string // a row above the rows added after one another
	patterns := []pattern{
		{"at the end", func(keys []string, last string) (string, string) { return last, "" }},
		{"at the start", func(keys []string, last string) (string, string) { return "", last }},
		{"after the last one added, below a row", func(keys []string, last string) (string, string) { return last, top }},
		{"before one row", func(keys []string, last string) (string, string) { return last, keys[0] }},
		{"after one row", func(keys []string, last string) (string, string) { return keys[0], last }},
	}
	for _, mid := range []bool{false, true} {
		for _, p := range patterns {
			first, _ := PosBetween("", "")
			top, _ = PosBetween(first, "")
			keys, last, longest := []string{top}, first, 0
			switch p.name {
			case "at the start", "at the end":
				keys = []string{first}
			case "after one row":
				keys, last = []string{first}, top // each new row goes right after first, so before the one added before it
			}
			for i := range n {
				lo, hi := p.next(keys, last)
				var k string
				var err error
				if mid {
					tail, _ := posTail()
					k = posMid(lo, hi) + tail
				} else if k, err = PosBetween(lo, hi); err != nil {
					t.Fatalf("%s, row %d: %v", p.name, i, err)
				}
				if !ValidPos(k) || k <= lo || hi != "" && k >= hi {
					t.Fatalf("%s, row %d: %q isn't a valid key between %q and %q", p.name, i, k, lo, hi)
				}
				last, longest = k, max(longest, len(k))
			}
			t.Logf("%s, halving %v: longest key %d characters after %d rows", p.name, mid, longest, n)
			switch {
			case !mid && longest > 24:
				t.Errorf("%s: a key of %d characters after %d rows: it grows with the rows", p.name, longest, n)
			case mid && longest < 1000:
				t.Errorf("control: halving the gap %s gave keys of only %d characters, so the check above could not fail", p.name, longest)
			}
		}
	}
}

// Keys made by any route, including long ones of before A-2803 and ones at the edges of the digits,
// give a valid key strictly between them.
func TestPosBetweenAnyTwoKeys(t *testing.T) {
	rng := rand.New(rand.NewPCG(61, 62))
	random := func() string {
		n := 1 + rng.IntN(12)
		b := make([]byte, n)
		for i := range b {
			switch rng.IntN(4) {
			case 0:
				b[i] = '0'
			case 1:
				b[i] = 'z'
			default:
				b[i] = posDigits[rng.IntN(len(posDigits))]
			}
		}
		if b[n-1] == '0' {
			b[n-1] = '1'
		}
		return string(b)
	}
	for i := range 200_000 {
		a, b := random(), random()
		switch rng.IntN(5) {
		case 0:
			a = ""
		case 1:
			b = ""
		}
		if b != "" && a >= b {
			a, b = b, a
			if a == b || a == "" {
				continue
			}
		}
		k, err := PosBetween(a, b)
		if err != nil {
			t.Fatalf("%d: between %q and %q: %v", i, a, b, err)
		}
		if !ValidPos(k) || k <= a || b != "" && k >= b {
			t.Fatalf("%d: %q isn't a valid key between %q and %q", i, k, a, b)
		}
	}
}
