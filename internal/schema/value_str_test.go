package schema

import (
	"encoding/json"
	"math/rand"
	"strings"
	"testing"
)

// oldStr is Value.Str as it was before the fast path (N-2), the independent oracle.
func oldStr(raw string) string {
	var s string
	if json.Unmarshal([]byte(raw), &s) != nil {
		return ""
	}
	return s
}

// T-SCHEMA-STR: the fast path gives what the decoder gave, for plain strings, escapes, unicode,
// invalid UTF-8, control characters, whitespace around, other types and malformed text.
func TestStrMatchesDecoder(t *testing.T) {
	cases := []string{
		``, `""`, `"a"`, `"eth0"`, `"192.0.2.0/24"`, `"2001:db8::/32"`, `"with space"`,
		`"a\"b"`, `"a\\b"`, `"a\nb"`, `"A"`, `"é"`, `"😀"`, `"\ud83d"`, `"\/"`, `"\x"`,
		"\"café\"", "\"日本\"", "\"\U0001F600\"", "\" \"", "\"\xff\"", "\"a\xc3\"", "\"\xc3\xa9\xff\"",
		"\"a\tb\"", "\"a\nb\"", "\"a\x00b\"", "\"\x7f\"",
		` "a"`, `"a" `, "\"a\"\n", `"a""b"`, `"a" "b"`, `"`, `"a`, `a"`, `a`, `'a'`,
		`1`, `true`, `null`, `["a"]`, `{"a":1}`, `-1.5e3`, `"a"x`, `""""`,
	}
	for _, raw := range cases {
		if got, want := (Value{raw}).Str(), oldStr(raw); got != want {
			t.Errorf("%q: Str %q, decoder %q", raw, got, want)
		}
	}
	// Positive controls: the plain one takes the fast path, an escaped one is decoded.
	if got := (Value{`"eth0"`}).Str(); got != "eth0" {
		t.Fatalf("plain: %q", got)
	}
	if got := (Value{`"aA"`}).Str(); got != "aA" {
		t.Fatalf("escape: %q", got)
	}
	if got := (Value{`"a\"b"`}).Str(); got != `a"b` {
		t.Fatalf("quote: %q", got)
	}
	if got := (Value{`1`}).Str(); got != "" {
		t.Fatalf("not a string: %q", got)
	}
}

func TestStrMatchesDecoderRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	alphabet := []string{"a", "Z", "0", " ", "/", ":", "-", `"`, `\`, `\n`, `é`, "\n", "\t", "\x00", "\x1f", "\x7f", "é", "日", "\U0001F600", "\xff", "\xc3", `\ud83d`, `\x`}
	for i := 0; i < 200000; i++ {
		var b strings.Builder
		if rng.Intn(10) != 0 {
			b.WriteByte('"')
		}
		for k := rng.Intn(8); k > 0; k-- {
			b.WriteString(alphabet[rng.Intn(len(alphabet))])
		}
		if rng.Intn(10) != 0 {
			b.WriteByte('"')
		}
		raw := b.String()
		if got, want := (Value{raw}).Str(), oldStr(raw); got != want {
			t.Fatalf("%q: Str %q, decoder %q", raw, got, want)
		}
	}
}

func BenchmarkStr(b *testing.B) {
	for _, c := range []struct{ name, raw string }{
		{"plain", `"192.0.2.0/24"`}, {"unicode", "\"café 日本\""}, {"escaped", `"a\"b\\c"`},
	} {
		v := Value{c.raw}
		b.Run(c.name+"/new", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_ = v.Str()
			}
		})
		b.Run(c.name+"/old", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_ = oldStr(v.raw)
			}
		})
	}
}
