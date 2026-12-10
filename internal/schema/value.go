package schema

import (
	"bytes"
	"encoding/json"
	"strconv"
	"unicode/utf8"
)

// Value is one field's value in canonical JSON. It is comparable with ==, so
// merging and diffing need no type knowledge, and it can only be made by a
// Type's Normalize, so a value in the config has always passed its type's check.
// The zero Value means "not set".
type Value struct{ raw string }

// IsZero reports whether the field is unset.
func (v Value) IsZero() bool { return v.raw == "" }

// String returns the canonical JSON text.
func (v Value) String() string { return v.raw }

// MarshalJSON emits the canonical form unchanged.
func (v Value) MarshalJSON() ([]byte, error) {
	if v.raw == "" {
		return []byte("null"), nil
	}
	return []byte(v.raw), nil
}

// Str returns a string value, or "" if the value isn't a string.
//
// A plain quoted string, with nothing between the quotes that JSON would escape or reject, is
// returned as the text between them without decoding (N-2): Str is called on almost every read,
// and json.Unmarshal allocated each time. Anything else (an escape, a control character, invalid
// UTF-8, surrounding space, a different type) takes the decoder, so the answer is what it always was.
func (v Value) Str() string {
	if r := v.raw; len(r) >= 2 && r[0] == '"' && r[len(r)-1] == '"' {
		inner := r[1 : len(r)-1]
		plain, high := true, false
		for i := 0; i < len(inner); i++ {
			c := inner[i]
			if c == '"' || c == 0x5c || c < 0x20 { // a quote, a backslash, a control character
				plain = false
				break
			}
			high = high || c >= 0x80
		}
		if plain && (!high || utf8.ValidString(inner)) {
			return inner
		}
	}
	return v.strSlow()
}

// strSlow is Str by the JSON decoder.
func (v Value) strSlow() string {
	var s string
	if json.Unmarshal([]byte(v.raw), &s) != nil {
		return ""
	}
	return s
}

// Int returns an integer value, or 0 if the value isn't an integer.
func (v Value) Int() int64 {
	n, err := strconv.ParseInt(v.raw, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// Bool returns a boolean value, or false if the value isn't a boolean.
func (v Value) Bool() bool { return v.raw == "true" }

// Items returns the elements of a list value.
func (v Value) Items() []Value {
	var raws []json.RawMessage
	if json.Unmarshal([]byte(v.raw), &raws) != nil {
		return nil
	}
	out := make([]Value, len(raws))
	for i, r := range raws {
		out[i] = Value{string(r)}
	}
	return out
}

func strValue(s string) Value {
	// The encoder rather than json.Marshal, because HTML escaping would make
	// files harder to read from a rescue shell for no benefit.
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		panic(err) // strings always encode
	}
	return Value{string(bytes.TrimRight(b.Bytes(), "\n"))}
}

func intValue(n int64) Value { return Value{strconv.FormatInt(n, 10)} }

func boolValue(b bool) Value {
	if b {
		return Value{"true"}
	}
	return Value{"false"}
}

func listValue(items []Value) Value {
	var b bytes.Buffer
	b.WriteByte('[')
	for i, it := range items {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(it.raw)
	}
	b.WriteByte(']')
	return Value{b.String()}
}
