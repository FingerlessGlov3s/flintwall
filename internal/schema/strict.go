package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxDecodeDepth is the deepest nesting of lists and objects DecodeStrict accepts. Real
// configuration is under ten deep.
const MaxDecodeDepth = 64

// MaxDecodeValues is the most values (scalars, lists and objects) DecodeStrict accepts in one
// document. A 16 MiB body of small elements otherwise decodes to some 430 MiB of the core's memory
// A real import is a few hundred thousand values at most. It holds for what arrives from
// outside (addon and API bodies, imports). The box's own stored config is read with DecodeStored,
// which has no count: it is bounded by bytes, and a commit is refused when its result is over that
// bound (A-3163). A variable so a test can lower it.
var MaxDecodeValues = 1_000_000

// MaxStoredConfigBytes is the most bytes of one stored config snapshot. A commit whose snapshot is
// larger is refused, so the core never stores what it could not read back (A-3163). A variable so a
// test can lower it.
var MaxStoredConfigBytes = 64 << 20

// DecodeStored is DecodeStrict for what the box wrote itself: stored revisions, the replicated
// config, a snapshot of its own dataset. The depth bound stays; the value count does not.
func DecodeStored(data []byte) (any, error) { return decodeStrict(data, -1) }

// DecodeStoredObject is DecodeStored for a document that must be an object.
func DecodeStoredObject(data []byte) (map[string]any, error) {
	v, err := DecodeStored(data)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("must be a JSON object")
	}
	return m, nil
}

// DecodeStrict decodes one JSON document into maps, lists, strings, bools and
// json.Numbers. It refuses repeated keys and trailing data. encoding/json would
// silently keep the last of a repeated key, which is R-06 again: part of what
// someone wrote being ignored.
//
// Nesting deeper than MaxDecodeDepth is refused: the decoder's token reader has no limit of its own,
// and a body of open brackets would otherwise recurse until the stack overflowed, which kills the
// process and cannot be recovered.
func DecodeStrict(data []byte) (any, error) { return decodeStrict(data, MaxDecodeValues) }

func decodeStrict(data []byte, maxValues int) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	n := 0
	v, err := decodeValue(dec, 0, &n, maxValues)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected data after the JSON document")
	}
	return v, nil
}

// DecodeStrictObjectLimit is DecodeStrictObject with a count of values of the caller's choice.
func DecodeStrictObjectLimit(data []byte, maxValues int) (map[string]any, error) {
	v, err := decodeStrict(data, maxValues)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("must be a JSON object")
	}
	return m, nil
}

// DecodeStrictObject is DecodeStrict for a document that must be an object.
func DecodeStrictObject(data []byte) (map[string]any, error) {
	v, err := DecodeStrict(data)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("must be a JSON object")
	}
	return m, nil
}

func decodeValue(dec *json.Decoder, depth int, n *int, maxValues int) (any, error) {
	if *n++; maxValues >= 0 && *n > maxValues {
		return nil, fmt.Errorf("JSON holds more than %d values", maxValues)
	}
	tok, err := dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("unexpected end of JSON")
		}
		// The decoder's error names a position and a character, never the data.
		return nil, err
	}
	d, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	if depth >= MaxDecodeDepth {
		return nil, fmt.Errorf("JSON is nested deeper than %d levels", MaxDecodeDepth)
	}
	switch d {
	case '{':
		m := map[string]any{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, err
			}
			k := kt.(string)
			if _, dup := m[k]; dup {
				return nil, fmt.Errorf("key %q appears twice", k)
			}
			v, err := decodeValue(dec, depth+1, n, maxValues)
			if err != nil {
				return nil, err
			}
			m[k] = v
		}
		_, err = dec.Token()
		return m, err
	case '[':
		l := []any{}
		for dec.More() {
			v, err := decodeValue(dec, depth+1, n, maxValues)
			if err != nil {
				return nil, err
			}
			l = append(l, v)
		}
		_, err = dec.Token()
		return l, err
	}
	return nil, errors.New("unexpected JSON delimiter")
}

// Encode writes v as canonical JSON for files: sorted keys, indented so it can be
// read and diffed from a rescue shell, with a final newline. The same input always
// gives the same bytes, so hashes over files are stable.
func Encode(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
