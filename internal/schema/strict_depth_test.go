package schema

import (
	"strings"
	"testing"
)

func TestDecodeStrictDepthLimit(t *testing.T) {
	// Positive control: ordinary nesting, and nesting right at the limit, decode unchanged.
	v, err := DecodeStrictObject([]byte(`{"a":{"b":[1,{"c":[true,"x"]}]},"d":null}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := v["a"].(map[string]any); !ok {
		t.Fatalf("a: %#v", v["a"])
	}
	atLimit := strings.Repeat("[", MaxDecodeDepth) + strings.Repeat("]", MaxDecodeDepth)
	if _, err := DecodeStrict([]byte(atLimit)); err != nil {
		t.Fatalf("depth %d must decode: %v", MaxDecodeDepth, err)
	}
	// One past the limit is refused with a clear error.
	over := strings.Repeat("[", MaxDecodeDepth+1) + strings.Repeat("]", MaxDecodeDepth+1)
	if _, err := DecodeStrict([]byte(over)); err == nil || !strings.Contains(err.Error(), "nested deeper than") {
		t.Fatalf("depth %d: want nesting error, got %v", MaxDecodeDepth+1, err)
	}
	overObj := strings.Repeat(`{"a":`, MaxDecodeDepth+1) + "1" + strings.Repeat("}", MaxDecodeDepth+1)
	if _, err := DecodeStrict([]byte(overObj)); err == nil || !strings.Contains(err.Error(), "nested deeper than") {
		t.Fatalf("objects: want nesting error, got %v", err)
	}
	// A hostile body of open brackets with no end must be refused, not recursed into.
	if _, err := DecodeStrict([]byte(strings.Repeat("[", 5_000_000))); err == nil || !strings.Contains(err.Error(), "nested deeper than") {
		t.Fatalf("5M brackets: want nesting error, got %v", err)
	}
}
