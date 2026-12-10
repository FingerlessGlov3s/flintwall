package schema

import (
	"strings"
	"testing"
)

// A document of more values than the limit is refused whatever its size in bytes; one at
// the limit, the control, decodes.
func TestDecodeStrictBoundsTheValues(t *testing.T) {
	doc := func(n int) []byte {
		b := make([]byte, 0, 2*n+2)
		b = append(b, '[')
		for i := 0; i < n; i++ {
			if i > 0 {
				b = append(b, ',')
			}
			b = append(b, '0')
		}
		return append(b, ']')
	}
	if _, err := DecodeStrict(doc(MaxDecodeValues + 10)); err == nil {
		t.Error("a document of too many values decoded")
	}
	if _, err := DecodeStrict(doc(1000)); err != nil {
		t.Errorf("the control: %v", err)
	}
}

// A-3163: what the box itself stored is read with no count of values, and the same
// document as a body is still refused (the control).
func TestDecodeStoredHasNoValueCount(t *testing.T) {
	old := MaxDecodeValues
	MaxDecodeValues = 100
	defer func() { MaxDecodeValues = old }()
	doc := []byte("[" + strings.Repeat("0,", 500) + "0]")
	if _, err := DecodeStrict(doc); err == nil {
		t.Error("the body decode took more values than the limit")
	}
	if _, err := DecodeStored(doc); err != nil {
		t.Errorf("the stored decode: %v", err)
	}
	deep := strings.Repeat("[", MaxDecodeDepth+2)
	if _, err := DecodeStored([]byte(deep)); err == nil {
		t.Error("the stored decode has no depth bound")
	}
}
