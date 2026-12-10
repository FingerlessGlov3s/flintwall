package schema_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A-4271: a refusal's example is of the field's own family. The reach test found an IPv4-only prefix field whose
// refusal offered 2001:db8::/32 as an example. A field of both families names both (the control).
func TestRefusalExamplesAreOfTheFamily(t *testing.T) {
	for _, c := range []struct {
		t        schema.Type
		bad      string
		has, not []string
	}{
		{schema.PrefixType{Family: "ipv4"}, "2001:db8::/32", []string{"192.0.2.0/24"}, []string{"2001:db8"}},
		{schema.PrefixType{Family: "ipv6"}, "192.0.2.0/24", []string{"2001:db8::/32"}, []string{"192.0.2"}},
		{schema.PrefixType{}, "nope", []string{"192.0.2.0/24", "2001:db8::/32"}, nil},
		{schema.RangeType{Family: "ipv4"}, "2001:db8::1-2001:db8::2", []string{"192.0.2.1-192.0.2.9"}, []string{"2001:db8"}},
		{schema.RangeType{Family: "ipv6"}, "192.0.2.1-192.0.2.2", []string{"2001:db8::1-2001:db8::ff"}, []string{"192.0.2"}},
		{schema.RangeType{}, "nope", []string{"192.0.2.1-192.0.2.9", "2001:db8::1-2001:db8::ff"}, nil},
	} {
		_, err := c.t.Normalize(c.bad)
		if err == nil {
			t.Errorf("%T %q: taken", c.t, c.bad)
			continue
		}
		for _, h := range c.has {
			if !strings.Contains(err.Error(), h) {
				t.Errorf("%T family %q: %q does not give %s", c.t, c.t.Meta().Family, err, h)
			}
		}
		for _, n := range c.not {
			if strings.Contains(err.Error(), n) {
				t.Errorf("%T family %q: %q gives an example of the other family", c.t, c.t.Meta().Family, err)
			}
		}
	}
}
