package dhcp_test

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	dschema "flintwall.org/flintwall/internal/schema/dhcp"
)

func validate6(t *testing.T, fields map[string]any) []schema.Problem {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	o := reg.Object(dschema.DHCP6ClientPath)
	r := schema.NewRow("01HZZZZZZZZZZZZZZZZZZZZ001", "")
	for k, v := range fields {
		nv, err := o.Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		r = r.With(k, nv)
	}
	b := schema.EmptyConfig().Edit()
	b.Put(dschema.DHCP6ClientPath, r)
	return schema.Errors(schema.ValidateRows(reg, b.Done()))
}

// E-DHCP6-5: the shortest delegation taken can't be longer than the longest. The controls are the
// defaults and the two equal.
func TestDelegationLengthRange(t *testing.T) {
	row := func(min, max int) map[string]any {
		f := map[string]any{"interface": "wan0", "request": []any{"address"}}
		if min > 0 {
			f["delegation-min-length"], f["delegation-max-length"] = min, max
		}
		return f
	}
	for _, c := range [][2]int{{0, 0}, {56, 56}, {48, 64}} {
		for _, p := range validate6(t, row(c[0], c[1])) {
			if p.Code == "E-DHCP6-5" {
				t.Errorf("%v: %v", c, p)
			}
		}
	}
	found := false
	for _, p := range validate6(t, row(60, 56)) {
		found = found || p.Code == "E-DHCP6-5"
	}
	if !found {
		t.Error("60 to 56 was not refused")
	}
}
