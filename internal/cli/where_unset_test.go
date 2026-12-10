package cli

import "testing"

// A field with no value is not equal to any value, whatever its kind. Each kind has a row
// with the field set as the control, so the same terms give the answers they should for a value.
func TestWhereUnsetValueMatchesNothing(t *testing.T) {
	dur := TypeMeta{Kind: "duration"}
	num := TypeMeta{Kind: "int"}
	ip := TypeMeta{Kind: "ip"}
	pfx := TypeMeta{Kind: "prefix"}
	for _, c := range []struct {
		name  string
		typ   TypeMeta
		value any
		terms map[string]bool // term to whether it is true of the row
	}{
		{"duration unset", dur, "", map[string]bool{"f=5m": false, "f!=5m": true, "f<5m": false, "f>5m": false, "f<=5m": false, "f>=5m": false, "f=": true}},
		{"duration set", dur, "30s", map[string]bool{"f=5m": false, "f!=5m": true, "f<5m": true, "f>5m": false, "f<=5m": true, "f>=5m": false, "f=30s": true}},
		{"int unset", num, "", map[string]bool{"f=5": false, "f!=5": true, "f<5": false, "f>5": false, "f<=5": false, "f>=5": false}},
		{"int set", num, "3", map[string]bool{"f=5": false, "f!=5": true, "f<5": true, "f>=5": false, "f=3": true}},
		{"ipv4 unset", ip, "", map[string]bool{"f=192.0.2.1": false, "f!=192.0.2.1": true, "f<=192.0.2.1": false}},
		{"ipv4 set", ip, "192.0.2.1", map[string]bool{"f=192.0.2.1": true, "f!=192.0.2.1": false, "f<=192.0.2.1": true}},
		{"ipv6 unset", ip, "", map[string]bool{"f=2001:db8::1": false, "f!=2001:db8::1": true, "f>=2001:db8::1": false}},
		{"ipv6 set", ip, "2001:db8::1", map[string]bool{"f=2001:DB8:0::1": true, "f!=2001:db8::1": false, "f>=2001:db8::1": true}},
		{"prefix unset", pfx, "", map[string]bool{"f=2001:db8::/32": false, "f!=2001:db8::/32": true}},
		{"prefix set", pfx, "198.51.100.0/24", map[string]bool{"f=198.51.100.0/24": true, "f!=198.51.100.0/24": false}},
	} {
		for term, want := range c.terms {
			e, err := ParseWhere(splitWords(term))
			if err != nil {
				t.Fatalf("%s %s: %v", c.name, term, err)
			}
			got, err := e.Eval(Row{"f": {Type: c.typ, Value: c.value}})
			if err != nil {
				t.Errorf("%s %s: %v", c.name, term, err)
				continue
			}
			if got != want {
				t.Errorf("%s %s: %v, want %v", c.name, term, got, want)
			}
		}
	}
}
