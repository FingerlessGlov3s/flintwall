package firewall_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A-4500: every value of an enum that the core refuses on one family carries a condition a form reads, so the
// form never offers "nptv6" on an IPv4 NAT row; and every such condition is one the core does refuse, so a
// client that ignores the form is still refused (fail closed). The policy is the core's own validator, not the
// conditions: a value is invalid for a family when a row with it on that family has an error that the same row
// on another family does not have and that another value on that family does not have either (so neither the
// value alone nor the family alone causes it). Every object with a family field of both, ipv4 and ipv6 is
// covered, so a new one is checked with no change here.

type key struct{ code, field string }

func errorKeys(t *testing.T, path string, fields map[string]any) map[key]bool {
	t.Helper()
	out := map[key]bool{}
	for _, p := range problems(t, wr(row(path, fields)), nil, "") {
		if p.Severity == schema.SevError && p.Path == path {
			out[key{p.Code, p.Field}] = true
		}
	}
	return out
}

// baseRow is a row of the object with its required fields at their examples: what every case adds to.
func baseRow(o *schema.Object) map[string]any {
	f := map[string]any{}
	for _, x := range o.Fields {
		if x.Required {
			var v any
			b, _ := x.Type.Example().MarshalJSON()
			d := json.NewDecoder(bytes.NewReader(b))
			d.UseNumber()
			_ = d.Decode(&v)
			f[x.Name] = v
		}
	}
	return f
}

func with(base map[string]any, k string, v any, k2 string, v2 any) map[string]any {
	out := map[string]any{}
	for a, b := range base {
		out[a] = b
	}
	out[k] = v
	out[k2] = v2
	return out
}

// allowedByConditions is whether the schema lets value v of field on a row of family fam: the field's value
// conditions on family, and family's value conditions on the field. Conditions on other fields are not this
// pair's (tcp-reset's on protocol).
func allowedByConditions(o *schema.Object, field, v, fam string) bool {
	norm := func(n, s string) schema.Value {
		val, _ := o.Field(n).Type.Normalize(s)
		return val
	}
	only := func(cond string, vals map[string]string) func(string) schema.Value {
		return func(n string) schema.Value {
			if n != cond {
				return o.Field(n).DefaultValue()
			}
			return norm(n, vals[n])
		}
	}
	vals := map[string]string{field: v, "family": fam}
	ok := true
	for _, ow := range o.Field(field).OptionWhen {
		if ow.Value == v && ow.When.Field == "family" {
			ok = ok && o.Field(field).OptionAllowed(o, v, only("family", vals))
		}
	}
	for _, ow := range o.Field("family").OptionWhen {
		if ow.Value == fam && ow.When.Field == field {
			ok = ok && o.Field("family").OptionAllowed(o, fam, only(field, vals))
		}
	}
	return ok
}

func TestEveryFamilyInvalidValueHasACondition(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	fams := []string{"both", "ipv4", "ipv6"}
	objects, checked, invalid := 0, 0, 0
	for _, path := range reg.Paths() {
		o := reg.Object(path)
		ff := o.Field("family")
		if o.View || ff == nil || !slices.Equal(ff.Type.Meta().Values, fams) {
			continue
		}
		objects++
		base := baseRow(o)
		for _, f := range o.Fields {
			vals := f.Type.Meta().Values
			if f.Name == "family" || f.Type.Kind() != "enum" || len(vals) < 2 {
				continue
			}
			errs := map[string]map[string]map[key]bool{}
			for _, v := range vals {
				errs[v] = map[string]map[key]bool{}
				for _, fam := range fams {
					errs[v][fam] = errorKeys(t, path, with(base, f.Name, v, "family", fam))
				}
			}
			for _, v := range vals {
				for _, fam := range fams {
					checked++
					// What this value on this family has that it has on some other family, and that some other
					// value has on this family, is not this pair's doing.
					var own []key
					for k := range errs[v][fam] {
						onOther := true
						for _, f2 := range fams {
							if f2 != fam && !errs[v][f2][k] {
								onOther = false
							}
						}
						byOther := true
						for _, v2 := range vals {
							if v2 != v && !errs[v2][fam][k] {
								byOther = false
							}
						}
						if !onOther && !byOther {
							own = append(own, k)
						}
					}
					allowed := allowedByConditions(o, f.Name, v, fam)
					if len(own) > 0 {
						invalid++
					}
					if len(own) > 0 && allowed {
						t.Errorf("%s %s=%s on family=%s: the core refuses it (%v), and the schema offers it with no condition", path, f.Name, v, fam, own)
					}
					// Fail closed: a value the conditions take off the form is one the core refuses.
					if len(own) == 0 && !allowed {
						t.Errorf("%s %s=%s on family=%s: the schema's conditions say it is not allowed, and the core takes it", path, f.Name, v, fam)
					}
				}
			}
		}
	}
	// The policy found something to check: the firewall's rule, NAT and mangle at least, and the values the
	// core refuses by family (the NAT actions and the mangle TTL actions among them).
	if objects < 3 || invalid < 6 {
		t.Errorf("checked %d objects, %d value and family pairs, %d invalid: the test found too little to check", objects, checked, invalid)
	}
	t.Logf("%d objects, %d value and family pairs, %d the core refuses", objects, checked, invalid)
}

// The NAT form's case from the owner: nptv6 is not offered on an IPv4 row, and is on an IPv6 one (the control);
// both on IPv6 and IPv4. The core refuses nptv6 on family=ipv4 with its own code.
func TestNPTv6IsOfferedForIPv6Alone(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	n := reg.Object(fw.NATPath)
	// The action's own condition, which the form reads to offer the value (the family's conditions are the
	// family field's own, read for its values).
	for fam, want := range map[string]bool{"ipv4": false, "both": false, "ipv6": true} {
		f := fam
		got := n.Field("action").OptionAllowed(n, "nptv6", func(name string) schema.Value {
			if name != "family" {
				return schema.Value{}
			}
			v, _ := n.Field("family").Type.Normalize(f)
			return v
		})
		if got != want {
			t.Errorf("nptv6 on family=%s offered %v, want %v", fam, got, want)
		}
	}
	if got := errorKeys(t, fw.NATPath, m{"action": "nptv6", "family": "ipv4", "out-interface": "wan0", "inside-prefix": "fd00:1::/48", "outside-prefix": "2001:db8:1::/48"}); !got[key{"E-FW-49", "family"}] {
		t.Errorf("nptv6 on ipv4 not refused with E-FW-49: %v", got)
	}
	if got := errorKeys(t, fw.NATPath, m{"action": "nptv6", "family": "ipv6", "out-interface": "wan0", "inside-prefix": "fd00:1::/48", "outside-prefix": "2001:db8:1::/48"}); len(got) != 0 {
		t.Errorf("a whole nptv6 row on ipv6 refused (the control): %v", got)
	}
}

// A match of one family on a row of the other alone could never match, so it is refused (E-WHEN), IPv4's and
// IPv6's matches each; on the family it belongs to, or on both, it is taken (the controls).
func TestOneFamilysMatchOnTheOtherFamilyIsRefused(t *testing.T) {
	cases := []struct {
		field, value, bad, good string
	}{
		{"ttl", "64", "ipv6", "ipv4"},
		{"ipv4-options", "rr", "ipv6", "both"},
		{"realm", "", "ipv6", "ipv4"},
		{"hop-limit", "64", "ipv4", "ipv6"},
		{"flow-label", "", "ipv4", "both"},
		{"ip-header", "hop", "ipv4", "ipv6"},
	}
	for _, c := range cases {
		var v any = c.value
		switch c.field {
		case "realm", "flow-label":
			v = 7
		case "ipv4-options", "ip-header":
			v = []string{c.value}
		}
		for _, path := range []string{fw.RulePath, fw.ManglePath} {
			fields := func(fam string) m {
				f := m{c.field: v, "family": fam}
				if path == fw.RulePath {
					f["from"], f["to"] = "any", "any"
				} else {
					f["chain"], f["action"] = "forward", "mark-packet"
					f["new-packet-mark"] = "x"
				}
				return f
			}
			if got := errorKeys(t, path, fields(c.bad)); !got[key{"E-WHEN", c.field}] {
				t.Errorf("%s %s on family=%s not refused: %v", path, c.field, c.bad, got)
			}
			if got := errorKeys(t, path, fields(c.good)); got[key{"E-WHEN", c.field}] {
				t.Errorf("%s %s on family=%s refused (the control): %v", path, c.field, c.good, got)
			}
		}
	}
	_ = fmt.Sprint
}

// tcp-reset answers TCP alone: offered with protocol=tcp, and not otherwise, which the core refuses (E-FW-15).
func TestTCPResetIsOfferedForTCPAlone(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	r := reg.Object(fw.RulePath)
	allowed := func(protos ...any) bool {
		return r.Field("reject-with").OptionAllowed(r, "tcp-reset", func(n string) schema.Value {
			if n != "protocol" || protos == nil {
				return schema.Value{}
			}
			v, _ := r.Field("protocol").Type.Normalize(protos)
			return v
		})
	}
	if !allowed("tcp") || allowed("udp") || allowed() || allowed("tcp", "udp") {
		t.Errorf("tcp-reset offered: tcp %v, udp %v, none %v, tcp and udp %v", allowed("tcp"), allowed("udp"), allowed(), allowed("tcp", "udp"))
	}
	if !allowed("tcp") {
		t.Error("the control: tcp-reset with protocol=tcp")
	}
	for _, p := range [][]string{{"udp"}, {"tcp", "udp"}} {
		if got := errorKeys(t, fw.RulePath, m{"from": "any", "to": "any", "action": "reject", "reject-with": "tcp-reset", "protocol": p}); !got[key{"E-FW-15", "reject-with"}] {
			t.Errorf("tcp-reset with protocol %v not refused: %v", p, got)
		}
	}
	if got := errorKeys(t, fw.RulePath, m{"from": "any", "to": "any", "action": "reject", "reject-with": "tcp-reset", "protocol": []string{"tcp"}}); got[key{"E-FW-15", "reject-with"}] {
		t.Errorf("tcp-reset with protocol=tcp refused (the control): %v", got)
	}
}

// A pair's own reject-with has no tcp-reset (A-4620): its default row matches every protocol, so the choice was always
// refused. A rule's still has it (the control), and every ICMP answer is still the pair's.
func TestAPairsRejectWithHasNoTCPReset(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	pair, rule := reg.Object(fw.PolicyPath).Field("reject-with"), reg.Object(fw.RulePath).Field("reject-with")
	if _, err := pair.Type.Normalize("tcp-reset"); err == nil {
		t.Error("a pair takes tcp-reset")
	}
	if _, err := rule.Type.Normalize("tcp-reset"); err != nil {
		t.Errorf("a rule refuses tcp-reset (the control): %v", err)
	}
	for _, v := range []string{"icmp-admin-prohibited", "icmp-no-route", "icmp-address-unreachable", "icmp-port-unreachable"} {
		if _, err := pair.Type.Normalize(v); err != nil {
			t.Errorf("a pair refuses %s: %v", v, err)
		}
	}
}
