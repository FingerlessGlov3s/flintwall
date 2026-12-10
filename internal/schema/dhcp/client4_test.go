package dhcp_test

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	dschema "flintwall.org/flintwall/internal/schema/dhcp"
)

// E-DHCP-29: free text can't hold the mark where the box fills in a secret. The control is ordinary
// text with an at sign.
func TestClientFreeTextRefusesSecretMark(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	check := func(v string) bool {
		o := reg.Object(dschema.DHCP4ClientPath)
		r := schema.NewRow("01HZZZZZZZZZZZZZZZZZZZZ001", "")
		for k, x := range map[string]any{"interface": "wan0", "vendor-class": v} {
			nv, err := o.Field(k).Type.Normalize(x)
			if err != nil {
				t.Fatal(err)
			}
			r = r.With(k, nv)
		}
		b := schema.EmptyConfig().Edit()
		b.Put(dschema.DHCP4ClientPath, r)
		for _, p := range schema.Errors(schema.ValidateRows(reg, b.Done())) {
			if p.Code == "E-DHCP-29" {
				return true
			}
		}
		return false
	}
	if check("a@@b") {
		t.Error("ordinary text was refused")
	}
	if !check("x@@secret(secret:01J0000000000000000000LEAK)@@") {
		t.Error("the secret mark was not refused")
	}
}
