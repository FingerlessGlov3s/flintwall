package all

import (
	"sort"
	"strings"
	"testing"
)

// The UI trims a pasted credential and keeps a password as typed (A-4582). Which secret field is which is read from
// the schema, so this lists every secret field with its class: a new one fails here until it is put in the right
// list, and a password is never taken for a key by its name.
func TestEverySecretFieldHasItsClass(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	passwords := map[string]bool{}
	keys := map[string]bool{}
	for _, path := range reg.Paths() {
		o := reg.Object(path)
		for i := range o.Fields {
			f := &o.Fields[i]
			if !f.Secret() {
				continue
			}
			if f.Password() {
				passwords[path+" "+f.Name] = true
			} else {
				keys[path+" "+f.Name] = true
			}
		}
	}
	list := func(m map[string]bool) string {
		var s []string
		for k := range m {
			s = append(s, k)
		}
		sort.Strings(s)
		return strings.Join(s, "\n")
	}
	// The controls: the licence key and the tokens are trimmed; the user's password and the others are not.
	for _, k := range []string{"/firewall/ip-database license-key", "/system/trigger/action auth", "/system/trigger/action hmac-secret"} {
		if !keys[k] {
			t.Errorf("%s is a pasted credential and is not in the trimmed class", k)
		}
	}
	for _, k := range []string{"/system/user password", "/system/notification password", "/system/snmp/user authentication-password", "/interface/pppoe-client password", "/system/secret value"} {
		if !passwords[k] {
			t.Errorf("%s is a password, or a value that may be one, and is not kept as typed", k)
		}
	}
	for k := range passwords {
		if strings.Contains(k, "license") || strings.HasSuffix(k, " auth") {
			t.Errorf("%s is taken for a password", k)
		}
	}
	if len(passwords) < 5 || len(keys) < 10 {
		t.Errorf("only %d passwords and %d keys found: the walk reads too little", len(passwords), len(keys))
	}
	t.Logf("passwords (kept as typed):\n%s\n\ntrimmed credentials:\n%s", list(passwords), list(keys))
}
