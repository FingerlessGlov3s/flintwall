//go:build !schematest

package all

import (
	"fmt"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// The version 1 to 2 migration (A-3057, A-3058), read through the real registry as a stored config is:
// the old yes/no of scrub-own-communities and the one alias-lengths of a prefix list come out as the
// settings of this build. Each case is a version 1 row and what a person reads from it after the upgrade;
// the rows that must not change are the controls.
func TestMigrationV2(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	id := func(n int) string { return fmt.Sprintf("01J%023d", n) }
	row := func(n int, fields string) string { return fmt.Sprintf(`{"id":%q,"fields":%s}`, id(n), fields) }
	doc := `{"schema-version":1,"objects":{
	"/routing/bgp/peer":[
	  ` + row(1, `{"name":"stored-yes","scrub-own-communities":true}`) + `,
	  ` + row(2, `{"name":"stored-no","scrub-own-communities":false}`) + `,
	  ` + row(3, `{"name":"customer","role":"customer"}`) + `,
	  ` + row(4, `{"name":"rs","role":"rs-client"}`) + `,
	  ` + row(5, `{"name":"provider","role":"provider"}`) + `,
	  ` + row(6, `{"name":"plain"}`) + `,
	  ` + row(7, `{"name":"customer-no","role":"customer","scrub-own-communities":false}`) + `,
	  ` + row(14, `{"name":"cust-of-no","role":"customer","template":"`+id(15)+`"}`) + `,
	  ` + row(16, `{"name":"cust-of-plain","role":"customer","template":"`+id(17)+`"}`) + `,
	  ` + row(18, `{"name":"cust-of-yes","role":"rs-client","template":"`+id(19)+`"}`) + `],
	"/routing/bgp/template":[
	  ` + row(8, `{"name":"cust-template","role":"customer"}`) + `,
	  ` + row(15, `{"name":"no-template","scrub-own-communities":false}`) + `,
	  ` + row(17, `{"name":"plain-template","role":"provider"}`) + `,
	  ` + row(19, `{"name":"yes-template","scrub-own-communities":true}`) + `],
	"/routing/prefix-list":[
	  ` + row(9, `{"name":"v6only","alias-lengths":"{48,64}"}`) + `,
	  ` + row(10, `{"name":"v4range","alias-lengths":"{24,28}"}`) + `,
	  ` + row(11, `{"name":"plus","alias-lengths":"+"}`) + `,
	  ` + row(12, `{"name":"none"}`) + `,
	  ` + row(13, `{"name":"both-set","alias-lengths":"{24,28}","alias-lengths-ipv6":"{64,96}"}`) + `]}}`
	cfg, ps, err := schema.DecodeConfig(reg, []byte(doc))
	if err != nil || len(ps) != 0 {
		t.Fatalf("decode: %v %v", err, ps)
	}
	get := func(path string, n int, field string) string {
		r, ok := cfg.Row(path, id(n))
		if !ok {
			t.Fatalf("no row %s %d", path, n)
		}
		return r.Get(field).Str()
	}
	peer, tmpl, pl := "/routing/bgp/peer", "/routing/bgp/template", "/routing/prefix-list"
	for _, c := range []struct {
		path  string
		n     int
		field string
		want  string
	}{
		{peer, 1, "scrub-own-communities", "yes"}, {peer, 2, "scrub-own-communities", "no"},
		// A customer and a route-server client scrubbed before, and still do.
		{peer, 3, "scrub-own-communities", "yes"}, {peer, 4, "scrub-own-communities", "yes"}, {tmpl, 8, "scrub-own-communities", "yes"},
		{peer, 7, "scrub-own-communities", "no"},
		// A peer whose template said no scrubbed nothing, and the upgrade must not turn it on; a template
		// that stored nothing or yes leaves it scrubbing, as before.
		{peer, 14, "scrub-own-communities", ""}, {tmpl, 15, "scrub-own-communities", "no"},
		{peer, 16, "scrub-own-communities", "yes"}, {peer, 18, "scrub-own-communities", "yes"},
		// Controls: a role that scrubs by default, and no role, store nothing.
		{peer, 5, "scrub-own-communities", ""}, {peer, 6, "scrub-own-communities", ""},
		{pl, 9, "alias-lengths", ""}, {pl, 9, "alias-lengths-ipv6", "{48,64}"},
		{pl, 10, "alias-lengths", "{24,28}"}, {pl, 10, "alias-lengths-ipv6", "{24,28}"},
		{pl, 11, "alias-lengths", "+"}, {pl, 11, "alias-lengths-ipv6", "+"},
		{pl, 12, "alias-lengths", ""}, {pl, 12, "alias-lengths-ipv6", ""},
		{pl, 13, "alias-lengths", "{24,28}"}, {pl, 13, "alias-lengths-ipv6", "{64,96}"},
	} {
		if got := get(c.path, c.n, c.field); got != c.want {
			t.Errorf("%s row %d %s: %q, want %q", c.path, c.n, c.field, got, c.want)
		}
	}
	// A config already at version 2 is read as it is.
	cfg2, ps, err := schema.DecodeConfig(reg, []byte(`{"schema-version":2,"objects":{"/routing/bgp/peer":[`+row(1, `{"name":"c","role":"customer"}`)+`]}}`))
	if err != nil || len(ps) != 0 {
		t.Fatalf("decode 2: %v %v", err, ps)
	}
	if r, _ := cfg2.Row(peer, id(1)); r.Get("scrub-own-communities").Str() != "" {
		t.Error("a version 2 row was migrated again")
	}
}

// A sensor limit that was a free text parsed as a float is now a plain number. A stored
// value the old reading took is rewritten in the new form, and one it ignored is dropped, so the
// stored config still reads. The rows that already fit are the controls.
func TestMigrationV2SensorLimits(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	id := func(n int) string { return fmt.Sprintf("01J%023d", n) }
	row := func(n int, fields string) string { return fmt.Sprintf(`{"id":%q,"fields":%s}`, id(n), fields) }
	doc := `{"schema-version":1,"objects":{"/system/health/sensor":[
	  ` + row(1, `{"sensor":"a","warn":"+85","crit":"1e2"}`) + `,
	  ` + row(2, `{"sensor":"b","warn":"85.","crit":".5"}`) + `,
	  ` + row(3, `{"sensor":"c","warn":"hot","crit":"nan"}`) + `,
	  ` + row(4, `{"sensor":"d","warn":"85","crit":"-5.5"}`) + `,
	  ` + row(5, `{"sensor":"e","warn":" 72.5 ","crit":"inf"}`) + `,
	  ` + row(6, `{"sensor":"f","warn":"1e12","crit":"0.0000001"}`) + `]}}`
	cfg, ps, err := schema.DecodeConfig(reg, []byte(doc))
	if err != nil || len(ps) != 0 {
		t.Fatalf("decode: %v %v", err, ps)
	}
	p := "/system/health/sensor"
	for _, c := range []struct {
		n           int
		warn, crit string
	}{
		{1, "85", "100"}, {2, "85", "0.5"}, {3, "", ""}, {4, "85", "-5.5"}, {5, "", ""},
		// Text with spaces round it was ignored, so it goes. Too large or too fine to fit the pattern: dropped, as text was.
		{6, "", ""},
	} {
		r, ok := cfg.Row(p, id(c.n))
		if !ok {
			t.Fatalf("no row %d", c.n)
		}
		if got := r.Get("warn").Str(); got != c.warn {
			t.Errorf("row %d warn: %q, want %q", c.n, got, c.warn)
		}
		if got := r.Get("crit").Str(); got != c.crit {
			t.Errorf("row %d crit: %q, want %q", c.n, got, c.crit)
		}
	}
	// Control: a config already at version 2 is read as it is, so a bad value there is still a problem.
	_, ps, err = schema.DecodeConfig(reg, []byte(`{"schema-version":2,"objects":{"/system/health/sensor":[`+row(1, `{"sensor":"a","warn":"+85"}`)+`]}}`))
	if err != nil || len(ps) == 0 {
		t.Errorf("a version 2 value outside the pattern was accepted: %v %v", err, ps)
	}
}
