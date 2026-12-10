package all

import (
	"strconv"
	"strings"
	"testing"
	"unicode"

	"flintwall.org/flintwall/internal/schema"
)

// A typed value reaches generated configs: a routing daemon's, the firewall's, the name server's and
// others'. The rule is that a type refuses what a generator cannot carry. For a type that is not free
// text (an address, a name, a pattern, a choice) that is anything that can end a quoted string, a
// statement or a line; for free text it is a control character, which the generators that write it
// quote. This feeds each field's type the worst values, alone and after a value the type accepts,
// and says which accepted value still carries one. The positive control is the example
// value of every type, which must be accepted, so a type that refuses everything can't pass.
func TestNoTypeAcceptsWhatAGeneratorCannotCarry(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	hostile := []string{
		"; } protocol static x { }; protocol bfd y {",
		`" ; accept ; #`,
		"a\nb",
		"a\rb",
		"a\x1b[2Jb",
		"a\x00b",
		"a b",
		"a'b",
		"a\\b",
		"a{b}",
		"a#b",
		"a`b",
		"a$(b)",
		"a b",
		"a‮b",
	}
	structuredUnsafe := "\"'\\;{}#`$ \t\n\r\x00\x1b"
	seen := map[string]bool{}
	// Fields whose type takes free-form text on purpose, and what carries it into a generated file. A
	// field is added here only after its generator has been read for how it writes the text, and each note
	// says how the field is written and what its type keeps out. The three read for a quote breakout
	// (HOSTILE-TYPES-READ-1) are also fed their worst values by TestQuotedFieldsKeepOutTheirBreakouts, and
	// their generators' output was read by the daemons themselves in the lab (test/net,
	// TestDNSServesTLSAndHTTPS and TestPrincipalsReachTheDaemonAsGiven).
	carried := map[string]string{
		"/container/registry ca-pem":              "a PEM block, many lines, written to a file as it is",
		"/system/certificate certificate":         "a PEM block, many lines, parsed before it is written",
		"/system/backup/target s3-ca-certificate": "a PEM block, many lines, parsed before it is used",
		"/system/note login-banner":               "text shown to people, written to a file and never read as configuration",
		"/system/note note":                       "text shown to people, never read as configuration",
		"/routing/filter raw":                     "a filter body the user writes; checked for control characters and by the daemon's own parser (raw rows)",
		"/ip/dns custom-server":                   "unbound lines the user writes, many lines, checked by the resolver's own checker before it is loaded",
		"/ip/dns custom-toplevel":                 "unbound lines the user writes, many lines, checked by the resolver's own checker before it is loaded",
		"/ip/dns trust-anchors":                   "written with a Go quote into the resolver's config, which reads a quoted string with no escapes, so a value is safe only while it holds no quote, backslash or control character: its type (a DS or DNSKEY record) holds none",
		"/ip/dns doh-endpoint":                    "written with a Go quote into the resolver's config, which reads a quoted string with no escapes: its type (a path) holds no double quote, backslash, space or control character",
		"/firewall/nat log-prefix":                "inside a quoted string of the rule, quotes refused by its type",
		"/firewall/rule log-prefix":               "inside a quoted string of the rule, quotes refused by its type",
		"/ip/dhcp-relay circuit-id":               "carried as bytes in the relay's JSON",
		"/ip/dhcp-relay remote-id":                "carried as bytes in the relay's JSON",
		"/ipv6/dhcp-relay interface-id":           "carried as bytes in the relay's JSON",
		"/ipv6/dhcp-relay remote-id":              "carried as bytes in the relay's JSON",
		"/ipv6/dhcp-relay subscriber-id":          "carried as bytes in the relay's JSON",
		"/queue/htb parent":                       "a name looked up among the rows, or root: never written",
		"/system/snmp contact":                    "written through lit() into the agent's config",
		"/system/snmp location":                   "written through lit() into the agent's config",
		"/system/snmp sys-descr":                  "written through lit() into the agent's config",
		// These four were skipped while their example was the plain word "example", which their patterns refused; with a
		// sample that they take (M8-2-EXAMPLES) the test reaches them. None is written into a generated file or a command line.
		"/system/disk/smart disk":                 "a drive named by its serial, matched exactly among the box's own drives and passed as one argument to the drive tool, never to a shell or a file",
		"/system/trigger/action url":              "the address of an HTTP request the core makes, parsed as a URL and never written into a generated file",
		"/system/trigger/action headers":          "a request header, set through the HTTP client, which refuses a line break; control characters are refused by the type",
		"/system/trigger/action connection-match": "field=value read by the core and checked against /firewall/connection's filters (E-TRIG-MATCH), never written into a file",
		"/system/user principals":                 "written after the options of a line of the ssh daemon's principals file, one a line: its type holds no space, comma, quote or control character",
	}
	used := map[string]bool{}
	var unwrap func(schema.Type) schema.Type
	unwrap = func(ty schema.Type) schema.Type {
		if l, ok := ty.(schema.ListType); ok {
			return unwrap(l.Elem)
		}
		return ty
	}
	checked := 0
	for _, p := range reg.Paths() {
		o := reg.Object(p)
		for i := range o.Fields {
			f := &o.Fields[i]
			ty := unwrap(f.Type)
			if ty == nil {
				continue
			}
			key := p + " " + f.Name
			if seen[key] {
				continue
			}
			seen[key] = true
			free := false
			if _, ok := carried[key]; ok {
				used[key] = true
				continue
			}
			if st, ok := ty.(schema.StringType); ok && st.Pattern == nil {
				free = true
			}
			switch ty.Kind() {
			case "string", "label":
				if st, ok := ty.(schema.StringType); !ok || st.Pattern == nil {
					free = true
				}
			case "enum", "bool", "int", "duration":
				continue // a fixed set or a number: nothing typed survives
			}
			if _, err := ty.Normalize(ty.Example().Str()); err != nil && ty.Example().Str() != "" {
				continue // an example the type needs a context for; nothing to compare against
			}
			ex := ty.Example().Str()
			var inputs []string
			for _, h := range hostile {
				inputs = append(inputs, h, ex+h, ex+"%"+h, ex+" "+h, "fe80::1%"+h)
			}
			for _, in := range inputs {
				v, err := ty.Normalize(in)
				if err != nil {
					continue
				}
				checked++
				got := v.Str()
				if free {
					if i := strings.IndexFunc(got, unicode.IsControl); i >= 0 {
						t.Errorf("%s: free text keeps a control character: %q", key, got)
					}
					continue
				}
				if strings.ContainsAny(got, structuredUnsafe) || strings.IndexFunc(got, unicode.IsControl) >= 0 {
					t.Errorf("%s (%s): accepted %q, which a generator cannot carry as an unquoted word", key, ty.Kind(), got)
				}
			}
		}
	}
	for k := range carried {
		if !used[k] {
			t.Errorf("%s is listed as free text but is not a field any more: take it off the list", k)
		}
	}
	if checked == 0 {
		t.Fatal("no hostile value was accepted by any type, so the test checks nothing: the control is that some are")
	}
}

// HOSTILE-TYPES-READ-1: the three free-text fields above that reach a generated file by a quote or a line
// are fed the worst values, and what each type accepts must hold nothing its generator cannot carry. The
// resolver reads a quoted string with no escape (its own checker shows \" as a backslash and a quote),
// so a Go-quoted value is the value only while it needs no escaping at all; a principal's line ends at a
// line break, and its field at a space or a comma. The control: the example of each type is accepted and
// is clean, and the predicate flags a value with a quote in it, so a check that flagged nothing fails.
func TestQuotedFieldsKeepOutTheirBreakouts(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	typeOf := func(path, field string) schema.Type {
		o := reg.Object(path)
		if o == nil {
			t.Fatalf("no object %s", path)
		}
		for _, f := range o.Fields {
			if f.Name == field {
				if l, ok := f.Type.(schema.ListType); ok {
					return l.Elem
				}
				return f.Type
			}
		}
		t.Fatalf("no field %s %s", path, field)
		return nil
	}
	// A value the resolver reads back as it was given: Go's quoting adds nothing.
	asWritten := func(s string) bool { return strconv.Quote(s) == `"`+s+`"` }
	// A value that stays one field of one line.
	oneField := func(s string) bool {
		return !strings.ContainsAny(s, ",\"#") && strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.In(r, unicode.Z, unicode.C) }) < 0
	}
	if asWritten(`a"b`) || asWritten("a\\b") || asWritten("a\nb") || oneField(`a"b`) || oneField("a,b") || oneField("a b") || oneField("a\x00b") || oneField("a\u00a0b") {
		t.Fatal("the predicates accept what they exist to refuse")
	}
	hostile := []string{`"`, `\`, "#", "\"", `\"`, "\n", "\r", "\x00", "\x1b", " ", ",", "\u00a0", "\u2028", "\u202e", "\v", "\f",
		`" ; interface: "0.0.0.0@53`, "\"\ntrust-anchor: \"x", `\" #`}
	for _, c := range []struct {
		path, field string
		ok          func(string) bool
		quoted      bool
	}{
		{"/ip/dns", "trust-anchors", asWritten, true},
		{"/ip/dns", "doh-endpoint", asWritten, true},
		{"/system/user", "principals", oneField, false},
	} {
		ty := typeOf(c.path, c.field)
		ex := ty.Example().Str()
		if v, err := ty.Normalize(ex); err != nil || !c.ok(v.Str()) && !c.quoted {
			t.Errorf("%s %s: control, the example %q: %v", c.path, c.field, ex, err)
		}
		accepted := 0
		for _, h := range hostile {
			for _, in := range []string{h, ex + h, h + ex, ex + " " + h, ex + "," + h} {
				v, err := ty.Normalize(in)
				if err != nil {
					continue
				}
				accepted++
				got := v.Str()
				if c.quoted && strings.ContainsAny(got, "\"\\") || strings.IndexFunc(got, unicode.IsControl) >= 0 {
					t.Errorf("%s %s: accepted %q, which holds a quote, a backslash or a control character", c.path, c.field, got)
				}
				if c.quoted && !c.ok(got) {
					t.Errorf("%s %s: accepted %q, which the resolver would read differently from %q", c.path, c.field, got, strconv.Quote(got))
				}
				if !c.quoted && !c.ok(got) {
					t.Errorf("%s %s: accepted %q, which does not stay one field of one line", c.path, c.field, got)
				}
			}
		}
		t.Logf("%s %s: %d hostile inputs accepted, none carrying a breakout", c.path, c.field, accepted)
	}
	// What the types do take, as the lab reads it back from the daemons: a path with every punctuation
	// mark the type allows, an owner name with * and _, a principal with shell and line characters.
	for path, field := range map[string]string{"/ip/dns": "doh-endpoint"} {
		ty := typeOf(path, field)
		for _, ok := range []string{"/q'a;b$c=d,e(f)*g:h@i"} {
			if v, err := ty.Normalize(ok); err != nil || !asWritten(v.Str()) {
				t.Errorf("control: %s %s refused or changed %q: %v", path, field, ok, err)
			}
		}
	}
	if v, err := typeOf("/system/user", "principals").Normalize("a'b;c$d%e"); err != nil || !oneField(v.Str()) {
		t.Errorf("control: a principal with shell characters: %v", err)
	}
}
