package dns_test

import (
	"fmt"
	"testing"

	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// Every directive A-2060 lists is refused, in both fields, and an ordinary one beside it is not
// (the positive control). The values include IPv6 addresses, whose colons must not be read as a
// directive.
func TestCustomRefusesEachListedDirective(t *testing.T) {
	for _, d := range []string{"include", "include-toplevel", "username", "chroot", "directory", "pidfile", "logfile",
		"python-script", "dynlib-file", "control-interface", "module-config"} {
		for _, top := range []bool{false, true} {
			text := fmt.Sprintf("harden-glue: no\n\t%s: /x\naccess-control: 2001:db8::/32 allow", d)
			got := dnss.CheckCustom(text, top)
			if len(got) != 1 || got[0].Code != "E-DNS-28" || got[0].Line != 2 {
				t.Errorf("%s (toplevel %v): %+v", d, top, got)
			}
			ok := fmt.Sprintf("harden-glue: no\naccess-control: 2001:db8::/32 allow\naccess-control: 192.0.2.0/24 allow # %s", "fine")
			if got := dnss.CheckCustom(ok, top); len(got) != 0 {
				t.Errorf("control for %s refused: %+v", d, got)
			}
		}
	}
}

func TestCustomDirectiveSpellings(t *testing.T) {
	for name, text := range map[string]string{
		"upper case":          "INCLUDE: /x",
		"mixed":               "Chroot: /",
		"after another":       "verbosity: 1 include: /x",
		"after a quoted #":    `local-zone-tag: "a # b" include: /x`,
		"no space after":      "include:/x",
		"tab indent":          "\t\tinclude: /x",
		"carriage return":     "verbosity: 1\r\ninclude: /x\r\n",
		"as a clause's value": "remote-control:\n\tcontrol-interface: /run/x.sock",
	} {
		got := dnss.CheckCustom(text, true)
		if len(got) == 0 || got[0].Code != "E-DNS-28" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A comment line that names one is skipped, and a word that only starts like one is not it.
	for name, text := range map[string]string{
		"comment line":   "# include: /x\nverbosity: 1",
		"indented":       "   # username: root",
		"longer name":    "includes: yes",
		"inside a value": "local-data: \"a.example. 300 IN TXT v=spf1\"",
	} {
		if got := dnss.CheckCustom(text, true); len(got) != 0 {
			t.Errorf("%s refused: %+v", name, got)
		}
	}
}

func TestCustomClauseHeaderOnlyInServerText(t *testing.T) {
	headers := []string{"server", "remote-control", "forward-zone", "stub-zone", "auth-zone", "view", "python", "dynlib", "rpz", "cachedb", "dnstap", "dnscrypt"}
	for _, h := range headers {
		text := fmt.Sprintf("verbosity: 1\n%s:\n\tname: x", h)
		got := dnss.CheckCustom(text, false)
		if len(got) != 1 || got[0].Code != "E-DNS-29" || got[0].Line != 2 {
			t.Errorf("%s in custom-server: %+v", h, got)
		}
		// The same text is whole clauses in custom-toplevel: allowed there, apart from the refused directives.
		if got := dnss.CheckCustom(text, true); len(got) != 0 {
			t.Errorf("%s in custom-toplevel refused: %+v", h, got)
		}
	}
	// A header the list does not know is still one: a word with a colon alone on its line.
	if got := dnss.CheckCustom("some-new-clause:\n", false); len(got) != 1 || got[0].Code != "E-DNS-29" {
		t.Errorf("an unknown header: %+v", got)
	}
	// A directive with its value, IPv4 and IPv6, is not one.
	if got := dnss.CheckCustom("private-address: 2001:db8::/32\nprivate-address: 192.0.2.0/24\nport: 5353", false); len(got) != 0 {
		t.Errorf("directives refused: %+v", got)
	}
}

// A directive glued to a closing quote is a directive to the resolver. Each form is
// refused in both fields; the controls are a quoted value that holds the directive's name, and the
// same value with white space before the directive, which the old reading already handled.
func TestCustomRefusesDirectiveAfterClosingQuote(t *testing.T) {
	for _, text := range []string{
		`log-identity: "x"username: ""`,
		`log-identity: "x"chroot: ""`,
		`log-identity: 'x'include: "/etc/shadow"`,
		`log-identity: "x"pidfile: /x`,
		`log-identity: "x"logfile: /x`,
		`log-identity: "x"module-config: "x"`,
		`log-identity: "x"dynlib-file: "x"`,
		`local-data: "a.example. A 192.0.2.1""x"username: ""`,
		`local-data: "a.example. AAAA 2001:db8::1"chroot: ""`,
	} {
		for _, top := range []bool{false, true} {
			got := dnss.CheckCustom(text, top)
			found := false
			for _, r := range got {
				found = found || r.Code == "E-DNS-28"
			}
			if !found {
				t.Errorf("%q (toplevel %v) not refused: %+v", text, top, got)
			}
		}
	}
	for _, ok := range []string{
		`log-identity: "x"`,
		`local-data: "a.example. AAAA 2001:db8::1" # note`,
		`local-data: "a.example. A 192.0.2.1"`,
		`local-zone: "example." static`,
	} {
		if got := dnss.CheckCustom(ok, false); len(got) != 0 {
			t.Errorf("control %q refused: %+v", ok, got)
		}
	}
}
