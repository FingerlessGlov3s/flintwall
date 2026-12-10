package ppp

import (
	"strings"
	"testing"
)

// A concentrator's name with control characters is shown as escapes in the logged detail
// and in what is kept. Controls: a plain name and an address are unchanged.
func TestAHookValueFromThePeerHasNoControlCharacters(t *testing.T) {
	env := map[string]string{"ACNAME": "ac\x1b[2J\nname", "MACREMOTE": "02:00:5e:00:53:01", "IPLOCAL": "192.0.2.7", "LLLOCAL": "fe80::1"}
	got := describeEnv(env, "IPLOCAL", "LLLOCAL", "ACNAME", "MACREMOTE")
	for _, b := range []byte(strings.ReplaceAll(got, "\n", "N")) {
		if b < 0x20 || b == 0x7f {
			t.Fatalf("a control byte %#x in %q", b, got)
		}
	}
	for _, want := range []string{`acname=ac\x1b[2J`, "iplocal=192.0.2.7", "lllocal=fe80::1", "macremote=02:00:5e:00:53:01"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
	if hookValue("plain-ac") != "plain-ac" || hookValue("2001:db8::1") != "2001:db8::1" {
		t.Error("a plain value was changed")
	}
}
