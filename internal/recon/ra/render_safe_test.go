package ra

import (
	"strings"
	"testing"
	"time"
)

// A value that would add a directive or split an entry never reaches radvd.conf, whatever the
// schema let through. Each hostile case has a good neighbour that is written (control),
// and the clients and source addresses are IPv6 on both sides of the line.
func TestRenderKeepsHostileValuesOutOfTheConfig(t *testing.T) {
	s := IfaceSpec{Name: "lan0", Advertise: true, MinInterval: 30, MaxInterval: 100,
		DNSSL:    []string{"lan.example.net", "a.example; AdvDefaultLifetime 0", "b.example }", "c d.example", "e..example", `f".example`, "ok-2.example"},
		Clients:  []string{"2001:db8::1", "!2001:db8::2", "2001:db8::3; AdvDefaultLifetime 0", "192.0.2.1", "fe80::1%eth0"},
		SrcAddrs: []string{"fe80::1", "fe80::2;\nAdvDefaultLifetime 0", "198.51.100.1"}}
	text := Render([]IfaceSpec{s}, time.Unix(1700000000, 0))
	directives := 0
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "AdvDefaultLifetime") && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			directives++
		}
	}
	if directives != 1 { // the interface's own line
		t.Errorf("a value added a directive:\n%s", text)
	}
	for _, bad := range []string{"; AdvDefaultLifetime 0", "b.example }", "c d.example", "e..example", `f"`, "192.0.2.1", "198.51.100.1", "%eth0", "AdvDefaultLifetime 0\n"} {
		for _, line := range strings.Split(text, "\n") {
			if strings.Contains(line, bad) && !strings.HasPrefix(strings.TrimSpace(line), "#") {
				t.Errorf("%q written outside a comment: %q", bad, line)
			}
		}
	}
	for _, good := range []string{"DNSSL lan.example.net ok-2.example {", "\t2001:db8::1;", "\t!2001:db8::2;", "\tfe80::1;"} {
		if !strings.Contains(text, good) {
			t.Errorf("control %q missing:\n%s", good, text)
		}
	}
}
