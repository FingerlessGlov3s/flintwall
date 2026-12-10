package cli

import (
	"strings"
	"testing"
)

// A refused commit check printed the standing warnings under "error:" beside the real error.
// The error leads, a warning is said as a warning and a standing one as acknowledged earlier. Controls: a body with
// warnings alone reads as before, with no word added, and an error alone is one line.
func TestARefusalSaysItsWarningsAsWarnings(t *testing.T) {
	body := `{"status":"refused","problems":[
		{"severity":"warning","code":"W-NTP-3","path":"/system/ntp/client","message":"every source is a name","standing":true},
		{"severity":"error","code":"E-UNIQUE","path":"/interface/ethernet","field":"default-name","message":"eth0 is already used"},
		{"severity":"warning","code":"W-DHCP-11","path":"/ip/dhcp-client","message":"the port has a static address too"}]}`
	got := strings.Split(ProblemText([]byte(body)), "\n")
	want := []string{
		"E-UNIQUE /interface/ethernet default-name: eth0 is already used",
		"warning (acknowledged earlier): W-NTP-3 /system/ntp/client: every source is a name",
		"warning: W-DHCP-11 /ip/dhcp-client: the port has a static address too",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	only := `{"problems":[{"severity":"warning","code":"W-DHCP-11","path":"/ip/dhcp-client","message":"m"}]}`
	if got := ProblemText([]byte(only)); got != "W-DHCP-11 /ip/dhcp-client: m" {
		t.Errorf("warnings alone: %q", got)
	}
	if got := ProblemText([]byte(`{"problems":[{"severity":"error","code":"E-X","message":"m"}]}`)); got != "E-X: m" {
		t.Errorf("an error alone: %q", got)
	}
}
