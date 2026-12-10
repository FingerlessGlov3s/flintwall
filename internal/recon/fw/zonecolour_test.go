package fw

import (
	"regexp"
	"testing"

	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// T-UI-11: a zone's colour is for display only (06-webui.md, Zone colours): changing it compiles to the same
// ruleset, so the commit has nothing for the firewall to do. The config is compiled for real, with rules of both
// families; rows get fresh ids each time, so ids are taken out before the texts are compared. The control is the
// same config with one rule's port changed, which must compile to a different ruleset.
func TestZoneColourChangesNoRuleset(t *testing.T) {
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	ids := regexp.MustCompile(`[0-7][0-9A-HJKMNP-TV-Z]{25}`)
	compile := func(lan, wan, port string) string {
		t.Helper()
		e := effectiveOf(t, map[string][]map[string]any{
			fwschema.ZonePath:   {{"name": "LAN", "interfaces": []string{"lan0"}, "color": lan}, {"name": "WAN", "interfaces": []string{"wan0"}, "color": wan}},
			fwschema.PolicyPath: {{"from": "LAN", "to": "WAN"}},
			fwschema.RulePath: {
				{"name": "web-v4", "from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{port}, "dst-address": []string{"192.0.2.0/24"}},
				{"name": "dns-v6", "from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"53"}, "dst-address": []string{"2001:db8::/32"}},
			},
		})
		d, err := f.Compile(e)
		if err != nil {
			t.Fatal(err)
		}
		return ids.ReplaceAllString(d.Text, "(id)")
	}
	green := compile("green", "red", "443")
	if len(green) < 200 {
		t.Fatalf("the compiled ruleset is %d bytes: nothing was compiled", len(green))
	}
	if blue := compile("blue", "orange", "443"); blue != green {
		t.Errorf("a colour change changed the ruleset:\n--- green, red\n%s\n--- blue, orange\n%s", green, blue)
	}
	if none := compile("none", "grey", "443"); none != green {
		t.Error("no colour against a colour changed the ruleset")
	}
	if ctl := compile("green", "red", "8443"); ctl == green {
		t.Error("control: a rule's port changed and the ruleset did not: the comparison can't fail")
	}
}
