package nft

import (
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A-2662: connection-log-drop-noise leaves out the records of denied connections only. The same
// configuration without the list is the control: every record is there.
func TestDropNoiseLeavesAcceptedRecords(t *testing.T) {
	base := func(noise []string) *Output {
		rows := map[string][]map[string]any{fw.ZonePath: zones(), fw.RulePath: {
			{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "acc"},
			{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"25"}, "action": "drop", "name": "drp"},
		}}
		if noise != nil {
			rows[fw.SetPath] = []map[string]any{{"connection-log-drop-noise": noise}}
		}
		return compile(t, rows)
	}
	logged := func(o *Output, rule string) bool {
		for _, m := range o.Log {
			if m.Kind == "rule" && m.Name == rule && m.From == "LAN" && m.To == "WAN" {
				return true
			}
		}
		return false
	}
	const deniedDefault = "ct state new limit rate"
	ctl := base(nil)
	if !logged(ctl, "acc") || !logged(ctl, "drp") || !strings.Contains(chain(t, ctl, "pair_LAN.WAN"), deniedDefault) {
		t.Fatalf("control: the accepted rule %v, the drop rule %v, the default's denied record %v", logged(ctl, "acc"), logged(ctl, "drp"), strings.Contains(chain(t, ctl, "pair_LAN.WAN"), deniedDefault))
	}
	o := base([]string{"LAN>WAN"})
	if !logged(o, "acc") {
		t.Error("an accepted connection on a pair in the noise list isn't recorded")
	}
	if logged(o, "drp") {
		t.Error("a denied connection on a pair in the noise list is recorded")
	}
	text := chain(t, o, "pair_LAN.WAN")
	if !strings.Contains(text, "ct status ! confirmed log group") {
		t.Errorf("the accepted rule's record line is missing from the pair chain:\n%s", text)
	}
	if strings.Contains(text, deniedDefault) {
		t.Errorf("the default's denied record is still there:\n%s", text)
	}
	// A pair that is not in the list is untouched.
	if o2 := base([]string{"WAN>LAN"}); !logged(o2, "drp") || !logged(o2, "acc") {
		t.Error("a pair not in the list lost a record")
	}
}

// The default accept's record goes in the log too: the noise list is for denied packets.
func TestDropNoiseLeavesDefaultAcceptRecord(t *testing.T) {
	rows := map[string][]map[string]any{fw.ZonePath: zones(),
		fw.PolicyPath: {{"from": "LAN", "to": "WAN", "default-action": "accept"}},
		fw.SetPath:    {{"connection-log-drop-noise": []string{"LAN>WAN"}}}}
	if !strings.Contains(chain(t, compile(t, rows), "pair_LAN.WAN"), "ct status ! confirmed log group") {
		t.Error("a pair that accepts by default, on the noise list, lost its record of accepted connections")
	}
	delete(rows, fw.SetPath)
	if !strings.Contains(chain(t, compile(t, rows), "pair_LAN.WAN"), "ct status ! confirmed log group") {
		t.Error("control: the pair that accepts by default has no record")
	}
}
