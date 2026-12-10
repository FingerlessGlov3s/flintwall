package nft

import (
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// The where-a-match-can-be-true lab test installs MatchProbe's text (A-4760): each is what a row with that
// value really compiles to, on each family, so the lab's counts are about the compiler's own match. A
// changed compile fails here, and the lab test with it.
func TestProbeTextIsTheCompilers(t *testing.T) {
	for _, key := range ProbeMatches {
		field, value, _ := strings.Cut(key, "=")
		for _, fam := range []int{4, 6} {
			var v any = value
			switch field {
			case "connection-state", "connection-nat-state", "icmp-type":
				v = []string{value}
			}
			from := "LAN"
			if field == "owner-user" {
				from = "self"
			}
			row := map[string]any{"from": from, "to": "WAN", "action": "accept", "family": map[int]string{4: "ipv4", 6: "ipv6"}[fam], field: v}
			out := compile(t, map[string][]map[string]any{
				fw.ZonePath: {{"name": "LAN", "interfaces": []string{"lan0"}}, {"name": "WAN", "interfaces": []string{"wan0"}}},
				fw.RulePath: {row},
			})
			want := MatchProbe(key, fam)
			if want == "" {
				t.Fatalf("%s: no probe text", key)
			}
			found := false
			for _, ch := range out.Chains {
				for _, r := range ch.Rules {
					// The row's own line, not an implicit row that happens to say the same.
					if strings.HasPrefix(r.Tag, "rule:") && strings.Contains(r.Text, want) {
						found = true
					}
				}
			}
			if !found {
				var all []string
				for _, ch := range out.Chains {
					if strings.HasPrefix(ch.Name, "pair_") {
						for _, r := range ch.Rules {
							all = append(all, ch.Name+": "+r.Text)
						}
					}
				}
				t.Errorf("%s on IPv%d: no line has %q:\n%s", key, fam, want, strings.Join(all, "\n"))
			}
		}
	}
}
