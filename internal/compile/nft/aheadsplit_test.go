package nft

import (
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A-4064: a row with both connection-limit and dst-limit, written ahead of a track= row, says its
// count once per packet path, as its own line does: no line anywhere in the table says the count
// statement with a rate set, or the count twice, for a drop and for an accept above the track= row, IPv4
// and IPv6. This holds every line of the table, so the next place a row is written cannot say the count
// twice unseen. The control is the same rows with one limit each, which need no chain of their own.
func TestNoLineSaysTheCountWithTheRate(t *testing.T) {
	for _, action := range []string{"drop", "accept"} {
		t.Run(action, func(t *testing.T) {
			lim := func(name, fam, src string, both bool) map[string]any {
				r := map[string]any{"from": "WAN", "to": "LAN", "action": action, "name": name, "family": fam, "src-address": []string{src},
					"protocol": []string{"tcp"}, "dst-port": []string{"25"}, "connection-limit": "5"}
				if both {
					r["dst-limit"] = "10/second,src-address,1m"
				}
				return r
			}
			track := map[string]any{"from": "WAN", "to": "LAN", "track": "yes", "protocol": []string{"tcp"}, "dst-port": []string{"25"}, "name": "trk"}
			build := func(both bool) *Output {
				rows := rule(lim("l4", "ipv4", "192.0.2.0/24", both), lim("l6", "ipv6", "2001:db8::/32", both), track)
				rows[fw.PolicyPath] = []map[string]any{{"from": "WAN", "to": "LAN", "tracking": "stateless"}}
				return compile(t, rows)
			}
			o := build(true)
			rcLines, aheadJumps := 0, 0
			for _, ch := range o.Chains {
				for _, r := range ch.Rules {
					if n := strings.Count(r.Text, "add @cl_"); n > 1 || n == 1 && strings.Contains(r.Text, "@dl_") {
						t.Errorf("%s: a line says the count with the rate, or twice: %s", ch.Name, r.Text)
					}
					if strings.HasPrefix(ch.Name, "rc_") && strings.Contains(r.Text, "@dl_") {
						rcLines++
					}
					if strings.HasSuffix(r.Tag, ":ahead-of-track") && strings.Contains(r.Text, "jump rc_") {
						aheadJumps++
						if !strings.HasPrefix(r.Text, "ct state ") {
							t.Errorf("the copy ahead of the track= row lost its state: %s", r.Text)
						}
					}
				}
			}
			// one copy per family ahead of the track= row
			if aheadJumps < 2 || rcLines == 0 {
				t.Errorf("the copies ahead of the track= row are not split: %d jumps, %d rate lines in a row's chain", aheadJumps, rcLines)
			}
			one := build(false)
			for _, ch := range one.Chains {
				for _, r := range ch.Rules {
					if strings.HasSuffix(r.Tag, ":ahead-of-track") && strings.Contains(r.Text, "jump rc_") {
						t.Errorf("control: a row with one limit has a chain of its own: %s", r.Text)
					}
				}
			}
		})
	}
}
