//go:build linux

package nettest

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// A flood of entries in a dynamic alias, the kind a stranger can cause, must not make the standby lose
// sight of its peer: the stream's entries are applied off the goroutine that reads heartbeats, a run of
// them as a few nft commands. The stream's rate is at its most, 100,000 an entry second, so a
// message carries the whole flood, as a scan faster than the default rate would. The pair is connected; the active has 6,000 addresses of each
// family put into the set a rule adds to, as the kernel would after a scan; the standby's view of its peer is
// read every 100 ms until it holds them all. The control is the same reading with a handful of entries,
// which no fault can break, and the standby's set holding the flood's addresses at the end.
func TestHAAliasFloodKeepsThePeerView(t *testing.T) {
	p := newHAPair(t, obj{"runtime-rate": 100000})
	eventually(t, 20*time.Second, "each sees the other", func() bool {
		return p.a.Status("/system/ha/status", "")["peer-state"] == "up" && p.b.Status("/system/ha/status", "")["peer-state"] == "up"
	})
	x := p.a.Begin()
	x.Add("/firewall/alias-list", obj{"name": "scanners", "type": "host", "entries": []string{"192.0.2.250", "2001:db8:1::250"}})
	x.Add("/firewall/rule", obj{"name": "note-scanners", "from": "LAN", "to": "WAN", "action": "accept", "add-src-to-alias": "scanners", "alias-timeout": "1h"})
	applied(t, x.commitAcked())
	count := func(b *Box, set string) int {
		out, _ := b.NS.Try("nft", "list", "set", "inet", "flintwall", set)
		return strings.Count(out, "expires")
	}
	eventually(t, 40*time.Second, "both boxes have the sets rules add to", func() bool {
		for _, b := range []*Box{p.a, p.b} {
			for _, s := range []string{"ld_scanners_v4", "ld_scanners_v6"} {
				if out, err := b.NS.Try("nft", "list", "set", "inet", "flintwall", s); err != nil || !strings.Contains(out, s) {
					return false
				}
			}
		}
		return true
	})
	add := func(n int, tag int) {
		for _, fam := range []string{"v4", "v6"} {
			for lo := 0; lo < n; lo += 1500 {
				var els []string
				for i := lo; i < lo+1500 && i < n; i++ {
					if fam == "v4" {
						els = append(els, fmt.Sprintf("10.%d.%d.%d timeout 50m", tag, i>>8&255, i&255))
					} else {
						els = append(els, fmt.Sprintf("2001:db8:%x:%x::%x timeout 50m", tag, i>>8&0xffff, i&255))
					}
				}
				p.a.NS.Run("nft", "add", "element", "inet", "flintwall", "ld_scanners_"+fam, "{ "+strings.Join(els, ", ")+" }")
			}
		}
	}
	watch := func(what string, want int, within time.Duration) (down int) {
		samples := 0
		deadline := time.Now().Add(within)
		for time.Now().Before(deadline) {
			samples++
			if st, _ := p.b.Status("/system/ha/status", "")["peer-state"].(string); st != "up" {
				down++
			}
			if count(p.b, "ld_scanners_v4") >= want && count(p.b, "ld_scanners_v6") >= want {
				t.Logf("%s: the standby holds %d of each family after %d samples, %d with the peer not up", what, want, samples, down)
				return down
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Errorf("%s: the standby holds %d and %d of each family, want %d (%d samples)", what, count(p.b, "ld_scanners_v4"), count(p.b, "ld_scanners_v6"), want, samples)
		return down
	}
	// Control: ten of each, after the pair has been quiet for a few seconds.
	time.Sleep(4 * time.Second)
	eventually(t, 20*time.Second, "each sees the other again", func() bool {
		return p.a.Status("/system/ha/status", "")["peer-state"] == "up" && p.b.Status("/system/ha/status", "")["peer-state"] == "up"
	})
	add(10, 1)
	if down := watch("ten entries", 10, 40*time.Second); down != 0 {
		t.Errorf("ten entries: the standby lost sight of its peer in %d samples", down)
	}
	// The flood.
	add(6000, 2)
	if down := watch("6,000 entries", 6000, 120*time.Second); down != 0 {
		t.Errorf("the flood: the standby lost sight of its peer in %d samples", down)
	}
	if out, _ := p.b.NS.Try("nft", "list", "set", "inet", "flintwall", "ld_scanners_v6"); !regexp.MustCompile(`2001:db8:2:`).MatchString(out) {
		t.Error("the standby's IPv6 set holds none of the flood's addresses")
	}
}
