package nft

import (
	"strings"
	"testing"
)

// A-3950: a track= row and a stage=raw row carry out their quota and log, both families, where
// they used to compile to their matches, counter and verdict alone. The quota is on the raw line that
// decides (a track=no accept past its quota is tracked and goes to the rows below; a raw drop past it is
// not dropped there), and the log line is ahead of it, by the row's matches. Controls: the same rows
// without quota and log have neither, and the pair's accept line of a track= row carries no quota.
func TestTrackAndRawRowsCarryOutQuotaAndLog(t *testing.T) {
	for _, fam := range []struct{ word, src string }{{"ipv4", "192.0.2.0/24"}, {"ipv6", "2001:db8::/32"}} {
		mk := func(with bool) *Output {
			trk := map[string]any{"from": "WAN", "to": "LAN", "track": "no", "name": "t", "family": fam.word, "src-address": []string{fam.src},
				"protocol": []string{"udp"}, "dst-port": []string{"123"}}
			rawRow := map[string]any{"from": "WAN", "to": "LAN", "stage": "raw", "action": "drop", "name": "r", "family": fam.word, "src-address": []string{fam.src},
				"protocol": []string{"udp"}, "dst-port": []string{"9"}}
			if with {
				for _, r := range []map[string]any{trk, rawRow} {
					r["quota"] = 1000
					r["log"] = true
				}
			}
			return compile(t, rule(trk, rawRow))
		}
		o := mk(true)
		raw := chain(t, o, "raw_pre")
		for _, port := range []string{"123", "9"} {
			var verdict, logged bool
			for _, l := range strings.Split(raw, "\n") {
				if !strings.Contains(l, "dport "+port) {
					continue
				}
				if strings.Contains(l, "quota name ") && (strings.Contains(l, " notrack") || strings.Contains(l, " drop")) {
					verdict = true
				}
				if strings.Contains(l, " log ") || strings.Contains(l, "jump lbr_") {
					logged = true
				}
			}
			if !verdict || !logged {
				t.Errorf("%s port %s: quota on the deciding line %v, log line %v:\n%s", fam.word, port, verdict, logged, raw)
			}
		}
		if pair := chain(t, o, "pair_WAN.LAN"); strings.Contains(pair, "quota name") {
			t.Errorf("%s: the pair's accept of a track= row asks the quota again:\n%s", fam.word, pair)
		}
		bare := chain(t, mk(false), "raw_pre")
		if strings.Contains(bare, "quota") || strings.Contains(bare, " log ") || strings.Contains(bare, "lbr_") {
			t.Errorf("%s control: a quota or log with neither set:\n%s", fam.word, bare)
		}
	}
}
