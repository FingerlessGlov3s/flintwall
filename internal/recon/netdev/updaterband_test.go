package netdev

import (
	"fmt"
	"testing"
)

// The updater's download-via rules have a band of their own, below every other, and the
// checks' rules never take a number in it, however many checks there are.
func TestUpdaterBandIsOwnedAndNotShared(t *testing.T) {
	if bandUpdaterLo != 1 || bandUpdaterHi >= bandChecksLo {
		t.Fatalf("the updater's band %d-%d has to lie below the checks' %d-%d", bandUpdaterLo, bandUpdaterHi, bandChecksLo, bandChecksHi)
	}
	var owners []string
	for i := 0; i < 40; i++ {
		owners = append(owners, fmt.Sprintf("check-%02d", i))
	}
	got, err := assignFixed("checks", owners, 3, nil, bandChecksLo, bandChecksHi)
	if err != nil {
		t.Fatal(err)
	}
	for o, p := range got {
		if p <= bandUpdaterHi || p+2 > bandChecksHi {
			t.Errorf("%s holds %d to %d, which is outside the checks' band", o, p, p+2)
		}
	}
	// The thirteenth check, where the shared numbers began.
	if p := got["check-12"]; p < bandChecksLo {
		t.Errorf("check-12 at %d", p)
	}
}

// The updater's own rules are not foreign drift, a rule of someone else's in its band is, and so is
// the same uid outside it. The control is the same rule outside the band, which is foreign.
func TestForeignRulesLeavesTheUpdatersAlone(t *testing.T) {
	mk := func(pref int, uid string) RuleInfo {
		return RuleInfo{RuleSpec: RuleSpec{Pref: pref, UID: uid, Family: 4}, Proto: 0}
	}
	a := &RulesActual{Owned: map[string]bool{}, Rules: map[string]RuleInfo{
		"updater lookup":  mk(bandUpdaterLo+1, "994-994"),
		"updater blocker": mk(bandUpdaterLo, "994-994"),
		"stranger in it":  mk(bandUpdaterLo+2, ""),
		"updater outside": mk(bandChecksLo+5, "994-994"),
	}}
	got := foreignRules(a)
	seen := map[string]bool{}
	for _, d := range got {
		seen[d.Object] = true
	}
	if seen["rule updater lookup"] || seen["rule updater blocker"] {
		t.Errorf("the updater's rules are foreign: %v", got)
	}
	if !seen["rule stranger in it"] || !seen["rule updater outside"] {
		t.Errorf("a rule that isn't the updater's, or is outside its band, has to be foreign: %v", got)
	}
}
