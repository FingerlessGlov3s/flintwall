//go:build linux

package nettest

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// tzif is a zone file with one change, at a given moment, from UTC to an hour ahead with daylight
// saving. A zone like this puts a daylight saving change a minute away, without moving the clock,
// which would move every other test's timers, and the box's.
func tzif(at time.Time) []byte {
	var b []byte
	b = append(b, "TZif"...)
	b = append(b, make([]byte, 16)...) // version 1, and what's reserved
	for _, n := range []uint32{0, 0, 0, 1, 2, 8} {
		b = binary.BigEndian.AppendUint32(b, n) // isut, isstd, leap, transitions, types, characters
	}
	b = binary.BigEndian.AppendUint32(b, uint32(at.Unix()))
	b = append(b, 1)
	b = append(b, 0, 0, 0, 0, 0, 0)       // AAA: UTC, standard
	b = append(b, 0, 0, 0x0e, 0x10, 1, 4) // BBB: an hour ahead, daylight saving
	return append(b, "AAA\x00BBB\x00"...)
}

// T-MATCH-1 for time: a window around the real clock lets traffic through and one outside it
// doesn't, and across a daylight saving change, a minute away in a zone made for it, each rule's UTC
// hours move by the hour and the two windows swap, with no commit, read from traffic and from nft's
// own listing in UTC.
func TestTimeFollowsTheZone(t *testing.T) {
	change := time.Now().Add(75 * time.Second).Truncate(time.Second)
	zone := filepath.Join(t.TempDir(), "zone")
	if err := os.WriteFile(zone, tzif(change), 0o644); err != nil {
		t.Fatal(err)
	}
	if loc, err := time.LoadLocationFromTZData("x", tzif(change)); err != nil {
		t.Fatalf("the zone file doesn't read back: %v", err)
	} else if _, off := change.Add(time.Second).In(loc).Zone(); off != 3600 {
		t.Fatalf("the zone file's offset after the change is %d", off)
	}
	b := newFWBox(t, "fw")
	b.Env = []string{"TZ=" + zone}
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	serveAll(t, wan, []int{6400, 6401}, nil)
	b.Start()
	// Windows in the zone's time, which until the change is UTC: one around now, one an hour on.
	now := time.Now().UTC()
	window := func(from, to time.Duration) string {
		return now.Add(from).Format("15:04") + "-" + now.Add(to).Format("15:04")
	}
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"6400"}, "time": window(-10*time.Minute, 30*time.Minute), "name": "now"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"6401"}, "time": window(50*time.Minute, 90*time.Minute), "name": "in-an-hour"})
	x.apply()
	hours := func() string {
		out, _ := b.NS.Try("sh", "-c", "TZ=UTC nft list chain inet flintwall pair_LAN.WAN | grep -o 'meta hour [^c]*' | head -2")
		return out
	}
	before := hours()
	for _, f := range fams {
		wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 6400), "wan0", "inside its window, "+f.name)
		wantNoAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 6401), "outside its window, "+f.name)
	}
	rev := b.revisions()
	time.Sleep(time.Until(change) + 3*time.Second)
	eventually(t, 10*time.Second, "the rows using time are written again", func() bool { return hours() != before })
	after := hours()
	t.Logf("UTC hours before the change: %q, after: %q", before, after)
	for _, f := range fams {
		wantNoAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 6400), "the first window, now an hour earlier in UTC, "+f.name)
		wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 6401), "wan0", "the second window, now around the clock, "+f.name)
	}
	if got := b.revisions(); got != rev {
		t.Errorf("the change made a revision: %d to %d", rev, got)
	}
	want := `"` + now.Add(-70*time.Minute).Format("15:04")
	if !strings.Contains(after, want) {
		t.Errorf("after the change, the first window should start at %s UTC: %s", want, after)
	}
}
