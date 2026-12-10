package disk

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A-2748: replace and detach take the serial of a drive that has died, through the serial the core
// remembered. Each refusal has a positive control: the same call, with the one condition put right, goes
// through to fw-platform with the member the pool lists.
func goneFixture(t *testing.T, sdbState string, mutate func(string) string) (*PoolSub, *zfake) {
	js := poolJSON("DEGRADED", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`)
	js = strings.Replace(js, `"path":"/dev/sdb2","state":"OFFLINE"`, `"path":"/dev/sdb2","state":"`+sdbState+`"`, 1)
	if mutate != nil {
		js = mutate(js)
	}
	z := &zfake{status: js}
	p, _ := newPool(t, z)
	p.o.FWPlatform = "/x/fw-platform"
	p.d.mu.Lock()
	p.d.readings = map[string]Reading{"SERA": {Serial: "SERA", Device: "/dev/sda", Model: "M"}}
	p.d.lost = map[string]lostDisk{"SERB": {r: Reading{Serial: "SERB", Device: "/dev/sdb", Model: "M"}, since: time.Unix(1772000000, 0)}}
	p.d.mu.Unlock()
	return p, z
}

func fwCall(z *zfake) []string {
	z.mu.Lock()
	defer z.mu.Unlock()
	for _, c := range z.calls {
		if c[0] == "/x/fw-platform" {
			return c[1:]
		}
	}
	return nil
}

func TestReplaceAndDetachByTheSerialOfADeadDrive(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		action string
		args   map[string]any
		want   string
	}{
		{"replace", map[string]any{"old": "serial:SERB", "new": "serial:SERC"}, "disk-replace /dev/sdb serial:SERC"},
		{"detach", map[string]any{"disk": "serial:SERB"}, "disk-detach /dev/sdb"},
	} {
		p, z := goneFixture(t, "UNAVAIL", nil)
		if _, err := p.Action(ctx, "", c.action, nil, "", c.args); err != nil {
			t.Fatalf("%s: %v", c.action, err)
		}
		if got := strings.Join(fwCall(z), " "); got != c.want {
			t.Errorf("%s: fw-platform was asked %q, want %q", c.action, got, c.want)
		}
	}
	// The member with no path, only the number zpool lists: the number is what is passed.
	p, z := goneFixture(t, "UNAVAIL", func(js string) string {
		return strings.Replace(js, `"sdb2":{"name":"sdb2","vdev_type":"disk","path":"/dev/sdb2"`, `"1234567890":{"name":"1234567890","vdev_type":"disk"`, 1)
	})
	if _, err := p.Action(ctx, "", "replace", nil, "", map[string]any{"old": "serial:SERB", "new": "serial:SERC"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fwCall(z), " "); got != "disk-replace 1234567890 serial:SERC" {
		t.Errorf("pathless member: %q", got)
	}
}

func TestReplaceByASerialIsRefusedWhenItIsNotAGoneMember(t *testing.T) {
	ctx := context.Background()
	args := map[string]any{"old": "serial:SERB", "new": "serial:SERC"}
	// The member on that drive is online: not missing.
	p, z := goneFixture(t, "ONLINE", nil)
	if _, err := p.Action(ctx, "", "replace", nil, "", args); err == nil || !strings.Contains(err.Error(), "not missing") {
		t.Errorf("an online member: %v", err)
	}
	if fwCall(z) != nil {
		t.Error("fw-platform ran for an online member")
	}
	// Another drive is on the name now, and the pool gives no number for the member: refused.
	p, z = goneFixture(t, "UNAVAIL", nil)
	p.d.readings["SERX"] = Reading{Serial: "SERX", Device: "/dev/sdb"}
	if _, err := p.Action(ctx, "", "replace", nil, "", args); err == nil || !strings.Contains(err.Error(), "different drive") {
		t.Errorf("a different drive on the name: %v", err)
	}
	// The same, with the number the pool lists for the member: it names the member, and the new
	// disk that took its name is not mistaken for it.
	p, z = goneFixture(t, "UNAVAIL", func(js string) string {
		return strings.Replace(js, `"path":"/dev/sdb2"`, `"guid":"2222222222","path":"/dev/sdb2"`, 1)
	})
	p.d.readings["SERX"] = Reading{Serial: "SERX", Device: "/dev/sdb"}
	if _, err := p.Action(ctx, "", "replace", nil, "", map[string]any{"old": "serial:SERB", "new": "serial:SERX"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fwCall(z), " "); got != "disk-replace 2222222222 serial:SERX" {
		t.Errorf("a reused name: %q", got)
	}
	// Two lost drives with the serial.
	p, z = goneFixture(t, "UNAVAIL", nil)
	p.d.lost["SERB@/dev/sdc"] = lostDisk{r: Reading{Serial: "SERB", Device: "/dev/sdc"}}
	if _, err := p.Action(ctx, "", "replace", nil, "", args); err == nil || !strings.Contains(err.Error(), "2 lost drives") {
		t.Errorf("an ambiguous serial: %v", err)
	}
	// The drive was on a name that holds no member.
	p, z = goneFixture(t, "UNAVAIL", nil)
	p.d.lost["SERB"] = lostDisk{r: Reading{Serial: "SERB", Device: "/dev/sdz"}}
	if _, err := p.Action(ctx, "", "replace", nil, "", args); err == nil || fwCall(z) != nil {
		t.Errorf("a drive on no member: %v", err)
	}
	// A member with no path and two lost drives cannot be tied by a guess.
	p, z = goneFixture(t, "UNAVAIL", func(js string) string {
		return strings.Replace(js, `"sdb2":{"name":"sdb2","vdev_type":"disk","path":"/dev/sdb2"`, `"1234567890":{"name":"1234567890","vdev_type":"disk"`, 1)
	})
	p.d.lost["SERD"] = lostDisk{r: Reading{Serial: "SERD", Device: "/dev/sda"}}
	if _, err := p.Action(ctx, "", "replace", nil, "", args); err == nil || fwCall(z) != nil {
		t.Errorf("a pathless member with a second lost drive that was on a member's name: %v", err)
	}
	// A second lost drive that was on no member's name (a stick taken out) does not stop the tie.
	p, z = goneFixture(t, "UNAVAIL", func(js string) string {
		return strings.Replace(js, `"sdb2":{"name":"sdb2","vdev_type":"disk","path":"/dev/sdb2"`, `"1234567890":{"name":"1234567890","vdev_type":"disk"`, 1)
	})
	p.d.lost["SERD"] = lostDisk{r: Reading{Serial: "SERD", Device: "/dev/sdd"}}
	if _, err := p.Action(ctx, "", "replace", nil, "", args); err != nil {
		t.Errorf("a lost stick stopped the replace of a pathless dead member: %v", err)
	} else if got := strings.Join(fwCall(z), " "); got != "disk-replace 1234567890 serial:SERC" {
		t.Errorf("with a lost stick: %q", got)
	}
	// A serial that is there passes through untouched, and so does a serial nobody knows (fw-platform judges).
	p, z = goneFixture(t, "UNAVAIL", nil)
	// A stale lost record of a drive that is read again must not turn its serial into a gone member.
	p.d.lost["SERA"] = lostDisk{r: Reading{Serial: "SERA", Device: "/dev/sdb"}}
	if _, err := p.Action(ctx, "", "replace", nil, "", map[string]any{"old": "serial:SERA", "new": "serial:SERC"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fwCall(z), " "); got != "disk-replace serial:SERA serial:SERC" {
		t.Errorf("a serial that is there: %q", got)
	}
	p, z = goneFixture(t, "UNAVAIL", nil)
	p.Action(ctx, "", "detach", nil, "", map[string]any{"disk": "serial:NOBODY"})
	if got := strings.Join(fwCall(z), " "); got != "disk-detach serial:NOBODY" {
		t.Errorf("an unknown serial: %q", got)
	}
}
