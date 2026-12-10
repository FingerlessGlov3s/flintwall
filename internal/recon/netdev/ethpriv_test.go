package netdev

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// fakePriv is a driver with private flags, as an i40e card has them: bit i of its word is name i.
// It counts its writes, and can refuse them.
type fakePriv struct {
	names   []string
	word    uint32
	namesEr error
	getEr   error
	setEr   error
	writes  int
}

func (f *fakePriv) io() privIO {
	return privIO{
		names: func() ([]string, error) { return f.names, f.namesEr },
		get:   func() (uint32, error) { return f.word, f.getEr },
		set: func(w uint32) error {
			f.writes++
			if f.setEr != nil {
				return f.setEr
			}
			f.word = w
			return nil
		},
	}
}

func i40e() *fakePriv {
	// Bit 0 is MFP in the real driver; the names here are the ones a firewall cares about, in an
	// order of their own so a test that assumed one would fail.
	return &fakePriv{names: []string{"link-down-on-close", "legacy-rx", "disable-fw-lldp", "vf-true-promisc-support"}, word: 0b0010}
}

func read(f *fakePriv) EthInfo {
	e := EthInfo{Knobs: map[string]string{}}
	readPriv(f.io(), &e)
	return e
}

// What the driver holds is read into the knobs and listed for status, each flag by its own bit.
func TestPrivFlagsAreReadFromTheDriver(t *testing.T) {
	e := read(i40e())
	want := map[string]string{
		privKnob + "link-down-on-close": "off", privKnob + "legacy-rx": "on",
		privKnob + "disable-fw-lldp": "off", privKnob + "vf-true-promisc-support": "off",
	}
	for k, v := range want {
		if e.Knobs[k] != v {
			t.Errorf("%s: %q, want %q", k, e.Knobs[k], v)
		}
	}
	if got := privStatus(e); !slices.Equal(got, []string{"link-down-on-close=off", "legacy-rx=on", "disable-fw-lldp=off", "vf-true-promisc-support=off"}) {
		t.Errorf("status: %v", got)
	}
	// The control: a driver with none gives nothing, and no error.
	none := read(&fakePriv{})
	if len(none.Knobs) != 0 || len(privStatus(none)) != 0 || none.PrivErr != "" {
		t.Errorf("a driver with no flags: %+v", none)
	}
}

// A flag the driver has is planned when it differs and not when it matches; one it lacks is refused
// with the names it has, and with E-ETH-PRIVFLAG-DRIVER; a driver with none says so.
func TestPrivFlagsDiffAndRefusal(t *testing.T) {
	e := read(i40e())
	want := privItems([]string{"disable-fw-lldp=on", "legacy-rx=on", "no-such-flag=on"})
	cs := diffKnobs(want, e)
	byFlag := map[string]change{}
	for _, c := range cs {
		if c.Field != "priv-flags" {
			t.Errorf("a change on %s: %+v", c.Field, c)
		}
		byFlag[strings.TrimPrefix(c.Knob, privKnob)] = c
	}
	if len(byFlag) != 2 {
		t.Fatalf("planned %v, want disable-fw-lldp and no-such-flag only (legacy-rx already matches)", byFlag)
	}
	if c := byFlag["disable-fw-lldp"]; c.Refused != "" || c.From != "off" || c.To != "on" {
		t.Errorf("disable-fw-lldp: %+v", c)
	}
	c := byFlag["no-such-flag"]
	if !strings.Contains(c.Refused, "E-ETH-PRIVFLAG-DRIVER") || !strings.Contains(c.Refused, "no-such-flag") ||
		!strings.Contains(c.Refused, "disable-fw-lldp") || !strings.Contains(c.Refused, "link-down-on-close") {
		t.Errorf("the refusal should name the flag and the driver's own: %q", c.Refused)
	}
	// A driver with no flags at all.
	cs = diffKnobs(privItems([]string{"disable-fw-lldp=on"}), read(&fakePriv{}))
	if len(cs) != 1 || !strings.Contains(cs[0].Refused, "no private flags") {
		t.Errorf("a driver with none: %+v", cs)
	}
	// One whose flags couldn't be read keeps the kernel's reason.
	cs = diffKnobs(privItems([]string{"disable-fw-lldp=on"}), read(&fakePriv{namesEr: errors.New("operation not supported")}))
	if len(cs) != 1 || cs[0].Refused != "operation not supported" {
		t.Errorf("unreadable flags: %+v", cs)
	}
	// Status shows the refusal of a row, and nothing for a row that asks nothing.
	if got := privRefusals(want, e); len(got) != 1 || !strings.HasPrefix(got[0], "priv-flags: E-ETH-PRIVFLAG-DRIVER") {
		t.Errorf("status refusals: %v", got)
	}
	if got := privRefusals(privItems([]string{"legacy-rx=on"}), e); len(got) != 0 {
		t.Errorf("a flag the driver has was shown as refused: %v", got)
	}
	// The knob maps to the row's field.
	if knobField(privKnob+"x") != "priv-flags" {
		t.Error("knobField")
	}
}

// A write sets the flags that changed and leaves the others as the driver has them now, in one call,
// and writes nothing when nothing differs.
func TestPrivFlagsWrite(t *testing.T) {
	f := i40e()
	want := privItems([]string{"disable-fw-lldp=on", "legacy-rx=off"})
	changed := map[string]bool{privKnob + "disable-fw-lldp": true, privKnob + "legacy-rx": true}
	if err := writePriv(f.io(), want, changed); err != nil {
		t.Fatal(err)
	}
	if f.word != 0b0100 || f.writes != 1 {
		t.Errorf("word %04b after %d writes, want 0100 after 1", f.word, f.writes)
	}
	// A flag another bit holds is kept: bit 0 was set by someone else since the plan was made.
	f.word |= 1
	if err := writePriv(f.io(), privItems([]string{"disable-fw-lldp=off"}), map[string]bool{privKnob + "disable-fw-lldp": true}); err != nil {
		t.Fatal(err)
	}
	if f.word != 0b0001 {
		t.Errorf("word %04b, want 0001: only the named flag should move", f.word)
	}
	// Nothing differs, nothing is written.
	f.writes = 0
	if err := writePriv(f.io(), privItems([]string{"link-down-on-close=on"}), map[string]bool{privKnob + "link-down-on-close": true}); err != nil {
		t.Fatal(err)
	}
	if f.writes != 0 {
		t.Errorf("wrote %d times for a flag already right", f.writes)
	}
	// The driver's refusal comes back in its words.
	f.setEr = errors.New("invalid argument")
	if err := writePriv(f.io(), want, changed); err == nil || err.Error() != "invalid argument" {
		t.Errorf("the driver's refusal: %v", err)
	}
	// A name the driver lost since the plan is refused, not written.
	f.setEr = nil
	if err := writePriv(f.io(), privItems([]string{"gone=on"}), map[string]bool{privKnob + "gone": true}); err == nil {
		t.Error("a flag the driver doesn't have was written")
	}
}

// The flags come back with a released port: the baseline holds each flag's state, so releasing
// writes what the row changed and only that.
func TestPrivFlagsReleaseToBaseline(t *testing.T) {
	f := i40e()
	base := ethSpecOf(read(f))
	if base.Knobs[privKnob+"legacy-rx"] != "on" || base.Knobs[privKnob+"disable-fw-lldp"] != "off" {
		t.Fatalf("the baseline lacks the flags: %v", base.Knobs)
	}
	f.word |= 1 << 2 // the row turned disable-fw-lldp on
	cs := diffKnobs(base.Knobs, read(f))
	if len(cs) != 1 || cs[0].Knob != privKnob+"disable-fw-lldp" || cs[0].To != "off" || cs[0].Refused != "" {
		t.Errorf("release plans %+v, want disable-fw-lldp back to off only", cs)
	}
}

// ethKnobs turns a row's priv-flags into knobs, and an unset row asks for none.
func TestPrivFlagsKnobsOfARow(t *testing.T) {
	got := privItems([]string{"a-b=on", "c_d=off"})
	if got[privKnob+"a-b"] != "on" || got[privKnob+"c_d"] != "off" || len(got) != 2 {
		t.Errorf("%v", got)
	}
	if len(privItems(nil)) != 0 {
		t.Error("an unset priv-flags asks for something")
	}
}

// From a row to the commit's check: a row's priv-flags reach the port's spec, a flag that differs is
// planned, and one the driver lacks makes the check refuse the commit with E-ETH-PRIVFLAG-DRIVER
// before anything is applied. The same row against a driver that has the flag is the control. Flag
// names carry no address, so IPv6 changes nothing in this path; the ethernet row in the lab test is
// run with an IPv6 address on the port to show a flag change doesn't disturb it.
func TestPrivFlagsRowToCheck(t *testing.T) {
	const id = "01J000000000000000000000E4"
	plan := func(items []any, f *fakePriv) []linkAction {
		d, s := linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
			b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], id, map[string]any{"name": "eth3", "default-name": "eth3", "priv-flags": items}))
		})
		a := actualFrom(d)
		a.Ports["eth3"] = "eth3"
		e := read(f)
		a.Eth["eth3"] = e
		var out []linkAction
		var ops []recon.Op
		for _, op := range s.Plan(d, a) {
			ops = append(ops, op)
			if la, ok := op.Data.(linkAction); ok {
				out = append(out, la)
			}
		}
		if err := s.Check(context.Background(), ops); err != nil {
			out = append(out, linkAction{Do: "check-error:" + err.Error()})
		}
		return out
	}
	has := func(las []linkAction, sub string) bool {
		for _, la := range las {
			if strings.Contains(la.Do, sub) {
				return true
			}
		}
		return false
	}
	// A flag the driver has, off, asked on: planned, and the check lets it through.
	las := plan([]any{"disable-fw-lldp=on"}, i40e())
	found := false
	for _, la := range las {
		for _, c := range la.Changes {
			if c.Knob == privKnob+"disable-fw-lldp" && c.To == "on" && c.Refused == "" {
				found = true
			}
		}
	}
	if !found || has(las, "check-error") {
		t.Errorf("a flag the driver has: %+v", las)
	}
	// Already right: nothing planned for it.
	for _, la := range plan([]any{"legacy-rx=on"}, i40e()) {
		for _, c := range la.Changes {
			if strings.HasPrefix(c.Knob, privKnob) {
				t.Errorf("a flag already right was planned: %+v", c)
			}
		}
	}
	// One the driver lacks: the check refuses it, naming the field, the flag and the driver's own.
	las = plan([]any{"disable-fw-lldp=on", "no-such-flag=on"}, i40e())
	var msg string
	for _, la := range las {
		if strings.HasPrefix(la.Do, "check-error:") {
			msg = la.Do
		}
	}
	if !strings.Contains(msg, "E-ETH-PRIVFLAG-DRIVER") || !strings.Contains(msg, "priv-flags") || !strings.Contains(msg, "no-such-flag") {
		t.Errorf("the check should refuse a flag the driver lacks: %q", msg)
	}
	// A port with no private flags at all (an e1000e in this lab has one; a virtio port has none).
	las = plan([]any{"disable-fw-lldp=on"}, &fakePriv{})
	msg = ""
	for _, la := range las {
		if strings.HasPrefix(la.Do, "check-error:") {
			msg = la.Do
		}
	}
	if !strings.Contains(msg, "no private flags") {
		t.Errorf("a driver with none: %q", msg)
	}
}
