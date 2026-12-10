package netdev

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/iphone"
)

// iphoneLink is a link the iPhone driver has, of Apple's vendor id, with or without a carrier.
func iphoneLink(name string, carrier bool) LinkInfo {
	l := phoneLink(name, "ipheth", "1-2", "SER1", 3)
	l.USB.Vendor, l.USB.Product, l.USB.Bus, l.USB.Dev = "05ac", "12a8", 1, 4
	l.Carrier, l.Running = carrier, carrier
	return l
}

func TestIsIPhoneNeedsTheDriverAndTheVendor(t *testing.T) {
	if !isIPhone(iphoneLink("eth9", false).USB) {
		t.Fatal("an ipheth link of Apple's is an iPhone")
	}
	for name, u := range map[string]*USBInfo{
		"another phone's vendor on ipheth": {Driver: "ipheth", Vendor: "18d1"},
		"Apple's on another driver":        {Driver: "rndis_host", Vendor: "05ac"},
		"none":                             nil,
	} {
		if isIPhone(u) {
			t.Errorf("%s is not an iPhone", name)
		}
	}
	if !isIPhone(&USBInfo{Driver: "ipheth", Vendor: "05AC"}) {
		t.Error("sysfs case")
	}
}

// An iPhone with no carrier is not drift. No pass plans an op for its pairing, so no pass logs
// drift, writes a repair entry or holds the engine lock while a tool runs: the watcher does the asking.
// The control is a real difference on the same row, which is still planned.
func TestAnIPhoneWithNoCarrierIsNotPlannedAsDrift(t *testing.T) {
	a := phonesActual(iphoneLink("eth9", false))
	plan := strings.Join(planStrings(tetherDesired(t, map[string]any{"name": "tether0", "protocol": "iphone"}), a), "\n")
	if strings.Contains(plan, "iPhone") || strings.Contains(plan, "pairing") {
		t.Fatalf("the plan holds a pairing op:\n%s", plan)
	}
	ctl := strings.Join(planStrings(tetherDesired(t, map[string]any{"name": "tether0", "protocol": "iphone", "mtu": 1400}), phonesActual(iphoneLink("eth9", false))), "\n")
	if !strings.Contains(ctl, "mtu") {
		t.Fatalf("control: a real MTU difference is not planned:\n%s", ctl)
	}
}

// The watcher's list of phones is the claimed iPhones of the rows' last wanted state; an
// Android phone on the same cable (the control) is not one.
func TestWatcherTargetsAreTheRowsIPhones(t *testing.T) {
	k := &Kernel{}
	k.noteTetherRows(tetherDesired(t, map[string]any{"name": "tether0", "protocol": "iphone"}).Links)
	if len(k.tetherRows) != 1 || k.tetherRows[0].Name != "tether0" {
		t.Fatalf("rows kept: %+v", k.tetherRows)
	}
	var nilKernel *Kernel
	nilKernel.noteTetherRows(nil) // a pass with no kernel behind it
}

type fakeMux struct{ answer string }

func (f *fakeMux) Installed() bool                                      { return true }
func (f *fakeMux) Prepare(int, int) error                               { return nil }
func (f *fakeMux) StartMux(context.Context) error                       { return nil }
func (f *fakeMux) StopMux(context.Context) error                        { return nil }
func (f *fakeMux) MuxRunning() bool                                     { return false }
func (f *fakeMux) Pair(context.Context, string, string) (string, error) { return f.answer, errFake }

type fakeErr struct{}

func (fakeErr) Error() string { return "exit status 1" }

var errFake error = fakeErr{}

func TestIPhoneAlertOnlyWhenKnownNotPaired(t *testing.T) {
	d := tetherDesired(t, map[string]any{"name": "tether0", "protocol": "iphone"})
	link := iphoneLink("eth9", false)
	ph := iphone.Phone{Port: "1-2", Serial: "SER1", Bus: 1, Dev: 4}
	for _, c := range []struct {
		answer string
		carry  bool
		want   bool
	}{
		{"ERROR: Could not validate with device 1", false, true},
		{"ERROR: Device 1 said that the user denied the trust dialog.", false, true},
		{"ERROR: Could not validate because a passcode is set", false, false}, // locked: it passes by itself
		{"ERROR: Could not validate with device 1", true, false},              // a carrier means it works
	} {
		m := iphone.New(&fakeMux{answer: c.answer})
		m.Settle = 0
		m.Check(context.Background(), ph)
		l := link
		l.Carrier = c.carry
		a := phonesActual(l)
		got := iphoneAlerts(d.Links, a, m)
		if (len(got) == 1) != c.want {
			t.Errorf("%q carrier=%v: %v", c.answer, c.carry, got)
		}
		if len(got) == 1 && (got[0].Kind != "iphone-not-paired:tether0" || !strings.Contains(got[0].Detail, "Trust")) {
			t.Errorf("alert: %+v", got[0])
		}
	}
	// never asked: nothing is said
	if got := iphoneAlerts(d.Links, phonesActual(link), iphone.New(&fakeMux{})); len(got) != 0 {
		t.Errorf("an unchecked phone raises %v", got)
	}
}

// The first real-phone run: a row with protocol=iphone, Apple's ids and a new name was committed while the
// phone was still in a configuration with no network function, so the box switched it, the netdev came a
// moment later as eth6, and the commit was verified before the next pass could name it. The switch now
// waits for the netdev and names it in the same apply. The controls: a netdev that never comes is left to
// the next pass, and a device at another port is not the phone.
func TestTetherAfterSwitchNamesTheNewNetdev(t *testing.T) {
	d := tetherDesired(t, map[string]any{"name": "iphone0", "protocol": "iphone", "vendor-id": "05ac", "product-id": "12a8"})
	spec := d.Links[0]
	calls := 0
	read := func(context.Context) (*LinksActual, error) {
		calls++
		if calls < 3 {
			return phonesActual(), nil // still re-enumerating
		}
		return phonesActual(iphoneLink("eth6", false)), nil
	}
	li, changes, ok := tetherAfterSwitch(context.Background(), read, spec, "1-2", time.Second, time.Millisecond)
	if !ok || li.Name != "eth6" || calls != 3 {
		t.Fatalf("ok=%v link=%q after %d reads", ok, li.Name, calls)
	}
	var renamed bool
	for _, c := range changes {
		renamed = renamed || c.What == "name" && c.From == "eth6" && c.To == "iphone0"
	}
	if !renamed {
		t.Fatalf("the netdev is not renamed: %+v", changes)
	}
	never := func(context.Context) (*LinksActual, error) { return phonesActual(), nil }
	if _, _, ok := tetherAfterSwitch(context.Background(), never, spec, "1-2", 20*time.Millisecond, time.Millisecond); ok {
		t.Error("a netdev that never came was found")
	}
	if _, _, ok := tetherAfterSwitch(context.Background(), func(context.Context) (*LinksActual, error) {
		return phonesActual(iphoneLink("eth6", false)), nil
	}, spec, "1-3", 20*time.Millisecond, time.Millisecond); ok {
		t.Error("a device at another port was taken for the phone")
	}
}

// The rerun: the netdev was renamed after the switch but not up when the commit was verified, as the
// driver was still enabling its network function (the plan raises a link as a separate op, which the switch's
// own changes do not carry, so the apply raises it itself). The set-up is retried, and read back, for a bounded time.
// Controls: a set-up that works at once is made once; one that never sticks gives up in time.
func TestRaiseTetherRetriesAfterASwitch(t *testing.T) {
	ctx := context.Background()
	run := func(stickAfter int, wait time.Duration) (bool, int) {
		sets, up := 0, false
		get := func() (LinkInfo, bool) { l := iphoneLink("iphone0", false); l.Up = up; return l, true }
		set := func(LinkInfo) error {
			sets++
			if sets >= stickAfter {
				up = true
			}
			return nil // refused or ignored is silent
		}
		return raiseTether(ctx, get, set, wait, time.Millisecond), sets
	}
	if ok, sets := run(3, time.Second); !ok || sets != 3 {
		t.Errorf("ignored twice: up=%v after %d sets", ok, sets)
	}
	if ok, sets := run(1, time.Second); !ok || sets != 1 {
		t.Errorf("control: up=%v after %d sets", ok, sets)
	}
	start := time.Now()
	if ok, _ := run(1<<30, 30*time.Millisecond); ok || time.Since(start) > 2*time.Second {
		t.Errorf("a link that never comes up: ok=%v after %v", ok, time.Since(start))
	}
}

// protocol=iphone takes a phone bound to ipheth, whatever else the row names; the controls are the other
// protocols and another vendor, which it does not take.
func TestIPhoneProtocolTakesAnIphethLink(t *testing.T) {
	d := tetherDesired(t, map[string]any{"name": "iphone0", "protocol": "iphone", "vendor-id": "05ac", "product-id": "12a8"})
	got := planStrings(d, phonesActual(iphoneLink("eth6", false)))
	if !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "name eth6 to iphone0") }) {
		t.Fatalf("the phone on ipheth is not renamed: %q", got)
	}
	for _, proto := range []string{"ncm", "rndis", "ecm"} {
		d := tetherDesired(t, map[string]any{"name": "iphone0", "protocol": proto, "vendor-id": "05ac"})
		if got := planStrings(d, phonesActual(iphoneLink("eth6", false))); len(opsFor(got, "iphone0")) != 0 {
			t.Errorf("protocol %s took an ipheth link: %q", proto, got)
		}
	}
}

// A row that finds no device says which field of it each device in the kernel misses, and which have
// been taken by another row.
func TestNoMatchSaysWhichFieldDidNotMatch(t *testing.T) {
	cases := []struct {
		row  map[string]any
		link LinkInfo
		want string
	}{
		{map[string]any{"name": "t0", "protocol": "iphone"}, phoneLink("usb3", "cdc_ncm", "2-1", "A1", 3), "protocol iphone wants the ipheth driver, and it is on cdc_ncm"},
		{map[string]any{"name": "t0", "vendor-id": "05ac"}, phoneLink("usb3", "rndis_host", "2-1", "A1", 3), "vendor-id wants 05ac, and it has 18d1"},
		{map[string]any{"name": "t0", "serial": "B2"}, phoneLink("usb3", "rndis_host", "2-1", "A1", 3), "serial wants B2, and it has A1"},
		{map[string]any{"name": "t0", "usb-port": "1-2"}, phoneLink("usb3", "rndis_host", "2-1", "A1", 3), "usb-port wants 1-2, and it has 2-1"},
	}
	for _, c := range cases {
		d := tetherDesired(t, c.row)
		a := phonesActual(c.link)
		var got string
		a.claim(d.Links)
		for _, dr := range verifyLinks(&d, a) {
			got += dr.Got
		}
		if !strings.Contains(got, c.want) {
			t.Errorf("%v: %q has no %q", c.row, got, c.want)
		}
	}
	// control: with no phone plugged in it says that, not a field
	if r := noMatchReason(tetherDesired(t, map[string]any{"name": "t0"}).Links[0].Tether, map[string]LinkInfo{}); !strings.Contains(r, "no USB network device") {
		t.Errorf("empty: %q", r)
	}
	// control: a device that meets every field is not blamed on a field
	if r := noMatchReason(tetherDesired(t, map[string]any{"name": "t0"}).Links[0].Tether, phonesActual(phoneLink("usb3", "rndis_host", "2-1", "A1", 3)).Links); !strings.Contains(r, "another row has it") {
		t.Errorf("a matching device: %q", r)
	}
}

// The status of a phone whose link is running, after the pair action was refused: the box's answer shows,
// and says the link works anyway. Controls: a running link with nothing against it is paired, and one that
// the last answer says is paired is paired.
func TestStatusShowsARefusalOnARunningLink(t *testing.T) {
	run := iphoneLink("iphone0", true)
	run.Oper = 6
	for _, st := range []iphone.State{iphone.Denied, iphone.NotPaired} {
		got, msg := iphonePairing(run, iphone.Result{State: st, Message: "refused"}, true, true)
		if got != string(st) || !strings.Contains(msg, "refused") || !strings.Contains(msg, "carries traffic") {
			t.Errorf("%s on a running link: %q %q", st, got, msg)
		}
	}
	if got, _ := iphonePairing(run, iphone.Result{}, false, true); got != "paired" {
		t.Errorf("control, nothing known: %q", got)
	}
	if got, _ := iphonePairing(run, iphone.Result{State: iphone.Paired}, true, true); got != "paired" {
		t.Errorf("control, paired: %q", got)
	}
	down := iphoneLink("iphone0", false)
	if got, _ := iphonePairing(down, iphone.Result{State: iphone.Denied, Message: "x"}, true, true); got != "denied" {
		t.Errorf("a link with no carrier: %q", got)
	}
}
